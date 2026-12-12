#!/bin/bash
set -euo pipefail
cd "$(dirname "$0")"
pub=${1:?Usage: build-web.sh board.pub new-output-directory expected-sha256}
out=${2:?Output directory}
sha=${3:?Expected SHA-256}
test "$(shasum -a 256 "$pub" | cut -d' ' -f1)" = "$sha"
test "$(stat -f %z "$pub")" = 1249
mkdir -p "$out"
app="$out/Oh My Vault.app"
mkdir "$app"
c="$app/Contents"
mkdir -p "$c/MacOS" "$c/Resources" "$c/Frameworks"
cp "$pub" "$c/Resources/board.pub"
cp "$(pkg-config --variable=libdir libusb-1.0)/libusb-1.0.0.dylib" "$c/Frameworks/"
cp "$(pkg-config --variable=prefix libusb-1.0)/COPYING" "$c/Resources/libusb-COPYING.txt"
cp ../../LICENSE "$c/Resources/LICENSE.txt"
license="$(go env GOROOT)/LICENSE"
[[ -f "$license" ]] || license="$(go env GOROOT)/../LICENSE"
cp "$license" "$c/Resources/Go-LICENSE.txt"
cat >"$c/Info.plist" <<'PLIST'
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
<key>CFBundleName</key><string>Oh My Vault</string>
<key>CFBundleDisplayName</key><string>Oh My Vault</string>
<key>CFBundleExecutable</key><string>OMVWeb</string>
<key>CFBundleIdentifier</key><string>local.ohmyvault.pqweb</string>
<key>CFBundleIconFile</key><string>AppIcon.icns</string>
<key>CFBundlePackageType</key><string>APPL</string>
<key>CFBundleShortVersionString</key><string>0.1.0</string>
<key>CFBundleVersion</key><string>1</string>
<key>LSMinimumSystemVersion</key><string>14.0</string>
<key>LSUIElement</key><true/>
<key>NSHighResolutionCapable</key><true/>
<key>NSDownloadsFolderUsageDescription</key><string>Для сохранения выбранного файла в Загрузки.</string>
<key>NSRemovableVolumesUsageDescription</key><string>Для записи результата на выбранный внешний диск.</string>
</dict></plist>
PLIST
plutil -lint "$c/Info.plist"
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
mkdir "$tmp/AppIcon.iconset"
for n in 16 32 128 256 512;do
  for scale in 1 2;do
    suffix=''; if [[ $scale == 2 ]]; then suffix='@2x';fi
    rsvg-convert -w $((scale*n)) -h $((scale*n)) web/mark.svg -o "$tmp/AppIcon.iconset/icon_${n}x${n}${suffix}.png"
  done
done
# Pack the PNG representations as an ICNS resource.
/usr/bin/perl -e '
  my ($dir,$out)=@ARGV;
  my @types=qw(icp4 ic11 icp5 ic12 ic07 ic13 ic08 ic14 ic09 ic10);
  my $icons="";
  for my $n (16,32,128,256,512) {
    for my $suffix ("",q(@2x)) {
      open(my $in,"<:raw","$dir/icon_$n"."x$n$suffix.png") or die $!;
      local $/;
      my $bytes=<$in>;
      $icons.=pack("a4N",shift @types,8+length($bytes)).$bytes;
    }
  }
  open(my $f,">:raw",$out) or die $!;
  print $f pack("a4N","icns",8+length($icons)).$icons;
' "$tmp/AppIcon.iconset" "$c/Resources/AppIcon.icns" 
bin="$c/MacOS/OMVWeb"
go build -trimpath -buildvcs=false -ldflags "-s -w -X main.webKeySHA=$sha -extldflags=-Wl,-headerpad_max_install_names" -o "$bin" .
dep=$(otool -L "$bin"|awk '/libusb-1.0.0.dylib/{print $1}')
install_name_tool -change "$dep" '@executable_path/../Frameworks/libusb-1.0.0.dylib' "$bin"
codesign --force --sign - "$c/Frameworks/libusb-1.0.0.dylib"
codesign --force --sign - "$app"
codesign --verify --deep --strict "$app"
otool -L "$bin" |head -12
