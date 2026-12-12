"""Build generic Windows and Debian releases with Go and rsvg-convert."""
import gzip, hashlib, io, os, shutil, struct, subprocess, sys, tarfile, tempfile, zipfile
from pathlib import Path
src=Path(__file__).resolve().parent
version="0.3.0"
def sha(b):
    return hashlib.sha256(b).hexdigest()

def resfile(arch):
    # One COFF .rsrc section with an RT_GROUP_ICON and PNG RT_ICONs.
    pack=struct.pack
    icons={}
    sizes=[16,24,32,48,64,128,256]
    group=pack('<HHH',0,1,len(sizes))
    for k,n in enumerate(sizes,1):
        icons[k]=subprocess.check_output(['rsvg-convert','-w',str(n),'-h',str(n),str(src/'web/mark.svg')])
        group+=pack('<BBBBHHIH',n%256,n%256,0,0,1,32,len(icons[k]),k)
    body=bytearray()
    leaves=[]
    def directory(entries):
        offset=len(body)
        body.extend(pack('<IIHHHH',0,0,0,0,0,len(entries))+bytes(8*len(entries)))
        for i,(ident,item) in enumerate(entries.items()):
            if isinstance(item,dict):
                loc=directory(item)|0x80000000
            else:
                loc=len(body)
                leaves.append((loc,item))
                body.extend(bytes(16))
            struct.pack_into('<II',body,offset+16+i*8,ident,loc)
        return offset
    directory({3:{k:{1033:v} for k,v in icons.items()},14:{1:{1033:group}}})
    rel=b''
    for loc,blob in leaves:
        struct.pack_into('<IIII',body,loc,len(body),len(blob),0,0)
        rel+=pack('<IIH',loc,0,3 if arch=='amd64' else 2)
        body.extend(blob)
        body.extend(bytes(-len(body)%4))
    name=b'.rsrc'
    h=pack('<HHIIIHH',0x8664 if arch=='amd64' else 0xaa64,1,0,60+len(body)+len(rel),1,0,0)
    sec=pack('<8sIIIIIIHHI',name,0,0,len(body),60,60+len(body),0,len(leaves),0,0x40000040)
    sym=pack('<8sIhHBBI',name,0,1,0,3,0,4)
    return h+sec+body+rel+sym

def tgz(files):
    stream=io.BytesIO()
    with tarfile.open(fileobj=stream,mode='w',format=tarfile.GNU_FORMAT) as t:
        dirs=set()
        for name,(mode,content) in files.items():
            for d in reversed(Path(name).parents):
                if str(d)=='.' or d in dirs:continue
                dirs.add(d)
                item=tarfile.TarInfo('./'+str(d)+'/')
                item.type=tarfile.DIRTYPE
                item.mode=0o755
                t.addfile(item)
            item=tarfile.TarInfo('./'+name)
            item.size=len(content)
            item.mode=mode
            item.uname=item.gname='root'
            t.addfile(item,io.BytesIO(content))
    return gzip.compress(stream.getvalue(),compresslevel=9,mtime=0)

def deb(binfile,arch,license):
    desktop="""[Desktop Entry]
Type=Application
Name=Oh My Vault
Comment=Encrypt or decrypt OMV PQ files locally
Comment[ru]=Локальное шифрование файлов OMV PQ
Exec=oh-my-vault
Icon=oh-my-vault
Terminal=false
Categories=Utility;Security;
"""
    rule='SUBSYSTEM=="usb", ENV{DEVTYPE}=="usb_device", ATTR{idVendor}=="2e8a", ATTR{idProduct}=="10ff", ATTR{product}=="Oh My Vault", TAG+="uaccess"\n'
    docs="usr/share/doc/oh-my-vault/"
    data={'usr/bin/oh-my-vault':(0o755,binfile.read_bytes()),
        'usr/share/applications/oh-my-vault.desktop':(0o644,desktop.encode()),
        'usr/share/icons/hicolor/scalable/apps/oh-my-vault.svg':(0o644,(src/'web/mark.svg').read_bytes()),
        'usr/lib/udev/rules.d/70-oh-my-vault.rules':(0o644,rule.encode()),
        docs+'copyright':(0o644,license),
        docs+'README.ru':(0o644,(src/'DESKTOP.md').read_bytes())}
    installed=sum((len(content)+1023)//1024 for mode,content in data.values())+24
    control=f"""Package: oh-my-vault
Version: {version}-1
Architecture: {arch}
Section: utils
Priority: optional
Maintainer: Oh My Vault <omv@localhost.invalid>
Installed-Size: {installed}
Depends: xdg-utils, xdg-user-dirs, zenity, udev
Recommends: systemd-logind | logind, www-browser
Description: Local OMV PQ file encryption with a WebCCID hardware key
 Runs the browser interface on loopback and uses a user-confirmed public key.
"""
    sums=''.join(hashlib.md5(b).hexdigest()+'  '+n+'\n' for n,(_,b) in data.items())
    post=b'#!/bin/sh\nset -e\nif [ -d /run/udev ]; then udevadm control --reload-rules || true; fi\n'
    ctl=tgz({'control':(0o644,control.encode()),'md5sums':(0o644,sums.encode()),'postinst':(0o755,post),'postrm':(0o755,post)})
    blocks=[('debian-binary',b'2.0\n'),('control.tar.gz',ctl),('data.tar.gz',tgz(data))]
    out=b'!<arch>\n'
    for name,b in blocks:
        out+=f'{name:<16}{0:<12}{0:<6}{0:<6}{"100644":<8}{len(b):<10}`\n'.encode()+b+b'\n'*(len(b)%2)
    return out

def build():
    if len(sys.argv)!=2:raise SystemExit('build-desktop.py output_dir')
    out=Path(sys.argv[1]).resolve()
    out.mkdir(exist_ok=True,parents=True)
    env=dict(os.environ,CGO_ENABLED='0',GOWORK='off')
    go=Path(subprocess.check_output(['go','env','GOROOT'],text=True).strip())
    golicense=go/'LICENSE' if (go/'LICENSE').exists() else go.parent/'LICENSE'
    dep=Path(subprocess.check_output(['go','list','-m','-f','{{.Dir}}','golang.org/x/sys'],cwd=src,env=env,text=True).strip())
    license=b'Oh My Vault\n'+(src/'LICENSE').read_bytes()+b'\nGo\n'+golicense.read_bytes()+b'\ngolang.org/x/sys\n'+(dep/'LICENSE').read_bytes()
    ld='-s -w -X main.webMode=app'
    created=[]
    with tempfile.TemporaryDirectory() as tmp:
        work=Path(tmp)/'omv-pq'
        work.mkdir(parents=True)
        for f in src.iterdir():
            if f.suffix in ('.go','.m') or f.name in ('go.mod','go.sum','WEB.md','DESKTOP.md','build-desktop.py','build-web.sh'):
                shutil.copy2(f,work/f.name)
        (work/'web').mkdir()
        for name in ('index.html','app.js','app.css','mark.svg'):
            shutil.copy2(src/'web'/name,work/'web'/name)
        shutil.copy2(src/'LICENSE',work/'LICENSE')
        source=out/'OhMyVault-source.zip'
        with zipfile.ZipFile(source,'w',zipfile.ZIP_DEFLATED) as z:
            for f in sorted(Path(tmp).rglob('*')):
                if f.is_file():z.write(f,f.relative_to(tmp))
        created.append(source)
        for arch in ['amd64','arm64']:
            (work/f'icon_windows_{arch}.syso').write_bytes(resfile(arch))
            for system in ['linux','windows']:
                print(system,arch,flush=True)
                win=system=='windows'
                flags=ld+(' -H=windowsgui' if win else '')
                binfile=Path(tmp)/('OhMyVault.exe' if win else 'oh-my-vault')
                subprocess.run(['go','build','-trimpath','-buildvcs=false','-ldflags',flags,'-o',str(binfile),'.'],cwd=work,env=dict(env,GOOS=system,GOARCH=arch),check=True)
                b=binfile.read_bytes()
                if win:
                    pe=struct.unpack_from('<I',b,60)[0]
                    assert b[pe:pe+4]==b'PE\x00\x00' and struct.unpack_from('<H',b,pe+24+68)[0]==2
                    assert struct.unpack_from('<H',b,pe+4)[0]==(0x8664 if arch=='amd64' else 0xaa64)
                    target=out/('OhMyVault-Windows-'+('x64' if arch=='amd64' else 'ARM64')+'.zip')
                    with zipfile.ZipFile(target,'w',zipfile.ZIP_DEFLATED) as z:
                        z.write(binfile,'OhMyVault.exe')
                        z.writestr('LICENSE.txt',license)
                        z.write(src/'DESKTOP.md','README.txt')
                else:
                    assert b[:4]==b'\x7fELF' and struct.unpack_from('<H',b,18)[0]==(62 if arch=='amd64' else 183)
                    target=out/f'oh-my-vault_{version}-1_{arch}.deb'
                    target.write_bytes(deb(binfile,arch,license))
                created.append(target)
    (out/'SHA256SUMS').write_text(''.join(sha(f.read_bytes())+'  '+f.name+'\n' for f in created))
if __name__=='__main__':build()
