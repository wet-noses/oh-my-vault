#import <AppKit/AppKit.h>
#include <libusb.h>

@interface OMVLauncher : NSObject <NSApplicationDelegate>
@property (retain) NSURL *startURL;
@end
@implementation OMVLauncher
- (void)openBrowser {
  [[NSWorkspace sharedWorkspace] openURL:self.startURL];
}
- (void)applicationDidFinishLaunching:(NSNotification *)note { [self openBrowser]; }
- (BOOL)applicationShouldHandleReopen:(NSApplication *)app hasVisibleWindows:(BOOL)visible {
  if (!visible) [self openBrowser];
  return YES;
}
@end

void omvLaunch(const char *url) {
 @autoreleasepool {
  NSApplication *app=[NSApplication sharedApplication];
  OMVLauncher *delegate=[[OMVLauncher alloc] init];
  delegate.startURL=[NSURL URLWithString:[NSString stringWithUTF8String:url]];
  app.delegate=delegate;
  [app run];
 }
}
void omvStop(void) {
 dispatch_async(dispatch_get_main_queue(),^{ [NSApp terminate:nil]; });
}
void omvAlert(const char *text) {
 @autoreleasepool {
  [NSApplication sharedApplication];
  [NSApp activateIgnoringOtherApps:YES];
  NSAlert *alert=[[NSAlert alloc] init];
  alert.messageText=@"Oh My Vault";
  alert.informativeText=[NSString stringWithUTF8String:text];
  [alert runModal];
 }
}
char *omvPick(void) {
 __block char *path=NULL;
 dispatch_sync(dispatch_get_main_queue(),^{
  @autoreleasepool {
   NSRunningApplication *previous=[NSWorkspace sharedWorkspace].frontmostApplication;
   [NSApp activateIgnoringOtherApps:YES];
   NSOpenPanel *p=[NSOpenPanel openPanel];
   p.canChooseFiles=NO;
   p.canChooseDirectories=YES;
   p.canCreateDirectories=YES;
   p.allowsMultipleSelection=NO;
   p.title=@"Куда сохранить результат";
   p.prompt=@"Выбрать папку";
   if([p runModal]==NSModalResponseOK && p.URL.fileURL)
     path=strdup(p.URL.fileSystemRepresentation);
   [previous activateWithOptions:0];
  }
 });
 return path;
}
void omvShow(const char *path){
 @autoreleasepool {
  NSURL *file=[NSURL fileURLWithPath:[NSString stringWithUTF8String:path]];
  dispatch_async(dispatch_get_main_queue(),^{
    [[NSWorkspace sharedWorkspace] activateFileViewerSelectingURLs:@[file]];
  });
 }
}
// Only enumerate matching USB descriptors. Never open or reset the card to poll.
int omvDevice(void){
 libusb_context *ctx=NULL;
 if(libusb_init(&ctx)) return 0;
 libusb_device **devs;
 ssize_t n=libusb_get_device_list(ctx,&devs);
 int count=0;
 for(ssize_t i=0;i<n;i++){
   struct libusb_device_descriptor d;
   if(!libusb_get_device_descriptor(devs[i],&d)&&d.idVendor==0x2e8a&&d.idProduct==0x10ff) count++;
 }
 if(n>=0)libusb_free_device_list(devs,1);
 libusb_exit(ctx);
 return count;
}
