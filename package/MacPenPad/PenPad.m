// SPDX-License-Identifier: BSD-2-Clause-Patent
// A sheet to draw on. It shows what an app gets of the tablet's pen: the stroke is as wide as the pressure, and as dark as the pen is
// upright. Nothing is stored. With PENPAD_LOG=1 it prints each stroke's number of points and its range of pressure and tilt, no positions.
#if __has_include(<AppKit/AppKit.h>)
#import <AppKit/AppKit.h>
#else
#import "AppKitParts.h"
#endif

@interface Sheet : NSView
@end

@implementation Sheet {
    NSMutableArray<NSBezierPath *> *strokes;
    NSMutableArray<NSColor *> *colours;
    NSPoint last;
    unsigned points;
    double least, most, tilt;
    BOOL pen;
}
- (instancetype)initWithFrame:(NSRect)frame {
    if ((self = [super initWithFrame:frame])) {strokes = [NSMutableArray new]; colours = [NSMutableArray new];}
    return self;
}
- (BOOL)isOpaque {return YES;}
- (BOOL)acceptsFirstResponder {return YES;}
- (BOOL)acceptsFirstMouse:(NSEvent *)event {return YES;}
- (void)drawRect:(NSRect)dirty {
    [NSColor.textBackgroundColor setFill];
    NSRectFill(dirty);
    [strokes enumerateObjectsUsingBlock:^(NSBezierPath *path, NSUInteger i, BOOL *stop) {
        if (!NSIntersectsRect(NSInsetRect(path.bounds, -20, -20), dirty)) return;
        [self->colours[i] setStroke];
        [path stroke];
    }];
}
- (void)take:(NSEvent *)event {
    const NSPoint at = [self convertPoint:event.locationInWindow fromView:nil];
    const BOOL tablet = event.subtype == NSEventSubtypeTabletPoint;
    const double pressure = tablet ? event.pressure : 0.3, lean = tablet ? hypot(event.tilt.x, event.tilt.y) : 0;
    pen |= tablet;
    least = MIN(least, pressure); most = MAX(most, pressure); tilt = MAX(tilt, lean);
    ++points;
    NSBezierPath *path = [NSBezierPath bezierPath];
    path.lineCapStyle = NSLineCapStyleRound;
    path.lineWidth = 1 + 15 * pressure;
    [path moveToPoint:last];
    [path lineToPoint:at];
    [strokes addObject:path];
    [colours addObject:[NSColor.textColor colorWithAlphaComponent:1 - 0.6 * MIN(lean, 1)]];
    last = at;
    [self setNeedsDisplayInRect:NSInsetRect(path.bounds, -20, -20)];
    self.window.subtitle = tablet ? [NSString stringWithFormat:@"%.0f %%", pressure * 100] : @"no pen";
}
- (void)mouseDown:(NSEvent *)event {
    last = [self convertPoint:event.locationInWindow fromView:nil];
    points = 0; least = 1; most = tilt = 0; pen = NO;
    [self take:event];
}
- (void)mouseDragged:(NSEvent *)event {[self take:event];}
- (void)mouseUp:(NSEvent *)event {
    if (getenv("PENPAD_LOG"))
        fprintf(stderr, "stroke: %u points, %s, pressure %.3f to %.3f, tilt %.3f\n", points, pen ? "pen" : "no pen", least, most, tilt);
}
- (void)clear:(id)sender {[strokes removeAllObjects]; [colours removeAllObjects]; self.needsDisplay = YES;}
@end

@interface Delegate : NSObject <NSApplicationDelegate>
@end
@implementation Delegate
- (BOOL)applicationShouldTerminateAfterLastWindowClosed:(NSApplication *)app {return YES;}
@end

int main(void) {
    @autoreleasepool {
        NSApplication *app = NSApplication.sharedApplication;
        Delegate *delegate = [Delegate new];
        NSMenu *bar = [NSMenu new], *menu = [NSMenu new];
        NSEvent.mouseCoalescingEnabled = NO;            // every point the pen sent
        app.activationPolicy = NSApplicationActivationPolicyRegular;
        app.delegate = delegate;
        [menu addItemWithTitle:@"Clear" action:@selector(clear:) keyEquivalent:@"k"];
        [menu addItemWithTitle:@"Quit Pen Pad" action:@selector(terminate:) keyEquivalent:@"q"];
        [bar addItemWithTitle:@"Pen Pad" action:nil keyEquivalent:@""].submenu = menu;
        app.mainMenu = bar;
        NSWindow *window = [[NSWindow alloc] initWithContentRect:NSMakeRect(0, 0, 900, 560)
                                                       styleMask:NSWindowStyleMaskTitled | NSWindowStyleMaskClosable |
                                                                 NSWindowStyleMaskMiniaturizable | NSWindowStyleMaskResizable
                                                         backing:NSBackingStoreBuffered defer:NO];
        window.title = @"Pen Pad";
        window.contentView = [[Sheet alloc] initWithFrame:NSZeroRect];
        [window makeFirstResponder:window.contentView];
        [window center];
        [window makeKeyAndOrderFront:nil];
        [app activateIgnoringOtherApps:YES];
        [app run];
    }
    return 0;
}
