// SPDX-License-Identifier: BSD-2-Clause-Patent
// A sheet to draw on. It shows what an app gets of the tablet's pen: the stroke is as wide as the pressure, and as dark as the pen is
// upright. PENPAD_LOG=1 compares AppKit delivery with the samples used for drawing. Never log an event description or a position.
#if __has_include(<AppKit/AppKit.h>)
#import <AppKit/AppKit.h>
#else
#import "AppKitParts.h"
#endif
#include <math.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static BOOL logging;
typedef struct {unsigned drags, points, pressures;} TraceCounts;
static TraceCounts appEvents, sheetEvents;

static void traceEvent(TraceCounts *counts, const char *route, NSEvent *event) {
    if (!logging) return;
    const NSEventType type = event.type;
    // Keep each stream's first samples even if a long drag precedes the first native tablet point.
    if (type == NSEventTypeLeftMouseDown) *counts = (TraceCounts){0, 0, 0};
    if (type == NSEventTypeLeftMouseDragged && ++counts->drags > 12) return;
    if (type == NSEventTypeTabletPoint && ++counts->points > 12) return;
    if (type == NSEventTypePressure && ++counts->pressures > 12) return;

    // AppKit restricts each accessor to particular event types. Native tablet events have no mouse subtype.
    const BOOL mouse = type == NSEventTypeLeftMouseDown || type == NSEventTypeLeftMouseDragged || type == NSEventTypeLeftMouseUp;
    const int subtype = mouse ? (int)event.subtype : -1;
    if (type == NSEventTypeTabletProximity || subtype == NSEventSubtypeTabletProximity) {
        fprintf(stderr, "penpad %s type=%lu subtype=%d proximity=%s deviceType=%lu capabilities=%#lx\n",
            route, (unsigned long)type, subtype, event.enteringProximity ? "enter" : "leave",
            (unsigned long)event.pointingDeviceType, (unsigned long)event.capabilityMask);
    } else if (type == NSEventTypeTabletPoint || subtype == NSEventSubtypeTabletPoint) {
        const NSPoint lean = event.tilt;
        fprintf(stderr, "penpad %s type=%lu subtype=%d point pressure=%.5f tilt=%.5f\n",
            route, (unsigned long)type, subtype, event.pressure, hypot(lean.x, lean.y));
    } else if (mouse || type == NSEventTypePressure) {
        fprintf(stderr, "penpad %s type=%lu subtype=%d %s pressure=%.5f\n",
            route, (unsigned long)type, subtype, mouse ? "mouse" : "pressureChange", event.pressure);
    }
}

#include "PenHID.h"

@interface Sheet : NSView
@end

@implementation Sheet {
    NSMutableArray<NSBezierPath *> *strokes;
    NSMutableArray<NSColor *> *colours;
    NSPoint last;
    unsigned points, paired;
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
    double pressure = tablet ? event.pressure : 0.3, lean = tablet ? hypot(event.tilt.x, event.tilt.y) : 0;
    BOOL fromHID = NO;
    if (event.subtype == 0 && penInput.device && self.window.isKeyWindow) {
        NSRect screen = self.window.screen.frame;
        NSPoint point = [self.window convertPointToScreen:event.locationInWindow];
        PenSample sample;
        const char *miss = penMatch(&penInput.contact, event.type == NSEventTypeLeftMouseDown, event.timestamp,
            point.x - NSMinX(screen), NSMaxY(screen) - point.y, screen.size.width, screen.size.height, &sample);
        if (!miss) {
            pressure = sample.pressure / 4095.0;
            lean = hypot(sample.tiltX, sample.tiltY) / 90.0;
            fromHID = YES;
            ++paired;
        }
        if (logging && points < 12) fprintf(stderr, "penpad hid pair=%s reports=%u invalid=%u\n",
            miss ? miss : "ok", penInput.reports, penInput.invalid);
    }
    pen |= tablet || fromHID;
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
    self.window.subtitle = tablet || fromHID ? [NSString stringWithFormat:@"%.0f %%", pressure * 100] : @"no pen";
}
- (void)mouseDown:(NSEvent *)event {
    traceEvent(&sheetEvents, "sheet.mouseDown", event);
    last = [self convertPoint:event.locationInWindow fromView:nil];
    points = paired = 0; least = 1; most = tilt = 0; pen = NO;
    penInput.contact.mouseDown = 0;
    penInput.contact.paired = false;
    [self take:event];
}
- (void)mouseDragged:(NSEvent *)event {
    traceEvent(&sheetEvents, "sheet.mouseDragged", event);
    [self take:event];
}
- (void)mouseUp:(NSEvent *)event {
    traceEvent(&sheetEvents, "sheet.mouseUp", event);
    penInput.contact = (PenContact){0};
    if (logging) {
        fprintf(stderr, "penpad hid matched points=%u/%u\n", paired, points);
        fprintf(stderr, "penpad totals drag/point/pressure app=%u/%u/%u sheet=%u/%u/%u\n",
            appEvents.drags, appEvents.points, appEvents.pressures, sheetEvents.drags, sheetEvents.points, sheetEvents.pressures);
        fprintf(stderr, "stroke: %u points, %s, pressure %.3f to %.3f, tilt %.3f\n", points, pen ? "pen" : "no pen", least, most, tilt);
    }
}
- (void)tabletPoint:(NSEvent *)event {
    traceEvent(&sheetEvents, "sheet.tabletPoint", event);
    [super tabletPoint:event];
}
- (void)tabletProximity:(NSEvent *)event {
    traceEvent(&sheetEvents, "sheet.tabletProximity", event);
    [super tabletProximity:event];
}
- (void)pressureChangeWithEvent:(NSEvent *)event {
    traceEvent(&sheetEvents, "sheet.pressureChange", event);
    [super pressureChangeWithEvent:event];
}
- (void)clear:(id)sender {[strokes removeAllObjects]; [colours removeAllObjects]; self.needsDisplay = YES;}
@end

@interface Delegate : NSObject <NSApplicationDelegate>
@end
@implementation Delegate
- (void)applicationDidBecomeActive:(NSNotification *)notification {startPen();}
- (void)applicationWillResignActive:(NSNotification *)notification {stopPen();}
- (void)applicationWillTerminate:(NSNotification *)notification {stopPen();}
- (BOOL)applicationShouldTerminateAfterLastWindowClosed:(NSApplication *)app {return YES;}
@end

int main(void) {
    @autoreleasepool {
        NSApplication *app = NSApplication.sharedApplication;
        __attribute__((objc_precise_lifetime)) Delegate *delegate = [Delegate new];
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
        const char *log = getenv("PENPAD_LOG");
        logging = log && strcmp(log, "1") == 0;
        id monitor = nil;
        if (logging) {
            const NSEventMask mask = NSEventMaskLeftMouseDown | NSEventMaskLeftMouseDragged | NSEventMaskLeftMouseUp |
                NSEventMaskTabletPoint | NSEventMaskTabletProximity | NSEventMaskPressure;
            monitor = [NSEvent addLocalMonitorForEventsMatchingMask:mask handler:^NSEvent *(NSEvent *event) {
                traceEvent(&appEvents, "app", event);
                return event;
            }];
            fprintf(stderr, "penpad monitor=%s point=%lu/%d proximity=%lu/%d pressure=%lu\n",
                monitor ? "local" : "unavailable", (unsigned long)NSEventTypeTabletPoint, (int)NSEventSubtypeTabletPoint,
                (unsigned long)NSEventTypeTabletProximity, (int)NSEventSubtypeTabletProximity, (unsigned long)NSEventTypePressure);
        }
        [window center];
        [window makeKeyAndOrderFront:nil];
        [app activateIgnoringOtherApps:YES];
        [app run];
        stopPen();
        if (monitor) [NSEvent removeMonitor:monitor];
    }
    return 0;
}
