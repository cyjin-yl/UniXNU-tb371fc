// SPDX-License-Identifier: BSD-2-Clause-Patent
// Compare AppKit glass passes on a moving, generated backdrop. Only this
// window participates. A display-link callback measures scheduling, not scanout.
#import <AppKit/AppKit.h>
#import <QuartzCore/QuartzCore.h>
#include <math.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

enum { Width = 840, Height = 480, MaxIntervals = 8192 };
static const double warmup = 2.0, duration = 15.0;
static double intervals[MaxIntervals];

static int ascending(const void *left, const void *right) {
    double a = *(const double *)left, b = *(const double *)right;
    return (a > b) - (a < b);
}

static CALayer *tile(CGRect bounds, NSColor *color) {
    CALayer *result = [CALayer layer];
    result.frame = bounds;
    result.backgroundColor = color.CGColor;
    return result;
}

@interface GlassRun : NSObject
- (void)start:(const char *)mode;
@end

@implementation GlassRun {
    NSWindow *window;
    CALayer *backdrop;
    CALayer *bits[16];
    CADisplayLink *link;
    const char *label;
    double began, first, previous;
    unsigned count, sequence, missedTargets;
}

- (void)start:(const char *)mode {
    label = mode;
    NSRect frame = NSMakeRect(0, 0, Width, Height);
    window = [[NSWindow alloc] initWithContentRect:frame styleMask:NSWindowStyleMaskTitled
                                          backing:NSBackingStoreBuffered defer:NO];
    window.title = @"TB371FC Glass";
    NSView *scene = [[NSView alloc] initWithFrame:frame];
    window.contentView = scene;
    scene.wantsLayer = YES;
    scene.layer.masksToBounds = YES;
    backdrop = [CALayer layer];
    backdrop.frame = NSMakeRect(-Width / 2, 0, Width * 2, Height);
    [scene.layer addSublayer:backdrop];
    for (unsigned row = 0; row < 6; ++row) {
        for (unsigned col = 0; col < 21; ++col) {
            double hue = ((row * 3 + col * 7) % 31) / 31.0;
            NSColor *color = [NSColor colorWithCalibratedHue:hue saturation:0.8 brightness:0.85 alpha:1];
            [backdrop addSublayer:tile(NSMakeRect(col * 80, row * 80, 80, 80), color)];
        }
    }
    NSView *host = [[NSView alloc] initWithFrame:frame];
    if (strcmp(mode, "grouped") == 0) {
        NSGlassEffectContainerView *group = [[NSGlassEffectContainerView alloc] initWithFrame:frame];
        group.spacing = 0;
        group.contentView = host;
        [scene addSubview:group];
    } else {
        [scene addSubview:host];
    }
    if (strcmp(mode, "plain") != 0) {
        for (unsigned i = 0; i < 12; ++i) {
            NSRect rect = NSMakeRect(34 + (i % 4) * 198, 64 + (i / 4) * 130, 178, 104);
            NSGlassEffectView *glass = [[NSGlassEffectView alloc] initWithFrame:rect];
            glass.cornerRadius = 26;
            glass.contentView = [[NSView alloc] initWithFrame:NSMakeRect(0, 0, 178, 104)];
            [host addSubview:glass];
        }
    }
    // A camera can read the least significant bit on the left. These layers
    // stay outside the glass rectangles and change in the same transaction.
    for (unsigned i = 0; i < 16; ++i) {
        bits[i] = tile(NSMakeRect(36 + i * 24, 12, 24, 24), NSColor.blackColor);
        [scene.layer addSublayer:bits[i]];
    }
    [window center];
    [window makeKeyAndOrderFront:nil];
    [NSApplication.sharedApplication activate];
    printf("glass mode=%s screen_max_hz=%ld scale=%.1f\n", mode,
           (long)window.screen.maximumFramesPerSecond, window.backingScaleFactor);
    link = [scene displayLinkWithTarget:self selector:@selector(tick:)];
    [link addToRunLoop:NSRunLoop.mainRunLoop forMode:NSRunLoopCommonModes];
    [self performSelector:@selector(timeout) withObject:nil afterDelay:warmup + duration + 15];
}

- (void)timeout {
    printf("glass incomplete mode=%s intervals=%u visible=%d\n", label, count,
           (window.occlusionState & NSWindowOcclusionStateVisible) != 0);
    exit(2);
}

- (void)finish {
    [link invalidate];
    if (count < 100) [self timeout];
    qsort(intervals, count, sizeof(double), ascending);
    unsigned slow = (count + 99) / 100;
    double tail = 0;
    for (unsigned i = count - slow; i < count; ++i) tail += intervals[i];
    printf("glass mode=%s intervals=%u seconds=%.4f callbacks_hz=%.3f callback_low_hz=%.3f "
           "p50_ms=%.3f p99_ms=%.3f worst_ms=%.3f past_target=%u\n",
           label, count, previous - first, count / (previous - first), slow / tail,
           1000 * intervals[(count - 1) / 2], 1000 * intervals[(count * 99 - 1) / 100],
           1000 * intervals[count - 1], missedTargets);
    exit(0);
}

- (void)tick:(CADisplayLink *)sender {
    double now = CACurrentMediaTime();
    if (!(window.occlusionState & NSWindowOcclusionStateVisible)) {
        if (began) [self timeout];
        return;
    }
    if (!began) began = now;
    if (now - began >= warmup) {
        if (!first) {
            first = now;
        } else {
            if (now <= previous || count == MaxIntervals) [self timeout];
            intervals[count++] = now - previous;
            if (now >= sender.targetTimestamp) ++missedTargets;
        }
        previous = now;
        if (now - first >= duration) [self finish];
    }
    [CATransaction begin];
    [CATransaction setDisableActions:YES];
    backdrop.position = CGPointMake(Width / 2 + 390 * sin(2.4 * (now - began)), Height / 2);
    ++sequence;
    for (unsigned i = 0; i < 16; ++i) {
        NSColor *color = sequence & (1u << i) ? NSColor.whiteColor : NSColor.blackColor;
        bits[i].backgroundColor = color.CGColor;
    }
    [CATransaction commit];
}
@end

int main(int argc, char **argv) {
    if (argc != 2 || (strcmp(argv[1], "plain") && strcmp(argv[1], "separate") && strcmp(argv[1], "grouped"))) {
        puts("usage: glass_check plain|separate|grouped");
        return 1;
    }
    @autoreleasepool {
        NSApplication *app = NSApplication.sharedApplication;
        [app setActivationPolicy:NSApplicationActivationPolicyAccessory];
        GlassRun *run = [GlassRun new];
        [run start:argv[1]];
        [app run];
    }
    return 2;
}
