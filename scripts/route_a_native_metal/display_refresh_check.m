// SPDX-License-Identifier: BSD-2-Clause-Patent
// Run from a logged-in desktop. Sample the default display link without drawing
// or printing in its callback. The build SDK may lack the AppKit headers.
#import <Foundation/Foundation.h>
#import <CoreGraphics/CoreGraphics.h>
#import <IOKit/IOKitLib.h>
#include <dlfcn.h>
#include <mach/mach_time.h>
#include <math.h>
#include <stdio.h>
#include <stdlib.h>

@protocol RefreshLink
@property (readonly) double timestamp, targetTimestamp, duration;
- (void)addToRunLoop:(NSRunLoop *)loop forMode:(NSString *)mode;
- (void)invalidate;
@end

@protocol RefreshScreen <NSObject>
@property (readonly) NSDictionary *deviceDescription;
@property (readonly) NSInteger maximumFramesPerSecond;
@property (readonly) double backingScaleFactor, minimumRefreshInterval, maximumRefreshInterval;
- (id<RefreshLink>)displayLinkWithTarget:(id)target selector:(SEL)selector;
@end

@interface NSObject (RefreshClasses)
+ (id)sharedApplication;
+ (id<RefreshScreen>)mainScreen;
@end

static void registry(const char *name, NSArray *keys) {
    CFMutableDictionaryRef match = IOServiceMatching(name);
    io_service_t service = match ? IOServiceGetMatchingService(kIOMainPortDefault, match) : 0;
    if (!service) {
        printf("%s unavailable\n", name);
        return;
    }
    for (NSString *key in keys) {
        id value = CFBridgingRelease(IORegistryEntryCreateCFProperty(service, (__bridge CFStringRef)key, NULL, 0));
        if ([key isEqualToString:@"TimingElements"] && value) {
            printf("%s TimingElements=present\n", name);
        } else {
            printf("%s %s=%s\n", name, key.UTF8String, [[value description] UTF8String] ?: "unavailable");
        }
    }
    IOObjectRelease(service);
}

enum { capacity = 2048 };
typedef struct {
    uint64_t arrival;
    double period, duration;
} Sample;

static int compareGaps(const void *left, const void *right) {
    const double a = *(const double *)left, b = *(const double *)right;
    return (a > b) - (a < b);
}

static int report(const Sample *samples, unsigned count, double secondsPerTick, uint64_t start, uint64_t stop) {
    if (count < 101 || count > capacity || !isfinite(secondsPerTick) || secondsPerTick <= 0 ||
        samples[0].arrival < start || samples[count-1].arrival > stop) return 1;
    double gaps[capacity], period = 0, duration = 0;
    for (unsigned i = 0; i < count; ++i) {
        Sample s = samples[i];
        if (!isfinite(s.period) || s.period <= 0 || !isfinite(s.duration) || s.duration <= 0) return 1;
        period += s.period;
        duration += s.duration;
        if (i) {
            if (s.arrival <= samples[i-1].arrival) return 1;
            gaps[i-1] = (s.arrival - samples[i-1].arrival) * secondsPerTick;
        }
    }
    const unsigned n = count - 1, slow = (n + 99) / 100;
    const double elapsed = (samples[n].arrival - samples[0].arrival) * secondsPerTick;
    qsort(gaps, n, sizeof *gaps, compareGaps);
    double tail = 0;
    for (unsigned i = n - slow; i < n; ++i) tail += gaps[i];
    printf("CADisplayLink duration_ms=%.4f target_minus_timestamp_ms=%.4f\n",
           1000 * duration / count, 1000 * period / count);
    printf("capture start_us=%.0f end_us=%.0f elapsed_s=%.4f first_wait_ms=%.3f trailing_wait_ms=%.3f\n",
           start * secondsPerTick * 1e6, stop * secondsPerTick * 1e6, (stop - start) * secondsPerTick,
           (samples[0].arrival - start) * secondsPerTick * 1000, (stop - samples[n].arrival) * secondsPerTick * 1000);
    printf("callback intervals=%u elapsed_s=%.4f hz=%.3f p50_ms=%.3f p95_ms=%.3f p99_ms=%.3f max_ms=%.3f low_1pct_hz=%.3f\n",
           n, elapsed, n / elapsed, 1000 * gaps[(50*n-1)/100], 1000 * gaps[(95*n-1)/100],
           1000 * gaps[(99*n-1)/100], 1000 * gaps[n-1], slow / tail);
    return 0;
}

@interface RefreshObserver : NSObject {
@public
    Sample samples[capacity];
    unsigned count;
}
- (void)tick:(id<RefreshLink>)link;
@end

@implementation RefreshObserver
- (void)tick:(id<RefreshLink>)link {
    if (count < capacity) {
        const uint64_t arrival = mach_absolute_time();
        samples[count] = (Sample){arrival, link.targetTimestamp - link.timestamp, link.duration};
    }
    ++count;
}
@end

int main(void) {
    @autoreleasepool {
        registry("IOFramebuffer", @[@"IOFBCurrentPixelClock", @"IOFBCurrentPixelCountReal", @"IOFBCurrentPixelCount"]);
        registry("Tb371fcMobileFramebuffer", @[@"IOMFBDisplayRefresh", @"DPTimingModeId", @"TimingElements"]);
        if (!dlopen("/System/Library/Frameworks/AppKit.framework/AppKit", RTLD_NOW) ||
            ![NSClassFromString(@"NSApplication") sharedApplication]) return 1;
        id<RefreshScreen> screen = [NSClassFromString(@"NSScreen") mainScreen];
        CGDirectDisplayID display = [screen.deviceDescription[@"NSScreenNumber"] unsignedIntValue];
        if (!display) return 1;
        printf("NSScreen id=%u maximumFramesPerSecond=%ld backingScaleFactor=%.2f min_ms=%.4f max_ms=%.4f\n",
               display, (long)screen.maximumFramesPerSecond, screen.backingScaleFactor,
               1000 * screen.minimumRefreshInterval, 1000 * screen.maximumRefreshInterval);
        CGDisplayModeRef mode = CGDisplayCopyDisplayMode(display);
        if (mode) {
            printf("CGDisplayMode id=%u pixels=%zux%zu refresh_hz=%.4f\n", display, CGDisplayModeGetPixelWidth(mode),
                   CGDisplayModeGetPixelHeight(mode), CGDisplayModeGetRefreshRate(mode));
            CGDisplayModeRelease(mode);
        } else puts("CGDisplayMode unavailable");
        fflush(stdout);

        mach_timebase_info_data_t timebase;
        if (mach_timebase_info(&timebase) != KERN_SUCCESS || !timebase.denom) return 1;
        if (![screen respondsToSelector:@selector(displayLinkWithTarget:selector:)]) {
            fputs("NSScreen display link unavailable\n", stderr);
            return 1;
        }
        RefreshObserver *observer = [RefreshObserver new];
        id<RefreshLink> link = [screen displayLinkWithTarget:observer selector:@selector(tick:)];
        if (!link) return 1;
        NSRunLoop *loop = [NSRunLoop currentRunLoop];
        const uint64_t start = mach_absolute_time();
        [link addToRunLoop:loop forMode:NSDefaultRunLoopMode];
        [loop runUntilDate:[NSDate dateWithTimeIntervalSinceNow:10]];
        const uint64_t stop = mach_absolute_time();
        [link invalidate];
        int status = report(observer->samples, observer->count, timebase.numer / (1e9 * timebase.denom), start, stop);
        if (status) fprintf(stderr, "Invalid display link sample set (%u callbacks)\n", observer->count);
        return status;
    }
}
