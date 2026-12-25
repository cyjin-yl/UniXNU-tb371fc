/* SPDX-License-Identifier: BSD-2-Clause-Patent
 * window_check [SECONDS]: puts one window with four colored fields and a gradient on the screen of WindowServer and says
 * each step. Run by hand in the guest. The window calls are the ones below AppKit, so that no login session is needed. */
#include <CoreGraphics/CoreGraphics.h>
#include <stdio.h>
#include <stdlib.h>
#include <unistd.h>

typedef int Connection;
typedef uint32_t Window;
Connection SLSMainConnectionID(void);
CGError CGSNewRegionWithRect(const CGRect *rect, CFTypeRef *region);
CGError SLSNewWindow(Connection connection, int backing, float x, float y, CFTypeRef region, Window *window);
CGError SLSSetWindowLevel(Connection connection, Window window, int level);
CGError SLSOrderWindow(Connection connection, Window window, int order, Window relative);
CGContextRef SLWindowContextCreate(Connection connection, Window window, CFDictionaryRef options);

int main(int count, char **arguments) {
    setvbuf(stdout, NULL, _IONBF, 0);
    const Connection connection = SLSMainConnectionID();
    const CGRect screen = CGDisplayBounds(CGMainDisplayID());
    printf("window_check: connection %d display %u %.0fx%.0f\n", connection, CGMainDisplayID(), screen.size.width, screen.size.height);
    if (!connection) return 1;
    const CGRect frame = CGRectMake(0, 0, 400, 300);
    CFTypeRef region = NULL;
    Window window = 0;
    CGError error = CGSNewRegionWithRect(&frame, &region);
    if (!error) error = SLSNewWindow(connection, 2, 100, 80, region, &window);
    printf("window_check: window %u error %d\n", window, error);
    if (error) return 1;
    CGContextRef context = SLWindowContextCreate(connection, window, NULL);
    printf("window_check: context %s\n", context ? "made" : "missing");
    if (!context) return 1;
    const CGFloat colors[4][3] = {{1, 0, 0}, {0, 1, 0}, {0, 0, 1}, {1, 1, 0}};
    for (int field = 0; field < 4; ++field) {
        CGContextSetRGBFillColor(context, colors[field][0], colors[field][1], colors[field][2], 1);
        CGContextFillRect(context, CGRectMake(field * 100, 100, 100, 200));
    }
    for (int step = 0; step < 100; ++step) {
        CGContextSetRGBFillColor(context, step / 99.0, step / 99.0, step / 99.0, 1);
        CGContextFillRect(context, CGRectMake(step * 4, 0, 4, 100));
    }
    CGContextFlush(context);
    SLSSetWindowLevel(connection, window, 3);
    error = SLSOrderWindow(connection, window, 1, 0);
    printf("window_check: shown, error %d\n", error);
    sleep(count > 1 ? (unsigned)atoi(arguments[1]) : 60);
    return 0;
}
