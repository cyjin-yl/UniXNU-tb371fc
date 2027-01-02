// SPDX-License-Identifier: BSD-2-Clause-Patent
// The parts of AppKit that Pen Pad uses, for an SDK without AppKit's headers. Names and values are AppKit's public interface.
#import <Foundation/Foundation.h>

@class NSWindow, NSMenu, NSScreen;
typedef NS_ENUM(NSUInteger, NSEventType) {
    NSEventTypeLeftMouseDown = 1, NSEventTypeLeftMouseUp = 2, NSEventTypeLeftMouseDragged = 6,
    NSEventTypeTabletPoint = 23, NSEventTypeTabletProximity = 24, NSEventTypePressure = 34
};
typedef NS_ENUM(short, NSEventSubtype) {NSEventSubtypeTabletPoint = 1, NSEventSubtypeTabletProximity = 2};
typedef NS_OPTIONS(unsigned long long, NSEventMask) {
    NSEventMaskLeftMouseDown = 1ULL << NSEventTypeLeftMouseDown, NSEventMaskLeftMouseUp = 1ULL << NSEventTypeLeftMouseUp,
    NSEventMaskLeftMouseDragged = 1ULL << NSEventTypeLeftMouseDragged, NSEventMaskTabletPoint = 1ULL << NSEventTypeTabletPoint,
    NSEventMaskTabletProximity = 1ULL << NSEventTypeTabletProximity, NSEventMaskPressure = 1ULL << NSEventTypePressure
};
typedef NS_ENUM(NSInteger, NSApplicationActivationPolicy) {NSApplicationActivationPolicyRegular = 0};
typedef NS_ENUM(NSUInteger, NSLineCapStyle) {NSLineCapStyleRound = 1};
typedef NS_ENUM(NSUInteger, NSBackingStoreType) {NSBackingStoreBuffered = 2};
typedef NS_OPTIONS(NSUInteger, NSWindowStyleMask) {
    NSWindowStyleMaskTitled = 1, NSWindowStyleMaskClosable = 2, NSWindowStyleMaskMiniaturizable = 4, NSWindowStyleMaskResizable = 8
};

@interface NSEvent : NSObject
+ (id)addLocalMonitorForEventsMatchingMask:(NSEventMask)mask handler:(NSEvent *(^)(NSEvent *))handler;
+ (void)removeMonitor:(id)monitor;
@property (class, getter=isMouseCoalescingEnabled) BOOL mouseCoalescingEnabled;
@property (readonly) NSEventType type;
@property (readonly) NSEventSubtype subtype;
@property (readonly) NSTimeInterval timestamp;
@property (readonly) NSPoint locationInWindow, tilt;
@property (readonly) float pressure;
@property (readonly, getter=isEnteringProximity) BOOL enteringProximity;
@property (readonly) NSUInteger pointingDeviceType;
@property (readonly) NSInteger capabilityMask;
@end

@interface NSResponder : NSObject
@property (readonly) BOOL acceptsFirstResponder;
- (void)mouseDown:(NSEvent *)event;
- (void)mouseDragged:(NSEvent *)event;
- (void)mouseUp:(NSEvent *)event;
- (void)tabletPoint:(NSEvent *)event;
- (void)tabletProximity:(NSEvent *)event;
- (void)pressureChangeWithEvent:(NSEvent *)event;
@end

@interface NSView : NSResponder
- (instancetype)initWithFrame:(NSRect)frame;
- (BOOL)acceptsFirstMouse:(NSEvent *)event;
- (void)drawRect:(NSRect)dirty;
- (NSPoint)convertPoint:(NSPoint)point fromView:(NSView *)view;
- (void)setNeedsDisplayInRect:(NSRect)rect;
@property (getter=isOpaque, readonly) BOOL opaque;
@property BOOL needsDisplay;
@property (readonly, assign) NSWindow *window;
@end

@interface NSScreen : NSObject
@property (readonly) NSRect frame;
@end

@interface NSWindow : NSResponder
- (instancetype)initWithContentRect:(NSRect)rect styleMask:(NSWindowStyleMask)style backing:(NSBackingStoreType)backing defer:(BOOL)defer;
- (BOOL)makeFirstResponder:(NSResponder *)responder;
- (void)center;
- (void)makeKeyAndOrderFront:(id)sender;
- (NSPoint)convertPointToScreen:(NSPoint)point;
@property (readonly) NSScreen *screen;
@property (readonly, getter=isKeyWindow) BOOL keyWindow;
@property (copy) NSString *title, *subtitle;
@property (strong) NSView *contentView;
@end

@interface NSColor : NSObject
@property (class, readonly, strong) NSColor *textBackgroundColor, *textColor;
- (NSColor *)colorWithAlphaComponent:(CGFloat)alpha;
- (void)setFill;
- (void)setStroke;
@end

@interface NSBezierPath : NSObject
+ (NSBezierPath *)bezierPath;
- (void)moveToPoint:(NSPoint)point;
- (void)lineToPoint:(NSPoint)point;
- (void)stroke;
@property NSLineCapStyle lineCapStyle;
@property CGFloat lineWidth;
@property (readonly) NSRect bounds;
@end

@interface NSMenuItem : NSObject
@property (strong) NSMenu *submenu;
@end

@interface NSMenu : NSObject
- (NSMenuItem *)addItemWithTitle:(NSString *)title action:(SEL)action keyEquivalent:(NSString *)key;
@end

@protocol NSApplicationDelegate <NSObject>
@end

@interface NSApplication : NSResponder
@property (class, readonly, strong) NSApplication *sharedApplication;
@property NSApplicationActivationPolicy activationPolicy;
@property (weak) id<NSApplicationDelegate> delegate;
@property (strong) NSMenu *mainMenu;
- (void)activateIgnoringOtherApps:(BOOL)flag;
- (void)run;
- (void)terminate:(id)sender;
@end

FOUNDATION_EXPORT void NSRectFill(NSRect rect);
