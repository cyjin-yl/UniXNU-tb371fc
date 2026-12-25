/* SPDX-License-Identifier: BSD-2-Clause-Patent
 * symbol_check [NAME...]: asks CoreUI and then AppKit for system symbols and says each step. AppKit ends a program when a
 * symbol of its own has no picture, so each name of AppKit is asked for in a child. Run by hand in the guest. */
#import <Foundation/Foundation.h>
#include <CoreGraphics/CoreGraphics.h>
#include <dlfcn.h>
#include <spawn.h>
#include <stdio.h>
#include <sys/wait.h>
#include <unistd.h>

@interface NSObject (SymbolCheck)
- (id)initWithURL:(NSURL *)url error:(NSError **)error;
- (id)namedVectorGlyphWithName:(NSString *)name scaleFactor:(double)scale deviceIdiom:(long)idiom layoutDirection:(long)direction
                     glyphSize:(long)size glyphWeight:(long)weight glyphPointSize:(double)points appearanceName:(NSString *)appearance;
- (id)namedVectorGlyphWithName:(NSString *)name scaleFactor:(double)scale deviceIdiom:(long)idiom layoutDirection:(long)direction
                     glyphSize:(long)size glyphWeight:(long)weight glyphPointSize:(double)points appearanceName:(NSString *)appearance
                        locale:(NSLocale *)locale;
+ (id)defaultUICatalogForBundle:(NSBundle *)bundle;
+ (id)infoForName:(NSString *)name allowsPrivate:(BOOL)allowed locale:(NSLocale *)locale;
- (NSArray *)NS_appearanceNamesForVectorGlyphWithName:(NSString *)name;
- (NSArray *)appearanceNames;
- (NSString *)name;
- (NSArray *)allImageNames;
- (CGImageRef)image;
+ (id)imageWithSystemSymbolName:(NSString *)name accessibilityDescription:(NSString *)text;
+ (id)imageNamed:(NSString *)name;
- (CGImageRef)CGImageForProposedRect:(CGRect *)rect context:(id)context hints:(id)hints;
@end

extern char **environ;

static id glyph(id catalog, NSString *name, NSString *appearance, NSLocale *locale) {
    return [catalog namedVectorGlyphWithName:name scaleFactor:1 deviceIdiom:0 layoutDirection:5 glyphSize:2 glyphWeight:4
                              glyphPointSize:13 appearanceName:appearance locale:locale];
}

/* the way AppKit takes: name of the asset, catalog of the bundle, appearances, picture for the locale */
static void route(NSString *name) {
    Class bundles = NSClassFromString(@"SFSCoreGlyphsBundle");
    NSBundle *bundle = [bundles performSelector:@selector(public)];
    id info = [NSClassFromString(@"SFSSymbolAssetInfo") infoForName:name allowsPrivate:NO locale:nil];
    NSString *asset = [info name];
    id catalog = [NSClassFromString(@"CUICatalog") defaultUICatalogForBundle:bundle];
    printf("symbol_check: route %s bundle %s info %s asset %s catalog %s\n", name.UTF8String, bundle.bundlePath.UTF8String,
           info ? "found" : "missing", asset.UTF8String, catalog ? "open" : "missing");
    printf("symbol_check:   appearances %s, of the symbol %s\n", [[catalog appearanceNames] componentsJoinedByString:@" "].UTF8String,
           [[catalog NS_appearanceNamesForVectorGlyphWithName:asset] componentsJoinedByString:@" "].UTF8String);
    NSLocale *current = [NSLocale currentLocale];
    printf("symbol_check:   no locale %s, %s %s, en_US %s\n", glyph(catalog, asset, nil, nil) ? "found" : "missing",
           current.localeIdentifier.UTF8String, glyph(catalog, asset, nil, current) ? "found" : "missing",
           glyph(catalog, asset, nil, [NSLocale localeWithLocaleIdentifier:@"en_US"]) ? "found" : "missing");
}

static void appkit(NSString *name) {
    Class image = NSClassFromString(@"NSImage");
    id found = [image imageNamed:name];
    if (!found) found = [image imageWithSystemSymbolName:name accessibilityDescription:nil];
    printf("symbol_check: AppKit %s %s", name.UTF8String, found ? "found" : "missing");
    CGImageRef picture = found ? [found CGImageForProposedRect:NULL context:nil hints:nil] : NULL;
    printf(", picture %zux%zu\n", picture ? CGImageGetWidth(picture) : 0, picture ? CGImageGetHeight(picture) : 0);
}

int main(int count, char **arguments) {
    @autoreleasepool {
        setvbuf(stdout, NULL, _IONBF, 0);
        dlopen("/System/Library/Frameworks/AppKit.framework/AppKit", RTLD_NOW);
        if (count == 3 && !strcmp(arguments[1], "--appkit")) { appkit(@(arguments[2])); return 0; }
        NSMutableArray *names = [NSMutableArray array];
        for (int i = 1; i < count; ++i) [names addObject:@(arguments[i])];
        if (!names.count) [names addObjectsFromArray:@[ @"lock.fill", @"xmark.circle.fill", @"questionmark.circle", @"arrow.right.circle" ]];
        NSString *root = @"/System/Library/PrivateFrameworks/SFSymbols.framework/Versions/A/Resources";
        printf("symbol_check: framework bundle %s\n",
               [NSBundle bundleForClass:NSClassFromString(@"SFSCoreGlyphsBundle") ?: [NSObject class]].bundlePath.UTF8String);
        for (NSString *kind in @[ @"CoreGlyphs", @"CoreGlyphsPrivate" ]) {
            NSString *path = [NSString stringWithFormat:@"%@/%@.bundle/Contents/Resources/Assets.car", root, kind];
            NSError *error = nil;
            id catalog = [[NSClassFromString(@"CUICatalog") alloc] initWithURL:[NSURL fileURLWithPath:path] error:&error];
            printf("symbol_check: %s catalog %s names %lu %s\n", kind.UTF8String, catalog ? "open" : "missing",
                   (unsigned long)[catalog allImageNames].count, error.description.UTF8String ?: "");
            for (NSString *name in names) {
                id picked = [catalog namedVectorGlyphWithName:name scaleFactor:1 deviceIdiom:0 layoutDirection:5 glyphSize:2
                                                   glyphWeight:4 glyphPointSize:13 appearanceName:nil];
                CGImageRef picture = picked ? [picked image] : NULL;
                printf("symbol_check:  %s %s, picture %zux%zu\n", name.UTF8String, picked ? "found" : "missing",
                       picture ? CGImageGetWidth(picture) : 0, picture ? CGImageGetHeight(picture) : 0);
            }
        }
        for (NSString *name in names) route(name);
        [names addObjectsFromArray:@[ @"NSStopProgressFreestandingTemplate", @"NSGoRightTemplate", @"NSGoForwardTemplate",
                                      @"NSLockLockedTemplate", @"NSActionTemplate", @"NSCaution", @"NSInfo" ]];
        for (NSString *name in names) {
            char *next[] = {arguments[0], "--appkit", (char *)name.UTF8String, NULL};
            pid_t child;
            int status = 0;
            if (posix_spawn(&child, arguments[0], NULL, NULL, next, environ)) continue;
            waitpid(child, &status, 0);
            if (status) printf("symbol_check: AppKit %s ended with status %#x\n", name.UTF8String, status);
        }
    }
    return 0;
}
