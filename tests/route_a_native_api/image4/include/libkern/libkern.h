#ifndef IMAGE4_V2_TEST_LIBKERN_H
#define IMAGE4_V2_TEST_LIBKERN_H
#include <stddef.h>
#include <stdint.h>
#include <stdbool.h>
#ifndef __has_feature
#define __has_feature(x) 0
#endif
void panic(const char *, ...) __attribute__((noreturn));
#endif
