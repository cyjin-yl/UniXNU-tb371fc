// SPDX-License-Identifier: BSD-2-Clause-Patent
// A status-only comparison in the caller's ordinary macOS user session.
#include <CoreFoundation/CoreFoundation.h>
#include <Security/Security.h>
#include <signal.h>
#include <stdio.h>
#include <unistd.h>
#include <uuid/uuid.h>

static void deadline(int sig) {
    (void)sig;
    _exit(124);
}

int main(int argc, char **argv) {
    (void)argv;
    if (argc != 1 || getuid() == 0 || getuid() != geteuid()) return 64;
    if (signal(SIGALRM, deadline) == SIG_ERR) return 125;

    uuid_t random_id;
    char text[37];
    uuid_generate_random(random_id);
    uuid_unparse_lower(random_id, text);
    CFStringRef nonce = CFStringCreateWithCString(NULL, text, kCFStringEncodingASCII);
    if (!nonce) return 125;

    // Both exact predicates use this run's UUID. No return keys are present.
    // Keep UI disabled on both routes, including builds with a legacy keychain.
    const void *keys[] = {
        kSecClass, kSecAttrService, kSecAttrAccount, kSecMatchLimit,
        kSecUseAuthenticationUI, kSecUseDataProtectionKeychain
    };
    int failures = 0;
    for (int dp = 0; dp <= 1; ++dp) {
        const void *values[] = {
            kSecClassGenericPassword, nonce, nonce, kSecMatchLimitOne,
            kSecUseAuthenticationUIFail, dp ? kCFBooleanTrue : kCFBooleanFalse
        };
        _Static_assert(sizeof(keys) == sizeof(values), "query fields must match");
        CFDictionaryRef query = CFDictionaryCreate(NULL, keys, values,
            sizeof(keys) / sizeof(keys[0]), &kCFTypeDictionaryKeyCallBacks,
            &kCFTypeDictionaryValueCallBacks);
        if (!query) {
            CFRelease(nonce);
            return 125;
        }
        alarm(15);
        OSStatus status = SecItemCopyMatching(query, NULL);
        alarm(0);
        CFRelease(query);
        printf("dp=%d status=%d\n", dp, (int)status);
        fflush(stdout);
        if (status != errSecItemNotFound) failures |= 1 << dp;
    }
    CFRelease(nonce);
    return failures;
}
