// SPDX-License-Identifier: BSD-2-Clause-Patent
// Exercise Security.framework in the logged-in session with transient keys.
#include <CoreFoundation/CoreFoundation.h>
#include <Security/Security.h>
#include <signal.h>
#include <stdbool.h>
#include <stdio.h>
#include <unistd.h>

static void timed_out(int signal_number) {
    (void)signal_number;
    _exit(124);
}

static bool check_key(bool enclave) {
    const char *provider = enclave ? "secure_enclave" : "default";
    printf("key_check provider=%s begin\n", provider);
    fflush(stdout);
    alarm(30);
    const int bits = 256;
    CFNumberRef size = CFNumberCreate(NULL, kCFNumberIntType, &bits);
    if (!size) return false;
    const void *keys[] = {
        kSecAttrKeyType, kSecAttrKeySizeInBits, kSecAttrIsPermanent, kSecAttrTokenID
    };
    const void *values[] = {
        kSecAttrKeyTypeECSECPrimeRandom, size, kCFBooleanFalse, kSecAttrTokenIDSecureEnclave
    };
    CFDictionaryRef attributes = CFDictionaryCreate(NULL, keys, values, enclave ? 4 : 3,
                                                   &kCFTypeDictionaryKeyCallBacks,
                                                   &kCFTypeDictionaryValueCallBacks);
    CFRelease(size);
    if (!attributes) return false;

    CFErrorRef error = NULL;
    SecKeyRef private_key = SecKeyCreateRandomKey(attributes, &error);
    CFRelease(attributes);
    SecKeyRef public_key = private_key ? SecKeyCopyPublicKey(private_key) : NULL;
    const char *stage = private_key ? "public" : "generate";
    bool verified = false;
    if (public_key) {
        static const UInt8 message[] = "TB371FC transient key check";
        CFDataRef data = CFDataCreate(NULL, message, sizeof(message) - 1);
        stage = "message";
        if (data) {
            SecKeyAlgorithm algorithm = kSecKeyAlgorithmECDSASignatureMessageX962SHA256;
            stage = "sign";
            CFDataRef signature = SecKeyCreateSignature(private_key, algorithm, data, &error);
            if (signature) {
                stage = "verify";
                verified = SecKeyVerifySignature(public_key, algorithm, data, signature, &error);
                CFRelease(signature);
            }
            CFRelease(data);
        }
        CFRelease(public_key);
    }
    printf("key_check provider=%s stage=%s verified=%d error=%ld\n",
           provider, stage, verified, error ? (long)CFErrorGetCode(error) : 0L);
    if (error) CFRelease(error);
    if (private_key) CFRelease(private_key);
    alarm(0);
    return verified;
}

int main(void) {
    if (signal(SIGALRM, timed_out) == SIG_ERR) return 125;
    bool local = check_key(false);
    bool hardware = check_key(true);
    return (local ? 0 : 1) | (hardware ? 0 : 2);
}
