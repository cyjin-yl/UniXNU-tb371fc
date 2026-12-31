/* SPDX-License-Identifier: BSD-2-Clause-Patent */
/* tablet-sensors: watches the cover through the sensor DSP (/dev/tb371fc-router) and tells the kernel (kern.tb_cover). */
#include "Hub.h"
#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <stdio.h>
#include <string.h>
#include <sys/sysctl.h>
#include <unistd.h>

static int router;
static pthread_mutex_t lock = PTHREAD_MUTEX_INITIALIZER;

static int post(const void *message, size_t size)
{
    return write(router, message, size) == (ssize_t)size ? 0 : errno ? errno : EIO;
}
static void cover(bool closed)
{
    int value = closed;
    const int error = sysctlbyname("kern.tb_cover", NULL, NULL, &value, sizeof(value)) ? errno : 0;
    printf("cover %s%s%s\n", closed ? "closed" : "open", error ? ": " : "", error ? strerror(error) : "");
}
static struct hub hub = {.send = post, .cover = cover};

static void *again(void *unused)
{
    for (unsigned pause = 5;; pause = pause < 60 ? pause * 2 : 60) {
        sleep(pause);
        pthread_mutex_lock(&lock);
        hub_ask(&hub);
        pthread_mutex_unlock(&lock);
    }
    return unused;
}

int main(void)
{
    static uint8_t message[HUB_LARGEST];
    pthread_t thread;
    setlinebuf(stdout);
    /* The device appears when the DSP has started. */
    while ((router = open("/dev/tb371fc-router", O_RDWR)) < 0) {
        if (errno != ENOENT && errno != ENXIO) {
            perror("/dev/tb371fc-router");
            return 1;
        }
        sleep(2);
    }
    int error = hub_hello(&hub);
    if (!error) {
        error = pthread_create(&thread, NULL, again, NULL);
    }
    while (!error) {
        const ssize_t n = read(router, message, sizeof(message));
        if (n < 0) {
            error = errno;
            break;
        }
        pthread_mutex_lock(&lock);
        const int failed = hub_receive(&hub, message, (size_t)n);
        pthread_mutex_unlock(&lock);
        if (failed) {
            printf("a message of %zd bytes: %s\n", n, strerror(failed));
        }
    }
    if (hub.closed) {
        cover(false);
    }
    printf("the sensor DSP: %s\n", strerror(error));
    return 1;
}
