/* SPDX-License-Identifier: BSD-2-Clause-Patent */
/* tablet-sensors: watches the cover through the sensor DSP (/dev/tb371fc-router) and tells the kernel (kern.tb_cover). */
#include "Hub.h"
#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <signal.h>
#include <spawn.h>
#include <stdio.h>
#include <string.h>
#include <sys/sysctl.h>
#include <sys/wait.h>
#include <unistd.h>

static int router;
static pthread_mutex_t lock = PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t lid_changed = PTHREAD_COND_INITIALIZER;
static bool stopping;

static int post(const void *message, size_t size)
{
    return write(router, message, size) == (ssize_t)size ? 0 : errno ? errno : EIO;
}
static void cover(bool closed)
{
    int value = closed;
    const int error = sysctlbyname("kern.tb_cover", NULL, NULL, &value, sizeof(value)) ? errno : 0;
    printf("cover %s%s%s\n", closed ? "closed" : "open", error ? ": " : "", error ? strerror(error) : "");
    pthread_cond_signal(&lid_changed);
}
static struct hub hub = {.send = post, .cover = cover};

/* Keep the backlight response immediate. Ask macOS to idle its display
 * separately so the lock screen can stop decoding video behind the cover. */
static int display_request(bool closed)
{
    char *sleep_args[] = {"/usr/bin/pmset", "displaysleepnow", NULL};
    char *wake_args[] = {"/usr/bin/caffeinate", "-u", "-t", "1", NULL};
    char **args = closed ? sleep_args : wake_args;
    char *environment[] = {"PATH=/usr/bin:/bin:/usr/sbin:/sbin", NULL};
    pid_t child;
    int error = posix_spawn(&child, args[0], NULL, NULL, args, environment);
    if (error) return error;

    int status;
    for (unsigned tick = 0; tick < 120; ++tick) {
        const pid_t result = waitpid(child, &status, WNOHANG);
        if (result == child) return WIFEXITED(status) && WEXITSTATUS(status) == 0 ? 0 : EIO;
        if (result < 0 && errno != EINTR) return errno;
        usleep(25000);
    }
    kill(child, SIGKILL);
    while (waitpid(child, &status, 0) < 0 && errno == EINTR) {}
    return ETIMEDOUT;
}

/* Sleep and wake requests run in order, outside the router lock. A service
 * loss clears the backlight override, but only a settled hall reading can
 * request a wake after a close. The initial open sample does nothing. */
static void *display(void *unused)
{
    bool closed = false;
    pthread_mutex_lock(&lock);
    while (!stopping) {
        if (!hub.known || hub.closed == closed) {
            pthread_cond_wait(&lid_changed, &lock);
            continue;
        }
        closed = hub.closed;
        pthread_mutex_unlock(&lock);
        const int error = display_request(closed);
        printf("display %s request: %s\n", closed ? "sleep" : "wake", error ? strerror(error) : "sent");
        pthread_mutex_lock(&lock);
    }
    pthread_mutex_unlock(&lock);
    return unused;
}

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
    pthread_t thread, display_thread;
    setlinebuf(stdout);
    /* The device appears when the DSP has started. */
    while ((router = open("/dev/tb371fc-router", O_RDWR | O_CLOEXEC)) < 0) {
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
    if (error) {
        printf("the sensor DSP: %s\n", strerror(error));
        return 1;
    }
    const int display_error = pthread_create(&display_thread, NULL, display, NULL);
    if (display_error) printf("display worker: %s\n", strerror(display_error));
    while (!error) {
        const ssize_t n = read(router, message, sizeof(message));
        if (n < 0 && errno == EINTR) continue;
        if (n <= 0) {
            error = n ? errno : ENXIO;
            break;
        }
        pthread_mutex_lock(&lock);
        const int failed = hub_receive(&hub, message, (size_t)n);
        pthread_mutex_unlock(&lock);
        if (failed) {
            printf("a message of %zd bytes: %s\n", n, strerror(failed));
        }
    }
    pthread_mutex_lock(&lock);
    stopping = true;
    pthread_cond_signal(&lid_changed);
    if (hub.closed) cover(false);
    pthread_mutex_unlock(&lock);
    if (!display_error) pthread_join(display_thread, NULL);
    printf("the sensor DSP: %s\n", strerror(error));
    return 1;
}
