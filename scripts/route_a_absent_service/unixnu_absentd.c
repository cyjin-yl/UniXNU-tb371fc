/* The stand-in for a launchd service that cannot run on this board (the kernel's deny-exec and exec-stand-in boot arguments).
 *
 * The kernel starts this program in place of the denied one, with the denied one's arguments and launchd job. It takes the job's Mach
 * services and closes every connection, so a client learns at once that the service is not there. It answers no request and makes up no
 * result. Without it launchd keeps the clients' requests queued for a daemon that never comes, and they wait for ever. */
#include <dispatch/dispatch.h>
#include <stdio.h>
#include <string.h>
#include <xpc/xpc.h>

static const struct {const char *program, *service;} services[] = {
    {"mobileactivationd", "com.apple.mobileactivationd"},
    {"cryptexd", "com.apple.security.cryptexd"},
    {"cryptexd", "com.apple.security.cryptex.xpc"},
};

int main(int argc, char **argv) {
    const char *name = argc ? strrchr(argv[0], '/') : NULL;
    unsigned taken = 0;
    name = name ? name + 1 : argc ? argv[0] : "";
    for (size_t i = 0; i < sizeof services / sizeof *services; ++i) {
        if (strcmp(name, services[i].program)) continue;
        xpc_connection_t listener = xpc_connection_create_mach_service(services[i].service, NULL, XPC_CONNECTION_MACH_SERVICE_LISTENER);
        xpc_connection_set_event_handler(listener, ^(xpc_object_t peer) {
            if (xpc_get_type(peer) != XPC_TYPE_CONNECTION) return;
            xpc_connection_set_event_handler(peer, ^(xpc_object_t event) {(void)event;});
            xpc_connection_resume(peer);
            xpc_connection_cancel(peer);
        });
        xpc_connection_resume(listener);
        ++taken;
    }
    if (!taken) {
        fprintf(stderr, "unixnu-absentd: no services known for %s\n", name);
        return 64;
    }
    dispatch_main();
}
