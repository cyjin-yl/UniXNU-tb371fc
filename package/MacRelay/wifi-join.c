// SPDX-License-Identifier: BSD-2-Clause-Patent
// Joins a Wi-Fi network: two lines on standard input, its name and its password. sysctl(8) would take them as an argument, which every
// user of the machine can read in the list of processes.
#include <stdio.h>
#include <string.h>
#include <sys/sysctl.h>

int main(void) {
    char text[200];
    size_t length = fread(text, 1, sizeof(text) - 1, stdin);
    if (!length || !feof(stdin)) return 2;
    while (length && text[length - 1] == '\n') --length;
    text[length] = 0;
    const int error = sysctlbyname("debug.tb371fc_wifi_join", NULL, NULL, text, length + 1);
    memset_s(text, sizeof(text), 0, sizeof(text));
    if (error) perror("wifi-join");
    return error ? 1 : 0;
}
