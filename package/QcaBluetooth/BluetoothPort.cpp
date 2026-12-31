// SPDX-License-Identifier: BSD-2-Clause-Patent
// The I/O Registry entry of the Bluetooth chip's serial line. bluetoothd looks for a service named "BLTH" (what Apple's own serial
// driver calls the line) to know that the chip is on a UART; without one it takes the chip for a PCIe one and tries to load it.
#include <IOKit/IOPlatformExpert.h>
#include <IOKit/IOService.h>

extern "C" bool bluetooth_port_publish(void);

bool bluetooth_port_publish(void) {
    IOService *const platform = IOService::getPlatform();
    IOService *port = platform ? OSTypeAlloc(IOService) : nullptr;
    if (!port || !port->init()) {
        OSSafeReleaseNULL(port);
        return false;
    }
    port->setName("BLTH");
    if (!port->attach(platform)) {
        port->release();
        return false;
    }
    port->registerService();
    return true;   // kept for good, like the device node
}
