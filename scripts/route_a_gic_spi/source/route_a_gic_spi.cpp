/* SPDX-License-Identifier: MIT */
/*
 * Route A: an IOInterruptController for device-tree GIC nodes that are not
 * the master interrupt controller, on the native GICv3 target.
 *
 * What macOS drivers need from such a node is narrow: a controller
 * registered under the node's InterruptControllerName whose vector numbers
 * are GIC INTIDs. AppleVirtualPlatformPCIEMSIController looks one up that
 * way. It forwards registerInterrupt, enableInterrupt and disableInterrupt
 * to it unchanged. The device specifiers it writes hold the v2m frame's SPI
 * base plus the vector index, that is, the INTID that a SETSPI write raises.
 *
 * Who delivers the interrupt: on the native GICv3 target the kernel owns
 * Group 0 (pe_init_fiq makes the virtual timer a Group 0 FIQ), and ArmCpu
 * runs with armcpu-skip-gic=1, so nothing configures or acknowledges Group 1
 * there. This controller therefore owns its SPIs in the node's distributor:
 * each is configured as a Group 0 edge routed to the boot CPU, and arrives
 * as an FIQ. sleh_fiq (build fix native-gicv3-fiq-spi) acknowledges
 * ICC_IAR0_EL1, hands INTIDs 32-1019 to gic_v3_fiq_spi_handler, which this
 * controller sets, and writes the EOI after it returns. Apple's
 * AppleARMGICv3 would take the whole GIC, timer included.
 *
 * Vectors are edge-triggered, because the only source is a v2m SETSPI write.
 * An SPI is configured when its vector is first registered and stays
 * configured; unregistering a vector masks it. Once published, the
 * controller is held by the platform expert's controller table and is never
 * freed.
 *
 * sleh_fiq has acknowledged an interrupt before dispatch() runs, so an edge
 * that arrives while its vector is soft-disabled is already consumed:
 * masking the SPI keeps only later edges. dispatch() records such an edge,
 * and enableVector() sets the SPI pending again in the distributor
 * (GICD_ISPENDR, write-one-to-set) before it unmasks it, so the edge is
 * delivered once the vector is enabled.
 */
#if defined(XNU_ROUTE_A_TB371FC_BOARD_HW) && XNU_ROUTE_A_TB371FC_BOARD_HW

#include <IOKit/IOInterruptController.h>
#include <IOKit/IOInterrupts.h>
#include <IOKit/IOLib.h>
#include <IOKit/IOMemoryDescriptor.h>
#include <IOKit/IOPlatformExpert.h>
#include <IOKit/IOService.h>
#include <libkern/c++/OSData.h>
#include <libkern/c++/OSSymbol.h>
#include <pexpert/pexpert.h>
#include <string.h>

extern "C" {
void RouteAGicSpiControllerPublish(IOService *nub, const OSSymbol *name);
}

static bool
isGicNode(IOService *nub)
{
	OSData *compatible = OSDynamicCast(OSData, nub->getProperty("compatible"));
	static const char kGic[] = "ARM,gicv3";
	return compatible != nullptr && compatible->getLength() >= sizeof(kGic) &&
	       memcmp(compatible->getBytesNoCopy(), kGic, sizeof(kGic)) == 0;
}

#if defined(XNU_NATIVE_GICV3) && XNU_NATIVE_GICV3

#include <arm/cpu_topology.h>

extern "C" {
/* osfmk/arm64/sleh.c, build fix native-gicv3-fiq-spi. */
extern void (*volatile gic_v3_fiq_spi_handler)(uint32_t intid);
}

namespace {
constexpr IOInterruptVectorNumber kFirstSpi = 32;
constexpr IOInterruptVectorNumber kSpiLimit = 1020;
constexpr unsigned kSpiWords = (kSpiLimit + 31) / 32;
/* GICv3 distributor registers (Arm IHI 0069). */
constexpr IOByteCount kControl = 0x000;       /* GICD_CTLR */
constexpr IOByteCount kGroup = 0x080;         /* GICD_IGROUPR<n>, one bit each */
constexpr IOByteCount kSetEnable = 0x100;     /* GICD_ISENABLER<n> */
constexpr IOByteCount kClearEnable = 0x180;   /* GICD_ICENABLER<n> */
constexpr IOByteCount kSetPending = 0x200;    /* GICD_ISPENDR<n> */
constexpr IOByteCount kPriority = 0x400;      /* GICD_IPRIORITYR<n>, one byte each */
constexpr IOByteCount kConfig = 0xc00;        /* GICD_ICFGR<n>, two bits each */
constexpr IOByteCount kGroupModifier = 0xd00; /* GICD_IGRPMODR<n> */
constexpr IOByteCount kRouter = 0x6000;       /* GICD_IROUTER<n>, 64 bits each */
constexpr IOByteCount kDistributorMinimum = kRouter + 8 * kSpiLimit;
/* Above pe_init_fiq's ICC_PMR_EL1 of 0xff, so it is never masked by priority. */
constexpr uint8_t kSpiPriority = 0xa0;
}

class RouteAGicSpiController : public IOInterruptController
{
	OSDeclareDefaultStructors(RouteAGicSpiController);

public:
	bool initWithNub(IOService *nub, const OSSymbol *name);

	IOReturn registerInterrupt(IOService *nub, int source, void *target,
	    IOInterruptHandler handler, void *refCon) APPLE_KEXT_OVERRIDE;
	IOReturn unregisterInterrupt(IOService *nub, int source) APPLE_KEXT_OVERRIDE;
	IOReturn getInterruptType(IOService *nub, int source, int *interruptType) APPLE_KEXT_OVERRIDE;
	IOReturn enableInterrupt(IOService *nub, int source) APPLE_KEXT_OVERRIDE;
	IOReturn disableInterrupt(IOService *nub, int source) APPLE_KEXT_OVERRIDE;
	IOReturn causeInterrupt(IOService *nub, int source) APPLE_KEXT_OVERRIDE;

	int getVectorType(IOInterruptVectorNumber vectorNumber, IOInterruptVector *vector) APPLE_KEXT_OVERRIDE;
	void disableVectorHard(IOInterruptVectorNumber vectorNumber, IOInterruptVector *vector) APPLE_KEXT_OVERRIDE;
	void enableVector(IOInterruptVectorNumber vectorNumber, IOInterruptVector *vector) APPLE_KEXT_OVERRIDE;

protected:
	void free() APPLE_KEXT_OVERRIDE;

private:
	static void fiqSpi(uint32_t intid);
	static bool vectorFor(IOService *nub, int source, IOInterruptVectorNumber *number);
	void dispatch(IOInterruptVectorNumber number);
	IOReturn attach(IOInterruptVectorNumber number);
	IOReturn mapDistributor();
	uint32_t read32(IOByteCount offset) const;
	void write32(IOByteCount offset, uint32_t value);
	void mask(IOInterruptVectorNumber number, bool masked);
	void setPending(IOInterruptVectorNumber number);

	IOService *gicNub;
	IOMemoryMap *distributorMap;
	volatile uint8_t *distributor;
	uint64_t bootRoute;
	IOLock *attachLock;
	uint32_t attached[kSpiWords];
	uint32_t consumed[kSpiWords];
};

OSDefineMetaClassAndStructors(RouteAGicSpiController, IOInterruptController);

/* The controller whose distributor the FIQ hook serves; set with the hook. */
static RouteAGicSpiController *gFiqOwner;

bool
RouteAGicSpiController::initWithNub(IOService *nub, const OSSymbol *name)
{
	if (!IOService::init()) {
		return false;
	}
	nub->retain();
	gicNub = nub;
	attachLock = IOLockAlloc();
	vectors = IONewZero(IOInterruptVector, kSpiLimit);
	if (attachLock == nullptr || vectors == nullptr) {
		return false;
	}
	setProperty("InterruptControllerName", (OSObject *)name);
	return true;
}

void
RouteAGicSpiController::free()
{
	/* Only reached when initWithNub() fails: nothing is attached yet. */
	if (vectors != nullptr) {
		for (IOInterruptVectorNumber number = 0; number < kSpiLimit; number++) {
			if (vectors[number].interruptLock != nullptr) {
				IOLockFree(vectors[number].interruptLock);
			}
		}
		IODelete(vectors, IOInterruptVector, kSpiLimit);
		vectors = nullptr;
	}
	if (attachLock != nullptr) {
		IOLockFree(attachLock);
		attachLock = nullptr;
	}
	if (gicNub != nullptr) {
		gicNub->release();
		gicNub = nullptr;
	}
	IOInterruptController::free();
}

uint32_t
RouteAGicSpiController::read32(IOByteCount offset) const
{
	return *(volatile uint32_t *)(distributor + offset);
}

void
RouteAGicSpiController::write32(IOByteCount offset, uint32_t value)
{
	*(volatile uint32_t *)(distributor + offset) = value;
}

/* Usable from FIQ context: one write-one-to-set or write-one-to-clear store. */
void
RouteAGicSpiController::mask(IOInterruptVectorNumber number, bool masked)
{
	write32((masked ? kClearEnable : kSetEnable) + 4 * (number / 32), 1U << (number % 32));
	__asm__ volatile ("dsb sy" ::: "memory");
}

/* Usable from FIQ context: one write-one-to-set store. */
void
RouteAGicSpiController::setPending(IOInterruptVectorNumber number)
{
	__asm__ volatile ("dsb ishst" ::: "memory");
	write32(kSetPending + 4 * (number / 32), 1U << (number % 32));
	__asm__ volatile ("dsb sy" ::: "memory");
}

/* The base class indexes vectors[] by the specifier's first word unchecked. */
bool
RouteAGicSpiController::vectorFor(IOService *nub, int source, IOInterruptVectorNumber *number)
{
	if (nub == nullptr || nub->_interruptSources == nullptr ||
	    source < 0 || source >= nub->_numInterruptSources) {
		return false;
	}
	OSData *data = nub->_interruptSources[source].vectorData;
	if (data == nullptr || data->getLength() < sizeof(IOInterruptVectorNumber)) {
		return false;
	}
	IOInterruptVectorNumber value = *(const IOInterruptVectorNumber *)data->getBytesNoCopy();
	if (value < kFirstSpi || value >= kSpiLimit) {
		return false;
	}
	*number = value;
	return true;
}

/*
 * Called with attachLock held, in thread context, before the first SPI is
 * configured. The node's first "reg" entry is its distributor. The nub may
 * have matched no driver, so its addressing may not be resolved yet. The
 * FIQ hook is set once the mapping exists, and only if no one else set it.
 */
IOReturn
RouteAGicSpiController::mapDistributor()
{
	if (distributor != nullptr) {
		return kIOReturnSuccess;
	}
	const ml_topology_info_t *topology = ml_get_topology_info();
	if (topology == nullptr || topology->boot_cpu == nullptr) {
		IOLog("RouteAGicSpiController: no boot CPU to route SPIs to\n");
		return kIOReturnNotReady;
	}
	if (gicNub->getDeviceMemoryCount() == 0) {
		(void)gicNub->getResources();
	}
	IOMemoryMap *map = gicNub->mapDeviceMemoryWithIndex(0, kIOMapInhibitCache);
	if (map == nullptr) {
		IOLog("RouteAGicSpiController: %s has no distributor mapping\n", gicNub->getName());
		return kIOReturnNoResources;
	}
	if (map->getLength() < kDistributorMinimum) {
		IOLog("RouteAGicSpiController: %s distributor is 0x%llx bytes\n", gicNub->getName(),
		    (unsigned long long)map->getLength());
		map->release();
		return kIOReturnNoResources;
	}
	void (*expected)(uint32_t) = nullptr;
	if (!__atomic_compare_exchange_n(&gic_v3_fiq_spi_handler, &expected, &fiqSpi, false,
	    __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE) && expected != &fiqSpi) {
		IOLog("RouteAGicSpiController: the FIQ SPI path already has another handler\n");
		map->release();
		return kIOReturnExclusiveAccess;
	}
	distributorMap = map;
	distributor = (volatile uint8_t *)map->getVirtualAddress();
	/* IROUTER: Aff2.Aff1.Aff0 of the boot CPU, Interrupt_Routing_Mode 0. */
	bootRoute = topology->boot_cpu->phys_id & 0x00ffffffU;
	__atomic_store_n(&gFiqOwner, this, __ATOMIC_RELEASE);
	return kIOReturnSuccess;
}

/* Called with attachLock held. The SPI is left masked. */
IOReturn
RouteAGicSpiController::attach(IOInterruptVectorNumber number)
{
	const uint32_t bit = 1U << (number % 32);
	if (__atomic_load_n(&attached[number / 32], __ATOMIC_ACQUIRE) & bit) {
		return kIOReturnSuccess;
	}
	IOReturn mapped = mapDistributor();
	if (mapped != kIOReturnSuccess) {
		return mapped;
	}
	IOInterruptVector *vector = &vectors[number];
	if (vector->interruptLock == nullptr) {
		vector->interruptLock = IOLockAlloc();
		if (vector->interruptLock == nullptr) {
			return kIOReturnNoMemory;
		}
	}
	const IOByteCount word = 4 * (number / 32);
	mask(number, true);
	write32(kGroup + word, read32(kGroup + word) & ~bit);
	write32(kGroupModifier + word, read32(kGroupModifier + word) & ~bit);
	distributor[kPriority + number] = kSpiPriority;
	const IOByteCount config = kConfig + 4 * (number / 16);
	write32(config, read32(config) | (2U << ((number % 16) * 2)));
	*(volatile uint64_t *)(distributor + kRouter + 8 * number) = bootRoute;
	__asm__ volatile ("dsb sy" ::: "memory");
	/* Until the base class fills the vector in, dispatch() only masks. */
	vector->interruptDisabledSoft = 1;
	__atomic_fetch_or(&attached[number / 32], bit, __ATOMIC_RELEASE);
	IOLog("RouteAGicSpiController: INTID %u is a Group 0 edge for CPU 0x%llx (GICD_CTLR 0x%x)\n",
	    number, (unsigned long long)bootRoute, read32(kControl));
	return kIOReturnSuccess;
}

/* sleh_fiq calls this with the INTID it acknowledged, and EOIs it afterwards. */
void
RouteAGicSpiController::fiqSpi(uint32_t intid)
{
	RouteAGicSpiController *owner = __atomic_load_n(&gFiqOwner, __ATOMIC_ACQUIRE);
	if (owner == nullptr || intid >= kSpiLimit) {
		return;
	}
	if (!(__atomic_load_n(&owner->attached[intid / 32], __ATOMIC_ACQUIRE) & (1U << (intid % 32)))) {
		/* Only this controller makes SPIs Group 0; keep a stray one off. */
		owner->mask(intid, true);
		return;
	}
	owner->dispatch(intid);
}

/*
 * Counts of the two rare paths of the soft-disable replay, for the MSI
 * self-test below: edges taken while soft-disabled, and replays pended on
 * enable. Only those paths touch them.
 */
static uint32_t gSoftDisabledEdges;
static uint32_t gReplays;

void
RouteAGicSpiController::dispatch(IOInterruptVectorNumber number)
{
	IOInterruptVector *vector = &vectors[number];

	vector->interruptActive = 1;
	OSMemoryBarrier();
	if (!vector->interruptDisabledSoft && vector->handler != nullptr) {
		timeStampInterruptHandlerStart(number, vector);
		vector->handler(vector->target, vector->refCon, vector->nub, vector->source);
		timeStampInterruptHandlerEnd(number, vector);
	} else {
		/*
		 * sleh_fiq has already acknowledged this edge. Record it for
		 * enableVector() before marking the vector hard-disabled, which is
		 * what makes enableInterrupt() call enableVector().
		 */
		__atomic_fetch_or(&consumed[number / 32], 1U << (number % 32), __ATOMIC_RELEASE);
		vector->interruptDisabledHard = 1;
		mask(number, true);
		__atomic_fetch_add(&gSoftDisabledEdges, 1, __ATOMIC_RELEASE);
	}
	vector->interruptActive = 0;
}

IOReturn
RouteAGicSpiController::registerInterrupt(IOService *nub, int source, void *target,
    IOInterruptHandler handler, void *refCon)
{
	IOInterruptVectorNumber number;
	if (!vectorFor(nub, source, &number)) {
		IOLog("RouteAGicSpiController: %s source %d has no SPI vector\n",
		    nub != nullptr ? nub->getName() : "(null)", source);
		return kIOReturnBadArgument;
	}
	IOLockLock(attachLock);
	IOReturn result = attach(number);
	IOLockUnlock(attachLock);
	if (result != kIOReturnSuccess) {
		IOLog("RouteAGicSpiController: INTID %u attach failed 0x%x\n", number, result);
		return result;
	}
	return IOInterruptController::registerInterrupt(nub, source, target, handler, refCon);
}

IOReturn
RouteAGicSpiController::unregisterInterrupt(IOService *nub, int source)
{
	IOInterruptVectorNumber number;
	if (!vectorFor(nub, source, &number)) {
		return kIOReturnBadArgument;
	}
	if (vectors[number].interruptLock == nullptr) {
		return kIOReturnSuccess;
	}
	return IOInterruptController::unregisterInterrupt(nub, source);
}

IOReturn
RouteAGicSpiController::getInterruptType(IOService *nub, int source, int *interruptType)
{
	IOInterruptVectorNumber number;
	if (!vectorFor(nub, source, &number)) {
		return kIOReturnBadArgument;
	}
	return IOInterruptController::getInterruptType(nub, source, interruptType);
}

IOReturn
RouteAGicSpiController::enableInterrupt(IOService *nub, int source)
{
	IOInterruptVectorNumber number;
	if (!vectorFor(nub, source, &number) || !vectors[number].interruptRegistered) {
		return kIOReturnBadArgument;
	}
	return IOInterruptController::enableInterrupt(nub, source);
}

IOReturn
RouteAGicSpiController::disableInterrupt(IOService *nub, int source)
{
	IOInterruptVectorNumber number;
	if (!vectorFor(nub, source, &number) || !vectors[number].interruptRegistered) {
		return kIOReturnBadArgument;
	}
	return IOInterruptController::disableInterrupt(nub, source);
}

IOReturn
RouteAGicSpiController::causeInterrupt(IOService *nub, int source)
{
	IOInterruptVectorNumber number;
	if (!vectorFor(nub, source, &number) || !vectors[number].interruptRegistered) {
		return kIOReturnBadArgument;
	}
	setPending(number);
	return kIOReturnSuccess;
}

int
RouteAGicSpiController::getVectorType(IOInterruptVectorNumber, IOInterruptVector *)
{
	return kIOInterruptTypeEdge;
}

void
RouteAGicSpiController::disableVectorHard(IOInterruptVectorNumber vectorNumber, IOInterruptVector *)
{
	mask(vectorNumber, true);
}

void
RouteAGicSpiController::enableVector(IOInterruptVectorNumber vectorNumber, IOInterruptVector *)
{
	const uint32_t bit = 1U << (vectorNumber % 32);
	if (__atomic_fetch_and(&consumed[vectorNumber / 32], ~bit, __ATOMIC_ACQUIRE) & bit) {
		/* Pended while still masked: it is taken once the SPI is unmasked. */
		setPending(vectorNumber);
		__atomic_fetch_add(&gReplays, 1, __ATOMIC_RELEASE);
	}
	mask(vectorNumber, false);
}

/*
 * MSI self-test, only with the boot-arg route-a-msi-selftest=1, for QEMU's
 * edu test device (1234:11e8) on the paravirtual PCIe lane. Nothing in the
 * fileset matches edu, so no driver drives an MSI through this controller;
 * this thread does what such a driver would, and logs what it observes:
 *
 * 1. Wait for the pci1234,11e8 nub, then set Memory Space in its command
 *    register through the ECAM of the pcie,vmapple1 node above it. The
 *    configurator leaves the command register at 0, and IOPCIDevice's own
 *    setMemoryEnable() is in IOPCIFamily, which kernel code cannot call.
 * 2. Map BAR0 and read edu's identification and liveness registers.
 * 3. Register and enable the nub's first MSI source. IOPCIFamily's MSI
 *    controller programs and enables MSI, and sets bus mastering, there.
 * 4. Raise an edu interrupt (write 0x60) and wait for the handler, which
 *    reads and acknowledges the status (0x24, 0x64).
 * 5. Raise one while the source is disabled and wait until the controller
 *    has taken that edge in the soft-disabled state (gSoftDisabledEdges),
 *    then enable it again: this is the edge that the replay above is for.
 *    Only an edge seen while disabled, a replay pended on enable and a
 *    delivery after it together count as a replay; a delivery that merely
 *    arrives late, after enable, does not.
 *
 * The log lines are the result; nothing here changes how the boot goes on.
 */
namespace {
constexpr int kInterruptTypePCIMessaged = 0x00010000; /* IOPCIFamily's kIOInterruptTypePCIMessaged */
constexpr uint16_t kCommandMemorySpace = 0x0002;
constexpr IOByteCount kEduIdent = 0x00;
constexpr IOByteCount kEduLiveness = 0x04;
constexpr IOByteCount kEduIrqStatus = 0x24;
constexpr IOByteCount kEduIrqRaise = 0x60;
constexpr IOByteCount kEduIrqAck = 0x64;
constexpr IOByteCount kEduMinimum = 0x80;
constexpr uint64_t kSelftestWaitNs = 60ULL * 1000 * 1000 * 1000;

struct MsiSelftest {
	volatile uint32_t *bar;
	uint32_t delivered;
	uint32_t lastStatus;
};

MsiSelftest gSelftest;
bool gSelftestStarted;

void
selftestHandler(OSObject *, void *refCon, IOService *, int)
{
	MsiSelftest *test = static_cast<MsiSelftest *>(refCon);
	uint32_t status = test->bar[kEduIrqStatus / 4];
	test->bar[kEduIrqAck / 4] = status;
	__atomic_store_n(&test->lastStatus, status, __ATOMIC_RELAXED);
	__atomic_fetch_add(&test->delivered, 1, __ATOMIC_RELEASE);
}

uint32_t
selftestWaitCounter(const uint32_t *counter, uint32_t target)
{
	for (int tries = 0; tries < 100; tries++) {
		uint32_t value = __atomic_load_n(counter, __ATOMIC_ACQUIRE);
		if (value >= target) {
			return value;
		}
		IOSleep(10);
	}
	return __atomic_load_n(counter, __ATOMIC_ACQUIRE);
}

uint32_t
selftestWait(MsiSelftest *test, uint32_t target)
{
	for (int tries = 0; tries < 100; tries++) {
		uint32_t delivered = __atomic_load_n(&test->delivered, __ATOMIC_ACQUIRE);
		if (delivered >= target) {
			return delivered;
		}
		IOSleep(10);
	}
	return __atomic_load_n(&test->delivered, __ATOMIC_ACQUIRE);
}

IOMemoryMap *
selftestMapEcam(IOService *device)
{
	static const char kHost[] = "pcie,vmapple1";
	for (IOService *provider = device->getProvider(); provider != nullptr; provider = provider->getProvider()) {
		OSData *compatible = OSDynamicCast(OSData, provider->getProperty("compatible"));
		if (compatible == nullptr || compatible->getLength() < sizeof(kHost) ||
		    memcmp(compatible->getBytesNoCopy(), kHost, sizeof(kHost)) != 0) {
			continue;
		}
		if (provider->getDeviceMemoryCount() == 0) {
			(void)provider->getResources();
		}
		return provider->mapDeviceMemoryWithIndex(0, kIOMapInhibitCache);
	}
	return nullptr;
}

void
selftestRun(IOService *device)
{
	OSData *reg = OSDynamicCast(OSData, device->getProperty("reg"));
	if (reg == nullptr || reg->getLength() < sizeof(uint32_t)) {
		IOLog("RouteAMsiSelftest: %s has no PCI reg\n", device->getName());
		return;
	}
	/* Open Firmware phys.hi: bus 23:16, device 15:11, function 10:8. */
	const uint32_t hi = *(const uint32_t *)reg->getBytesNoCopy();
	const IOByteCount config = ((IOByteCount)((hi >> 16) & 0xff) << 20) |
	    ((IOByteCount)((hi >> 11) & 0x1f) << 15) | ((IOByteCount)((hi >> 8) & 0x7) << 12);
	IOMemoryMap *ecam = selftestMapEcam(device);
	if (ecam == nullptr || ecam->getLength() < config + 0x1000) {
		IOLog("RouteAMsiSelftest: no ECAM window for %s\n", device->getName());
		if (ecam != nullptr) {
			ecam->release();
		}
		return;
	}
	volatile uint16_t *command = (volatile uint16_t *)(ecam->getVirtualAddress() + config + 4);
	const uint16_t commandBefore = *command;
	*command = commandBefore | kCommandMemorySpace;
	const uint16_t commandAfter = *command;

	if (device->getDeviceMemoryCount() == 0) {
		(void)device->getResources();
	}
	IOMemoryMap *barMap = device->mapDeviceMemoryWithIndex(0, kIOMapInhibitCache);
	if (barMap == nullptr || barMap->getLength() < kEduMinimum) {
		IOLog("RouteAMsiSelftest: %s has no usable BAR0\n", device->getName());
		if (barMap != nullptr) {
			barMap->release();
		}
		ecam->release();
		return;
	}
	MsiSelftest *test = &gSelftest;
	test->bar = (volatile uint32_t *)barMap->getVirtualAddress();
	const uint32_t ident = test->bar[kEduIdent / 4];
	test->bar[kEduLiveness / 4] = 0x5a5aa5a5U;
	const uint32_t liveness = test->bar[kEduLiveness / 4];
	IOLog("RouteAMsiSelftest: %s config +0x%llx command 0x%04x -> 0x%04x, BAR0 0x%llx, ident 0x%08x, liveness 0x%08x\n",
	    device->getName(), (unsigned long long)config, commandBefore, commandAfter,
	    (unsigned long long)barMap->getPhysicalAddress(), ident, liveness);

	int source = -1;
	for (int index = 0;; index++) {
		int type = 0;
		if (device->getInterruptType(index, &type) != kIOReturnSuccess) {
			break;
		}
		if (type & kInterruptTypePCIMessaged) {
			source = index;
			break;
		}
	}
	if (source < 0) {
		IOLog("RouteAMsiSelftest: %s has no MSI interrupt source\n", device->getName());
	} else {
		const IOReturn registered = device->registerInterrupt(source, device, &selftestHandler, test);
		const IOReturn enabled = registered == kIOReturnSuccess ? device->enableInterrupt(source) : registered;
		test->bar[kEduIrqRaise / 4] = 0x1;
		const uint32_t first = selftestWait(test, 1);
		IOLog("RouteAMsiSelftest: MSI source %d register 0x%x enable 0x%x, command 0x%04x; raise 0x1: delivered %u, status 0x%x\n",
		    source, registered, enabled, *command, first, __atomic_load_n(&test->lastStatus, __ATOMIC_RELAXED));
		if (registered == kIOReturnSuccess) {
			(void)device->disableInterrupt(source);
			const uint32_t edgesBefore = __atomic_load_n(&gSoftDisabledEdges, __ATOMIC_ACQUIRE);
			const uint32_t replaysBefore = __atomic_load_n(&gReplays, __ATOMIC_ACQUIRE);
			test->bar[kEduIrqRaise / 4] = 0x2;
			/* Re-enable only once the edge has been taken while disabled. */
			const bool edgeWhileDisabled = selftestWaitCounter(&gSoftDisabledEdges, edgesBefore + 1) > edgesBefore;
			const uint32_t whileDisabled = __atomic_load_n(&test->delivered, __ATOMIC_ACQUIRE);
			(void)device->enableInterrupt(source);
			const uint32_t afterEnable = selftestWait(test, whileDisabled + 1);
			const bool replayed = __atomic_load_n(&gReplays, __ATOMIC_ACQUIRE) > replaysBefore;
			IOLog("RouteAMsiSelftest: raise 0x2 while disabled: edge taken while disabled %s, delivered %u; "
			    "after enable: replay pended %s, delivered %u, status 0x%x; replay %s\n",
			    edgeWhileDisabled ? "yes" : "no", whileDisabled, replayed ? "yes" : "no", afterEnable,
			    __atomic_load_n(&test->lastStatus, __ATOMIC_RELAXED),
			    edgeWhileDisabled && replayed && afterEnable > whileDisabled ? "proven" : "not proven");
			(void)device->disableInterrupt(source);
			(void)device->unregisterInterrupt(source);
		}
	}
	barMap->release();
	ecam->release();
}

void
selftestThread(void *, wait_result_t)
{
	/* OSPtr is a plain pointer in this kernel: both results carry a reference. */
	OSDictionary *matching = IOService::nameMatching("pci1234,11e8");
	IOService *device = nullptr;
	if (matching != nullptr) {
		device = IOService::waitForMatchingService(matching, kSelftestWaitNs);
		matching->release();
	}
	if (device != nullptr) {
		selftestRun(device);
		device->release();
	} else {
		IOLog("RouteAMsiSelftest: no pci1234,11e8 within 60 s\n");
	}
	(void)thread_terminate(current_thread());
}

void
selftestStart()
{
	uint32_t enabled = 0;
	if (!PE_parse_boot_argn("route-a-msi-selftest", &enabled, sizeof(enabled)) || enabled == 0) {
		return;
	}
	if (__atomic_exchange_n(&gSelftestStarted, true, __ATOMIC_ACQ_REL)) {
		return;
	}
	thread_t thread;
	if (kernel_thread_start(&selftestThread, nullptr, &thread) != KERN_SUCCESS) {
		IOLog("RouteAMsiSelftest: cannot start its thread\n");
		return;
	}
	thread_deallocate(thread);
}
}

/*
 * Called by IOPlatformExpert::platformAdjustService for a nub that declares
 * a non-master "interrupt-controller", after it has published the nub's
 * InterruptControllerName. Only GIC nodes get a controller here.
 */
void
RouteAGicSpiControllerPublish(IOService *nub, const OSSymbol *name)
{
	if (!isGicNode(nub) || nub->getProperty("RouteAGicSpiController") != nullptr) {
		return;
	}
	RouteAGicSpiController *controller = OSTypeAlloc(RouteAGicSpiController);
	if (controller == nullptr || !controller->initWithNub(nub, name)) {
		IOLog("RouteAGicSpiController: cannot create the controller for %s\n", name->getCStringNoCopy());
		if (controller != nullptr) {
			controller->release();
		}
		return;
	}
	IOReturn result = IOService::getPlatform()->registerInterruptController(const_cast<OSSymbol *>(name), controller);
	if (result == kIOReturnSuccess) {
		nub->setProperty("RouteAGicSpiController", name);
		IOLog("RouteAGicSpiController: %s serves %s through the native Group 0 FIQ path\n",
		    name->getCStringNoCopy(), nub->getName());
		selftestStart();
	} else {
		IOLog("RouteAGicSpiController: registering %s failed 0x%x\n", name->getCStringNoCopy(), result);
	}
	controller->release();
}

#else /* !XNU_NATIVE_GICV3 */

/*
 * Without the native GICv3 FIQ path nothing here could deliver an SPI.
 * Non-master GIC nodes come only with the paravirtual PCIe lane, which the
 * ADT builder allows only with the native GICv3.
 */
void
RouteAGicSpiControllerPublish(IOService *nub, const OSSymbol *name)
{
	if (isGicNode(nub)) {
		IOLog("RouteAGicSpiController: %s needs the native GICv3 FIQ path; not published\n",
		    name->getCStringNoCopy());
	}
}

#endif /* XNU_NATIVE_GICV3 */

#endif /* XNU_ROUTE_A_TB371FC_BOARD_HW */
