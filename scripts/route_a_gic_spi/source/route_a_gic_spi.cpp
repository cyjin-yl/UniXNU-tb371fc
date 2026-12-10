/* SPDX-License-Identifier: MIT */
/*
 * Route A: an IOInterruptController for device-tree GIC nodes that are not
 * the master interrupt controller, built on ArmCpu's SPI path.
 *
 * ArmCpu owns the GIC. It holds the boot CPU's interrupt vector, reads
 * ICC_IAR1_EL1, runs the handlers registered with armcpu_spi_attach() and
 * writes ICC_EOIR1_EL1. Apple's AppleARMGICv3 wants that same ownership: it
 * registers with a PassthruInterruptController and reads the IAR itself, so
 * it cannot run beside ArmCpu.
 *
 * What macOS drivers need from a non-master GIC node is narrower: a
 * controller registered under the node's InterruptControllerName whose
 * vector numbers are GIC INTIDs. AppleVirtualPlatformPCIEMSIController looks
 * one up that way. It forwards registerInterrupt, enableInterrupt and
 * disableInterrupt to it unchanged. The device specifiers it writes hold the
 * v2m frame's SPI base plus the vector index, that is, the INTID that a
 * SETSPI write raises.
 *
 * Vectors are edge-triggered, because the only source is a v2m SETSPI write.
 * An SPI is attached to ArmCpu when a vector is first registered, and stays
 * attached: ArmCpu keeps its handlers until shutdown and has no detach.
 * Unregistering a vector masks the SPI. Once published, the controller is
 * held by the platform expert's controller table and is never freed.
 *
 * ArmCpu has acknowledged an interrupt (ICC_IAR1_EL1) before it calls
 * dispatch(), so an edge that arrives while its vector is soft-disabled is
 * already consumed: masking the SPI keeps only later edges. dispatch()
 * records such an edge, and enableVector() sets the SPI pending again in
 * the node's distributor (GICD_ISPENDR, write-one-to-set) before it unmasks
 * it, so the edge is delivered once the vector is enabled.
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
#include <string.h>

extern "C" {
/*
 * ArmCpu (libArmCpu.a) defines these two. The platform step links ArmCpu
 * into the kernel after this stage, and this stage must link with no
 * undefined symbols. These weak definitions exist only until then: the
 * platform link force-loads ArmCpu.o, whose strong definitions replace
 * them, and build_route_a_macos_platform.py checks that in the link map.
 */
__attribute__((weak)) IOReturn
armcpu_spi_attach(uint32_t, bool, void (*)(void *), void *, uint32_t *, uint64_t *)
{
	return kIOReturnUnsupported;
}

__attribute__((weak)) IOReturn
armcpu_spi_mask(uint32_t, bool)
{
	return kIOReturnUnsupported;
}

void RouteAGicSpiControllerPublish(IOService *nub, const OSSymbol *name);
}

namespace {
constexpr IOInterruptVectorNumber kFirstSpi = 32;
constexpr IOInterruptVectorNumber kSpiLimit = 1020;
constexpr unsigned kAttachedWords = (kSpiLimit + 31) / 32;
/* GICD_ISPENDR<n>: 0x200 + 4n; the last SPI word ends at 0x280. */
constexpr IOByteCount kSetPending = 0x200;
constexpr IOByteCount kDistributorMinimum = kSetPending + 4 * kAttachedWords;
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
	struct Route {
		RouteAGicSpiController *owner;
		IOInterruptVectorNumber number;
	};

	static void dispatch(void *context);
	static bool vectorFor(IOService *nub, int source, IOInterruptVectorNumber *number);
	IOReturn attach(IOInterruptVectorNumber number);
	IOReturn mapDistributor();
	void setPending(IOInterruptVectorNumber number);

	IOService *gicNub;
	IOMemoryMap *distributorMap;
	volatile uint32_t *distributor;
	IOLock *attachLock;
	uint32_t attached[kAttachedWords];
	uint32_t consumed[kAttachedWords];
};

OSDefineMetaClassAndStructors(RouteAGicSpiController, IOInterruptController);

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
	/* Only reached when initWithName() fails: nothing is attached yet. */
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
 * attached. The node's first "reg" entry is its distributor. The nub may
 * have matched no driver, so its addressing may not be resolved yet.
 */
IOReturn
RouteAGicSpiController::mapDistributor()
{
	if (distributor != nullptr) {
		return kIOReturnSuccess;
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
	distributorMap = map;
	distributor = (volatile uint32_t *)map->getVirtualAddress();
	return kIOReturnSuccess;
}

/* Usable from interrupt context: one write-one-to-set store. */
void
RouteAGicSpiController::setPending(IOInterruptVectorNumber number)
{
	__asm__ volatile ("dsb ishst" ::: "memory");
	distributor[(kSetPending / 4) + number / 32] = 1U << (number % 32);
	__asm__ volatile ("dsb sy" ::: "memory");
}

/* Called with attachLock held. The SPI is masked again before this returns. */
IOReturn
RouteAGicSpiController::attach(IOInterruptVectorNumber number)
{
	const uint32_t bit = 1U << (number % 32);
	if (attached[number / 32] & bit) {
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
	Route *route = IOMallocType(Route);
	route->owner = this;
	route->number = number;
	/* Until the base class fills the vector in, dispatch() only masks. */
	vector->interruptDisabledSoft = 1;
	OSMemoryBarrier();
	IOReturn result = armcpu_spi_attach((uint32_t)number, true, &dispatch, route, nullptr, nullptr);
	if (result != kIOReturnSuccess) {
		IOFreeType(route, Route);
		vector->interruptDisabledSoft = 0;
		IOLog("RouteAGicSpiController: INTID %d attach failed 0x%x\n", number, result);
		return result;
	}
	(void)armcpu_spi_mask((uint32_t)number, true);
	attached[number / 32] |= bit;
	return kIOReturnSuccess;
}

void
RouteAGicSpiController::dispatch(void *context)
{
	Route *route = static_cast<Route *>(context);
	RouteAGicSpiController *owner = route->owner;
	IOInterruptVector *vector = &owner->vectors[route->number];

	vector->interruptActive = 1;
	OSMemoryBarrier();
	if (!vector->interruptDisabledSoft && vector->handler != nullptr) {
		owner->timeStampInterruptHandlerStart(route->number, vector);
		vector->handler(vector->target, vector->refCon, vector->nub, vector->source);
		owner->timeStampInterruptHandlerEnd(route->number, vector);
	} else {
		/*
		 * ArmCpu has already acknowledged this edge. Record it for
		 * enableVector() before marking the vector hard-disabled, which is
		 * what makes enableInterrupt() call enableVector().
		 */
		__atomic_fetch_or(&owner->consumed[route->number / 32], 1U << (route->number % 32), __ATOMIC_RELEASE);
		vector->interruptDisabledHard = 1;
		(void)armcpu_spi_mask((uint32_t)route->number, true);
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
	(void)armcpu_spi_mask((uint32_t)vectorNumber, true);
}

void
RouteAGicSpiController::enableVector(IOInterruptVectorNumber vectorNumber, IOInterruptVector *)
{
	const uint32_t bit = 1U << (vectorNumber % 32);
	if (__atomic_fetch_and(&consumed[vectorNumber / 32], ~bit, __ATOMIC_ACQUIRE) & bit) {
		/* Pended while still masked: it is taken once the SPI is unmasked. */
		setPending(vectorNumber);
	}
	(void)armcpu_spi_mask((uint32_t)vectorNumber, false);
}

/*
 * Called by IOPlatformExpert::platformAdjustService for a nub that declares
 * a non-master "interrupt-controller", after it has published the nub's
 * InterruptControllerName. Only GIC nodes get a controller here.
 */
void
RouteAGicSpiControllerPublish(IOService *nub, const OSSymbol *name)
{
	OSData *compatible = OSDynamicCast(OSData, nub->getProperty("compatible"));
	static const char kGic[] = "ARM,gicv3";
	if (compatible == nullptr || compatible->getLength() < sizeof(kGic) ||
	    memcmp(compatible->getBytesNoCopy(), kGic, sizeof(kGic)) != 0) {
		return;
	}
	if (nub->getProperty("RouteAGicSpiController") != nullptr) {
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
		IOLog("RouteAGicSpiController: %s serves %s on ArmCpu's SPI path\n",
		    name->getCStringNoCopy(), nub->getName());
	} else {
		IOLog("RouteAGicSpiController: registering %s failed 0x%x\n", name->getCStringNoCopy(), result);
	}
	controller->release();
}

#endif /* XNU_ROUTE_A_TB371FC_BOARD_HW */
