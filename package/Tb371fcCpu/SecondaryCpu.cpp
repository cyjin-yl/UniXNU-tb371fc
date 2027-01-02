// SPDX-License-Identifier: BSD-2-Clause-Patent
// The SM8250's other seven processors. ArmCpu (pinned upstream source) registers the boot processor and leaves the GIC to the
// kernel (armcpu-skip-gic=1); its own secondary start needs the GIC, so these processors get a provider that needs nothing but PSCI:
// pe_init_fiq() has set up a processor's redistributor before initCPU(), and PE_cpu_signal() raises the interrupts between them.
// The kernel's own switch cpus=N bounds how many start.
#include <IOKit/IOCPU.h>
#include <IOKit/IODeviceTreeSupport.h>
#include <IOKit/IOLib.h>
#include <IOKit/IOPlatformExpert.h>
#include <libkern/c++/OSSymbol.h>
#include <sys/param.h>
#include <sys/sysctl.h>
extern "C" {
#include <machine/machine_routines.h>
#include <vm/pmap.h>
extern char LowResetVectorBase[];
extern char ResetHandlerData[];
extern char const_boot_args[];
extern uint64_t cpu_ttep;   // pmap_paddr_t; the kernel's translation table
extern vm_offset_t ml_static_vtop(vm_offset_t);
extern bool gic_v3_nonsecure;
extern unsigned int kernel_debugger_entry_count;
// First-light kernels without the SD root transport have no card to release.
__attribute__((weak)) int RouteASdcc2Shutdown(void) {return 0;}
uint64_t ml_prefer_cpus(uint64_t preferred);   // patches/route-a-first-light-evidence-12377.patch
void tb371fc_start_secondary_cpus(void);
// How far each processor came: 1 in reset_vector (caches off), 2 with its MMU on (both in start.s), 3 in its own initCPU().
struct alignas(64) CpuStep {volatile uint64_t step;} tb371fc_cpu_step[8];
}

class Tb371fcSecondaryCpu : public IOCPU {
    OSDeclareDefaultStructors(Tb371fcSecondaryCpu)

    const ml_topology_cpu_t *cpu;
    const OSSymbol *name;

public:
    bool startAs(IOService *nub, const ml_topology_cpu_t *which) {
        cpu = which;
        name = OSSymbol::withCStringNoCopy("TB371FC secondary processor");
        if (!name || !attach(nub) || !start(nub)) return false;
        setCPUNumber(cpu->cpu_id);
        ml_processor_info_t info = {};
        info.cpu_id = static_cast<IOCPU *>(this);
        info.phys_id = cpu->phys_id;
        info.log_id = cpu->cpu_id;
        info.cluster_id = cpu->cluster_id;
        info.cluster_type = cpu->cluster_type;
        perfmon_interrupt_handler_func pmi = nullptr;
        setCPUState(kIOCPUStateUninitalized);
        const kern_return_t status = ml_processor_register(&info, &machProcessor, &ipi_handler, &pmi);   // starts it: startCPU()
        IOLog("TB CPU%u: mpidr %x, register %d, PSCI %d\n", cpu->cpu_id, cpu->phys_id, status, psci);
        registerService();
        return status == KERN_SUCCESS;
    }

    kern_return_t startCPU(vm_offset_t, vm_offset_t) override {
        // The new processor runs with its MMU and caches off until it is in start_cpu's common part. It reads all of these before.
        clean(LowResetVectorBase, 0x10000);
        clean(ResetHandlerData, 0x1000);
        clean(const_boot_args, 0x1000);
        clean(&cpu_ttep, sizeof cpu_ttep);
        flush(stepOf(cpu));
        register uint64_t x0 __asm__("x0") = 0xc4000003u;   // CPU_ON
        register uint64_t x1 __asm__("x1") = cpu->phys_id;
        register uint64_t x2 __asm__("x2") = ml_static_vtop(vm_offset_t(LowResetVectorBase));
        register uint64_t x3 __asm__("x3") = 0;
        __asm__ volatile("smc #0" : "+r"(x0), "+r"(x1), "+r"(x2), "+r"(x3) :: "x4", "x5", "x6", "x7", "x8", "x9", "x10", "x11",
            "x12", "x13", "x14", "x15", "x16", "x17", "memory");
        psci = int32_t(x0);
        return psci == 0 ? KERN_SUCCESS : KERN_FAILURE;
    }

    void initCPU(bool) override {   // on the processor itself
        stepOf(cpu)->step = 3;
        setCPUState(kIOCPUStateRunning);
    }
    void quiesceCPU() override {}
    void haltCPU() override {}
    const OSSymbol *getCPUName() override {return name;}

    static CpuStep *stepOf(const ml_topology_cpu_t *which) {return &tb371fc_cpu_step[(which->phys_id >> 8) & 7];}

    static void flush(const void *line) {
        __asm__ volatile("dc civac, %0\n\tdsb sy" :: "r"(line) : "memory");
    }

private:
    int32_t psci;

    static void clean(const void *start, size_t size) {
        for (uintptr_t at = uintptr_t(start) & ~63ull; at < uintptr_t(start) + size; at += 64) {
            __asm__ volatile("dc cvac, %0" :: "r"(at) : "memory");
        }
        __asm__ volatile("dsb sy" ::: "memory");
    }
};
OSDefineMetaClassAndStructors(Tb371fcSecondaryCpu, IOCPU)

static void
start_secondary_cpus(void *, wait_result_t) {
    const ml_topology_info_t *topology = ml_get_topology_info();
    unsigned running = 1;
    IOSleep(100);   // PE_cpu_machine_init of the boot processor started this; let its registration return
    for (unsigned at = 0; at < topology->num_cpus; ++at) {
        const ml_topology_cpu_t *cpu = &topology->cpus[at];
        if (cpu == topology->boot_cpu) continue;
        char path[24];
        snprintf(path, sizeof path, "/cpus/cpu%u", cpu->cpu_id);
        IORegistryEntry *entry = IORegistryEntry::fromPath(path, gIODTPlane);
        IOService *nub = OSDynamicCast(IOService, entry);
        Tb371fcSecondaryCpu *provider = nub ? new Tb371fcSecondaryCpu : nullptr;
        if (provider && provider->init() && provider->startAs(nub, cpu)) ++running;
        else IOLog("TB CPU%u: not started (%s)\n", cpu->cpu_id, nub ? "provider" : "no node");
        if (entry) entry->release();
    }
    IOSleep(200);   // XNU panics a second after the start of a processor that does not come up; say before that where it is
    for (unsigned at = 0; at < topology->num_cpus; ++at) {
        const ml_topology_cpu_t *cpu = &topology->cpus[at];
        if (cpu == topology->boot_cpu) continue;
        CpuStep *const own = Tb371fcSecondaryCpu::stepOf(cpu);
        Tb371fcSecondaryCpu::flush(own);
        if (own->step != 3) IOLog("TB CPU%u: stuck at step %llu of 3\n", cpu->cpu_id, own->step);
    }
    IOLog("TB CPU: %u of %u processors\n", running, topology->num_cpus);
    ml_cpu_init_completed();
    // The Cortex-A77 (4-7) before the Cortex-A55 (0-3), which do a third of the work in the same time.
    uint64_t big = 0;
    for (unsigned at = 0; at < topology->num_cpus; ++at) if ((topology->cpus[at].phys_id >> 8 & 7) >= 4) big |= 1ull << topology->cpus[at].cpu_id;
    (void)ml_prefer_cpus(big);
    IOLog("TB CPU: processors %#llx first\n", big);
    thread_terminate(current_thread());
}

// The end of a shutdown or a restart. Without it the kernel waited here for its own 30 s limit, panicked, and the
// tablet then stood still: the watchdog did not end that boot. After a panic the text stays for five seconds.
static int
halt_restart(unsigned int type) {
    if (type != kPEHaltCPU && type != kPERestartCPU && type != kPEUPSDelayHaltCPU) return 0;
    if (kernel_debugger_entry_count) {
        const uint64_t end = __builtin_arm_rsr64("CNTVCT_EL0") + 5 * __builtin_arm_rsr64("CNTFRQ_EL0");
        while (__builtin_arm_rsr64("CNTVCT_EL0") < end) {}
    } else {
        // Filesystem shutdown is complete. The transport uses bounded polling
        // and leaves a busy bus powered. PSCI must still run on failure.
        (void)RouteASdcc2Shutdown();
    }
    register uint64_t x0 __asm__("x0") = type == kPERestartCPU ? 0x84000009u : 0x84000008u;   // SYSTEM_RESET, SYSTEM_OFF
    __asm__ volatile("dsb sy\n\tsmc #0" : "+r"(x0) :: "x1", "x2", "x3", "x4", "x5", "x6", "x7", "x8", "x9", "x10", "x11", "x12", "x13",
        "x14", "x15", "x16", "x17", "memory");
    return 0;   // the firmware does not know the call
}

// Called once, by the boot processor in PE_cpu_machine_init().
void
tb371fc_start_secondary_cpus(void) {
    if (!PE_halt_restart) PE_halt_restart = halt_restart;
    thread_t thread;
    if (!gic_v3_nonsecure || ml_get_topology_info()->num_cpus < 2) return;   // Group 0 (plain QEMU) has no SGI path here
    if (kernel_thread_start(start_secondary_cpus, nullptr, &thread) == KERN_SUCCESS) thread_deallocate(thread);
}

// kern.tb_big_cpus: the processors that the scheduler tries first, as a mask; 0 gives XNU's own order, to compare.
static int
big_cpus(__unused struct sysctl_oid *oidp, __unused void *arg1, __unused int arg2, struct sysctl_req *req) {
    static uint64_t named = ~0ull;
    if (named == ~0ull) ml_prefer_cpus(named = ml_prefer_cpus(0));
    uint64_t mask = named;
    int changed = 0;
    const int error = sysctl_io_number(req, mask, sizeof(mask), &mask, &changed);
    if (!error && changed) {ml_prefer_cpus(mask); named = mask;}
    return error;
}
SYSCTL_PROC(_kern, OID_AUTO, tb_big_cpus, CTLTYPE_QUAD | CTLFLAG_RW | CTLFLAG_LOCKED, 0, 0, big_cpus, "QU", "processors that are tried first");
