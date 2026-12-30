// SPDX-License-Identifier: BSD-2-Clause-Patent
// The SM8250's other seven processors. ArmCpu (pinned upstream source) registers the boot processor and leaves the GIC to the
// kernel (armcpu-skip-gic=1); its own secondary start needs the GIC, so these processors get a provider that needs nothing but PSCI:
// pe_init_fiq() has set up a processor's redistributor before initCPU(), and PE_cpu_signal() raises the interrupts between them.
// The kernel's own switch cpus=N bounds how many start.
#include <IOKit/IOCPU.h>
#include <IOKit/IODeviceTreeSupport.h>
#include <IOKit/IOLib.h>
#include <libkern/c++/OSSymbol.h>
extern "C" {
#include <machine/machine_routines.h>
#include <vm/pmap.h>
extern char LowResetVectorBase[];
extern char ResetHandlerData[];
extern char const_boot_args[];
extern uint64_t cpu_ttep;   // pmap_paddr_t; the kernel's translation table
extern vm_offset_t ml_static_vtop(vm_offset_t);
extern bool gic_v3_nonsecure;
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
    thread_terminate(current_thread());
}

// Called once, by the boot processor in PE_cpu_machine_init().
void
tb371fc_start_secondary_cpus(void) {
    thread_t thread;
    if (!gic_v3_nonsecure || ml_get_topology_info()->num_cpus < 2) return;   // Group 0 (plain QEMU) has no SGI path here
    if (kernel_thread_start(start_secondary_cpus, nullptr, &thread) == KERN_SUCCESS) thread_deallocate(thread);
}
