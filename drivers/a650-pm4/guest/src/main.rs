// SPDX-License-Identifier: MIT
//! PID 1 that runs the N2 compute job from user space: it opens the driver's user client, allocates
//! and maps the job's objects, encodes the commands with this repository's encoder, submits them,
//! waits for the fence and reads the output page back. It is not Metal and not Apple's launchd.
//! Built by `build.sh`.
#![no_std]
#![no_main]

mod mach;

use a650_pm4::compute::DESCRIPTOR_DWORDS;
use a650_pm4::n2;
use core::arch::global_asm;
use mach::{Connection, Console, Failed, Line, Task};

// An LC_UNIXTHREAD entry has no aligned stack.
global_asm!(".section .text.start", ".globl _start", "_start:", "mov x9, sp", "and sp, x9, #~15",
    "mov x29, #0", "mov x30, #0", "bl {main}", "brk #1", main = sym main);

const SERVICE: &[u8] =
    b"<dict><key>IOProviderClass</key><string>NativeAdrenoGpuPublished</string></dict>\0";
const OPEN_TYPE: u32 = 0x4147;
// NativeAdrenoABI.h
const BO_ALLOC: u32 = 2;
const BO_MAP: u32 = 3;
const BO_FREE: u32 = 4;
const SUBMIT: u32 = 5;
const WAIT_FENCE: u32 = 6;
const BO_CPU_MAP: u32 = 13;
const BO_CPU_UNMAP: u32 = 14;
const MAX_BUFFERS: usize = 128;

const PAGE: u64 = 4096;
const WORDS: usize = 1024;
const FILL: u32 = 0xa5a5a5a5;
/// The window the driver gives to the first ordinary client.
const BASE: u64 = 0x6000_0000;

/// Little-endian fields of a request.
struct Fields<const N: usize>([u8; N], usize);

impl<const N: usize> Fields<N> {
    fn new() -> Self {
        Fields([0; N], 0)
    }
    fn long(mut self, value: u64) -> Self {
        self.0[self.1..self.1 + 8].copy_from_slice(&value.to_le_bytes());
        self.1 += 8;
        self
    }
    fn word(mut self, value: u32) -> Self {
        self.0[self.1..self.1 + 4].copy_from_slice(&value.to_le_bytes());
        self.1 += 4;
        self
    }
}

/// One page of GPU memory with a view in this process.
struct Object {
    handle: u64,
    iova: u64,
    token: u32,
    view: u64,
}

impl Object {
    fn new(gpu: &Connection, iova: u64, writable: bool) -> Result<Self, Failed> {
        let mut reply = [0; 8];
        gpu.method("BoAlloc", BO_ALLOC, &Fields::<16>::new().long(PAGE).word(12).word(0).0, &mut reply)?;
        let handle = u64::from_le_bytes(reply);
        let permissions = if writable { 3 } else { 1 };
        let map = Fields::<32>::new().long(handle).long(iova).word(permissions).word(0).word(2).word(0);
        gpu.method("BoMap", BO_MAP, &map.0, &mut reply)?;
        let mut view = [0; 16];
        gpu.method("BoCpuMap", BO_CPU_MAP, &handle.to_le_bytes(), &mut view)?;
        let token = u32::from_le_bytes([view[0], view[1], view[2], view[3]]);
        match gpu.map("IOConnectMapMemory", token)? {
            (view, PAGE..) if view != 0 => Ok(Object { handle, iova, token, view }),
            _ => Err(Failed("IOConnectMapMemory size", u32::MAX)),
        }
    }
    fn word(&self, at: usize) -> *mut u32 {
        assert!(at < WORDS);
        (self.view as *mut u32).wrapping_add(at)
    }
    fn write(&self, at: usize, value: u32) {
        // SAFETY: the kernel mapped this page here, and `word` keeps the access inside it.
        unsafe { self.word(at).write_volatile(value) }
    }
    fn read(&self, at: usize) -> u32 {
        // SAFETY: as in `write`.
        unsafe { self.word(at).read_volatile() }
    }
    fn fill(&self, words: impl IntoIterator<Item = u32>) {
        words.into_iter().enumerate().for_each(|(at, word)| self.write(at, word));
    }
    fn free(self, gpu: &Connection) -> Result<(), Failed> {
        gpu.unmap("IOConnectUnmapMemory", self.token, self.view)?;
        gpu.method("BoCpuUnmap", BO_CPU_UNMAP, &Fields::<16>::new().long(self.handle).word(self.token).word(0).0, &mut [])?;
        gpu.method("BoFree", BO_FREE, &self.handle.to_le_bytes(), &mut [])
    }
}

fn barrier() {
    // SAFETY: orders the writes to the views before the submission.
    unsafe { core::arch::asm!("dsb sy", options(nostack)) }
}

/// Submit `dwords` of the object at `iova`; returns the fence.
fn submit(gpu: &Connection, object: &Object, iova: u64, dwords: usize) -> Result<u64, Failed> {
    const BYTES: usize = 32 + 24 * MAX_BUFFERS;
    let request = Fields::<BYTES>::new().word(1).word(0).long(0).long(0).long(0);
    let mut fence = [0; 8];
    gpu.method("Submit", SUBMIT, &request.long(object.handle).long(iova).long(4 * dwords as u64).0, &mut fence)?;
    Ok(u64::from_le_bytes(fence))
}

fn wait(gpu: &Connection, fence: u64) -> Result<(), Failed> {
    gpu.method("WaitFence", WAIT_FENCE, &Fields::<16>::new().long(fence).long(500_000_000).0, &mut [])
}

/// The job once, with every object made for it and freed again. True if the output is right.
fn run(gpu: &Connection, console: &Console, round: u32) -> Result<bool, Failed> {
    let output = Object::new(gpu, BASE + PAGE, true)?;
    let shader = Object::new(gpu, BASE + 2 * PAGE, false)?;
    let table = Object::new(gpu, BASE + 3 * PAGE, false)?;
    let commands = Object::new(gpu, BASE + 4 * PAGE, false)?;

    let at = n2::Addresses { output: output.iova, shader: shader.iova, descriptors: table.iova };
    let mut words = [0; 64];
    let refused = |_| Failed("encoder", u32::MAX);
    let used = n2::commands(&at, &mut words).map_err(refused)?;
    let descriptors: [u32; DESCRIPTOR_DWORDS] = n2::descriptors(&at).map_err(refused)?;
    output.fill([FILL; WORDS]);
    shader.fill(n2::CODE.iter().flat_map(|&word| [word as u32, (word >> 32) as u32]));
    table.fill(descriptors);
    commands.fill(words[..used].iter().copied());
    barrier();

    // The driver has to refuse an address that is not this object's; the GPU sees neither.
    let foreign = submit(gpu, &commands, BASE + 8 * PAGE, used).err();
    let fence = submit(gpu, &commands, commands.iova, used)?;
    let waited = wait(gpu, fence);
    barrier();
    let first = n2::OUTPUT_OFFSET / 4;
    let job = first..first + n2::OUTPUT_WORDS;
    let good = job.clone().filter(|&at| output.read(at) == n2::expected(at - first)).count();
    let guard = (0..WORDS).filter(|at| !job.contains(at) && output.read(*at) == FILL).count();
    let code = |result: Result<(), Failed>| result.map_or_else(|failed| failed.1, |()| 0);
    console.print(Line::new("N2 USER round ").dec(round as u64).text(": fence ").dec(fence).text(" wait ").hex(code(waited))
        .text(" words ").dec(good as u64).text("/").dec(n2::OUTPUT_WORDS as u64)
        .text(" guard ").dec(guard as u64).text("/").dec((WORDS - n2::OUTPUT_WORDS) as u64)
        .text(" first ").dec(output.read(first) as u64).text(" last ").dec(output.read(job.end - 1) as u64)
        .text(" ib ").dec(used as u64).text(" foreign-address ").hex(foreign.map_or(0, |failed| failed.1)));
    waited?;
    for object in [commands, table, shader, output] {
        object.free(gpu)?;
    }
    Ok(foreign.is_some() && good == n2::OUTPUT_WORDS && guard == WORDS - n2::OUTPUT_WORDS)
}

fn compute(console: &Console) -> Result<bool, Failed> {
    let task = Task::new()?;
    let mut waited = 0;
    // The driver publishes its service about 5 seconds after the kernel starts.
    let service = loop {
        match task.service(SERVICE) {
            Ok(service) => break service,
            Err(failed) if waited == 60 => return Err(failed),
            Err(_) => waited += 1,
        }
        mach::sleep(1);
    };
    let gpu = task.open(service, OPEN_TYPE)?;
    console.print(Line::new("N2 USER: service found after ").dec(waited).text(" s, user client open"));
    let passed = run(&gpu, console, 1)? && run(&gpu, console, 2)?;
    gpu.close()?;
    Ok(passed)
}

extern "C" fn main() -> ! {
    let console = Console::open();
    console.print(Line::new("N2 USER: PID ").dec(mach::getpid()).text(" started"));
    console.print(match compute(&console) {
        Ok(true) => Line::new("N2 USER COMPUTE PASS"),
        Ok(false) => Line::new("N2 USER COMPUTE FAIL"),
        Err(Failed(step, code)) => Line::new("N2 USER COMPUTE FAIL at ").text(step).text(": ").hex(code),
    });
    loop {
        mach::sleep(3600); // PID 1 must not exit
    }
}

#[panic_handler]
fn panic(info: &core::panic::PanicInfo) -> ! {
    let line = info.location().map_or(0, |at| at.line());
    Console::open().print(Line::new("N2 USER COMPUTE FAIL: panic at line ").dec(line as u64));
    loop {
        mach::sleep(3600);
    }
}
