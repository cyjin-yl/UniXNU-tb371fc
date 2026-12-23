// SPDX-License-Identifier: MIT
//! The few Darwin calls the client needs, without libSystem: BSD system calls, Mach traps and the IOKit MIG
//! requests of `osfmk/device/device.defs`. All messages are packed to 4 bytes, as MIG packs them.
use core::arch::{asm, global_asm};

// What the compiler calls for copies and fills. In Rust, a loop here could become a call to itself.
global_asm!(".globl memcpy, memset",
    "memcpy: mov x3, x0", "1: cbz x2, 2f", "ldrb w4, [x1], #1", "strb w4, [x3], #1", "sub x2, x2, #1", "b 1b",
    "memset: mov x3, x0", "1: cbz x2, 2f", "strb w1, [x3], #1", "sub x2, x2, #1", "b 1b", "2: ret");

/// Error of a request, with the step that failed.
#[derive(Clone, Copy)]
pub struct Failed(pub &'static str, pub u32);

/// `number` > 0 is a BSD system call, < 0 a Mach trap. The flag is the carry: a BSD error.
///
/// # Safety
/// Pointers among the arguments must be valid for what the call does with them.
unsafe fn call(number: i64, a: [u64; 8]) -> (u64, bool) {
    let (result, carry): (u64, u64);
    // SAFETY: the kernel keeps every register except those named here.
    unsafe {
        asm!("svc #0x80", "cset {carry}, cs", carry = lateout(reg) carry, in("x16") number,
            inlateout("x0") a[0] => result, inlateout("x1") a[1] => _, inlateout("x2") a[2] => _,
            inlateout("x3") a[3] => _, inlateout("x4") a[4] => _, inlateout("x5") a[5] => _,
            inlateout("x6") a[6] => _, inlateout("x7") a[7] => _, lateout("x17") _, options(nostack));
    }
    (result, carry != 0)
}

pub struct Console(u64);

impl Console {
    pub fn open() -> Self {
        // SAFETY: a NUL-terminated path.
        let (fd, failed) = unsafe { call(5, [c"/dev/console".as_ptr() as u64, 2, 0, 0, 0, 0, 0, 0]) };
        Console(if failed { 1 } else { fd })
    }
}

/// One line of text. `core::fmt` is not used: the precompiled core library keeps values in x18.
pub struct Line([u8; 256], usize);

impl Line {
    pub fn new(text: &str) -> Self {
        Line([0; 256], 0).text(text)
    }
    pub fn text(mut self, text: &str) -> Self {
        text.bytes().for_each(|byte| self.push(byte));
        self
    }
    pub fn dec(self, value: u64) -> Self {
        self.digits(value, 10)
    }
    pub fn hex(self, value: u32) -> Self {
        self.digits(value as u64, 16)
    }
    fn digits(mut self, value: u64, base: u64) -> Self {
        let mut unit = 1;
        while value / unit >= base {
            unit *= base;
        }
        while unit > 0 {
            self.push(b"0123456789abcdef"[(value / unit % base) as usize]);
            unit /= base;
        }
        self
    }
    /// A longer line is cut.
    fn push(&mut self, byte: u8) {
        if let Some(slot) = self.0.get_mut(self.1) {
            (*slot, self.1) = (byte, self.1 + 1);
        }
    }
}

impl Console {
    pub fn print(&self, line: Line) {
        let line = line.text("\n");
        let mut rest = &line.0[..line.1];
        while !rest.is_empty() {
            // SAFETY: the kernel reads `rest` only.
            let (done, failed) = unsafe { call(4, [self.0, rest.as_ptr() as u64, rest.len() as u64, 0, 0, 0, 0, 0]) };
            if failed || done == 0 {
                return;
            }
            rest = rest.get(done as usize..).unwrap_or_default();
        }
    }
}

pub fn getpid() -> u64 {
    // SAFETY: no pointers.
    unsafe { call(20, [0; 8]).0 }
}

/// Sleep in select(2).
pub fn sleep(seconds: u64) {
    let time = [seconds, 0u64];
    // SAFETY: `time` is a `user64_timeval`.
    unsafe { call(93, [0, 0, 0, 0, time.as_ptr() as u64, 0, 0, 0]) };
}

const NDR: [u8; 8] = [0, 0, 0, 0, 1, 0, 0, 0];
const COPY_SEND: u32 = 19;
const MAKE_SEND_ONCE: u32 = 21;
const COMPLEX: u32 = 1 << 31;
const CAPACITY: usize = 4400;

#[repr(C, align(8))]
struct Message {
    bytes: [u8; CAPACITY],
    len: usize,
}

impl Message {
    fn new() -> Self {
        Message { bytes: [0; CAPACITY], len: 24 }
    }
    fn put(&mut self, bytes: &[u8]) -> &mut Self {
        self.bytes[self.len..self.len + bytes.len()].copy_from_slice(bytes);
        self.len += bytes.len();
        self
    }
    fn word(&mut self, value: u32) -> &mut Self {
        self.put(&value.to_le_bytes())
    }
    fn long(&mut self, value: u64) -> &mut Self {
        self.put(&value.to_le_bytes())
    }
    /// A port descriptor that copies a send right.
    fn port(&mut self, name: u32) -> &mut Self {
        self.word(name).word(0).word(COPY_SEND << 16)
    }
    fn read(&self, at: usize) -> u32 {
        u32::from_le_bytes([self.bytes[at], self.bytes[at + 1], self.bytes[at + 2], self.bytes[at + 3]])
    }

    /// Send the request to a kernel object and take its reply; `descriptors` > 0 makes it a complex message.
    fn rpc(&mut self, step: &'static str, remote: u32, reply: u32, id: u32, descriptors: u32) -> Result<(), Failed> {
        const OPTIONS: u64 = 1 | 2 | 0x2_0000_0000; // send, receive, kernel object call
        let bits = COPY_SEND | MAKE_SEND_ONCE << 8 | if descriptors > 0 { COMPLEX } else { 0 };
        let pair = |low: u32, high: u32| low as u64 | (high as u64) << 32;
        let head = [bits, self.len as u32, remote, reply, 0, id];
        for (slot, value) in self.bytes.chunks_exact_mut(4).zip(head) {
            slot.copy_from_slice(&value.to_le_bytes());
        }
        // SAFETY: the kernel reads `len` bytes of this buffer and writes at most its capacity.
        let (status, _) = unsafe {
            call(-47, [self.bytes.as_mut_ptr() as u64, OPTIONS, pair(bits, self.len as u32), pair(remote, reply),
                pair(0, id), pair(descriptors, reply), CAPACITY as u64, 0])
        };
        if status as u32 != 0 {
            return Err(Failed(step, status as u32));
        }
        // A simple reply carries the return code after the header and the NDR record.
        if self.read(0) & COMPLEX == 0 {
            match self.read(32) {
                0 if self.read(20) == id + 100 => {}
                0 => return Err(Failed(step, u32::MAX)),
                code => return Err(Failed(step, code)),
            }
        }
        Ok(())
    }
    /// The port of a complex reply's first descriptor.
    fn reply_port(&self, step: &'static str) -> Result<u32, Failed> {
        match (self.read(0) & COMPLEX, self.read(28)) {
            (0, _) | (_, 0) => Err(Failed(step, u32::MAX)),
            (_, name) => Ok(name),
        }
    }
}

/// The ports of this task.
pub struct Task {
    task: u32,
    reply: u32,
    main: u32,
}

impl Task {
    pub fn new() -> Result<Self, Failed> {
        // SAFETY: these traps take no arguments.
        let [task, host] = [-28, -29].map(|trap| unsafe { call(trap, [0; 8]) }.0 as u32);
        // XNU kills a task whose kernel request names another kind of reply port.
        const REPLY_PORT: u64 = 0x1000; // MPO_REPLY_PORT
        let options = [REPLY_PORT, 0, 0];
        let mut reply = 0u32;
        // SAFETY: a `mach_port_options_t` to read and a port name to write.
        let (status, _) = unsafe {
            call(-24, [task as u64, options.as_ptr() as u64, 0, &raw mut reply as u64, 0, 0, 0, 0])
        };
        if status as u32 != 0 {
            return Err(Failed("mach_port_construct", status as u32));
        }
        let mut message = Message::new();
        message.rpc("host_get_io_main", host, reply, 205, 0)?;
        Ok(Task { task, reply, main: message.reply_port("host_get_io_main")? })
    }

    /// The first registered service that the XML dictionary (NUL-terminated) matches.
    pub fn service(&self, matching: &[u8]) -> Result<u32, Failed> {
        const STEP: &str = "IOServiceGetMatchingService";
        let mut message = Message::new();
        message.put(&NDR).word(matching.len() as u32).put(matching);
        message.len = message.len.next_multiple_of(4);
        message.rpc(STEP, self.main, self.reply, 2880, 0)?;
        message.reply_port(STEP)
    }

    pub fn open(&self, service: u32, kind: u32) -> Result<Connection<'_>, Failed> {
        const STEP: &str = "IOServiceOpen";
        let mut message = Message::new();
        message.word(2).port(self.task);
        message.long(0).word(1 << 24 | 1 << 8).word(0); // no properties: an empty out-of-line region
        message.put(&NDR).word(kind).put(&NDR).word(0);
        message.rpc(STEP, service, self.reply, 2862, 2)?;
        // Head, body, one port descriptor, NDR, result
        match message.read(48) {
            0 => Ok(Connection { task: self, port: message.reply_port(STEP)? }),
            code => Err(Failed(STEP, code)),
        }
    }
}

/// An open IOKit user client.
pub struct Connection<'a> {
    task: &'a Task,
    port: u32,
}

impl Connection<'_> {
    /// `IOConnectCallStructMethod`: `output` has to be filled exactly.
    pub fn method(&self, step: &'static str, selector: u32, input: &[u8], output: &mut [u8]) -> Result<(), Failed> {
        let mut message = Message::new();
        message.put(&NDR).word(selector).word(0).word(input.len() as u32).put(input);
        message.len = message.len.next_multiple_of(4);
        message.long(0).long(0).word(output.len() as u32).word(0).long(0).long(0);
        message.rpc(step, self.port, self.task.reply, 2865, 0)?;
        if message.read(36) as usize != output.len() {
            return Err(Failed(step, u32::MAX));
        }
        output.copy_from_slice(&message.bytes[40..40 + output.len()]);
        Ok(())
    }

    /// `IOConnectMapMemory64` anywhere in this task.
    pub fn map(&self, step: &'static str, kind: u32) -> Result<(u64, u64), Failed> {
        let mut message = Message::new();
        message.word(1).port(self.task.task).put(&NDR).word(kind).long(0).long(0).word(1);
        message.rpc(step, self.port, self.task.reply, 2863, 1)?;
        let long = |at| message.read(at) as u64 | (message.read(at + 4) as u64) << 32;
        Ok((long(36), long(44)))
    }

    /// `IOConnectUnmapMemory64`.
    pub fn unmap(&self, step: &'static str, kind: u32, address: u64) -> Result<(), Failed> {
        let mut message = Message::new();
        message.word(1).port(self.task.task).put(&NDR).word(kind).long(address);
        message.rpc(step, self.port, self.task.reply, 2864, 1)
    }

    pub fn close(&self) -> Result<(), Failed> {
        let mut message = Message::new();
        message.rpc("IOServiceClose", self.port, self.task.reply, 2816, 0)
    }
}
