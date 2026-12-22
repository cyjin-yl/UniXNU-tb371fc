// SPDX-License-Identifier: MIT
//! Adreno 650 compute state, storage-buffer descriptors and dispatch.
//!
//! Register order and field values follow Mesa's a6xx path (`fd6_compute.cc`, `fd6_program.cc`,
//! `fd6_image.cc`, `fd6_view.cc`) at the revision named in `tables`; the limits are those of the
//! A650 entry in `freedreno_devices.py`. Shaders that need constants, private memory or 128-thread
//! waves are refused, because this module does not emit that state.
//!
//! Precondition: Mesa also writes `SP_MODE_CNTL` (0xab00) and `TPL1_MODE_CNTL` (0xb309) for every
//! shader. This module neither writes nor checks them, so the values of driver initialisation or of
//! an earlier job stay in effect. The caller must have set both.

use crate::tables::{op, reg};
use crate::{Error, Stream, address, split};

/// A register id meaning "the shader does not read this input" (Mesa's `INVALID_REG`).
pub const NO_REGISTER: u8 = 0xfc;
/// Bindless descriptor sets an a6xx compute shader can address.
pub const MAX_SETS: usize = 5;
/// Dwords per bindless descriptor.
pub const DESCRIPTOR_DWORDS: usize = 16;
/// The largest storage buffer Mesa gives the A650, in bytes.
pub const MAX_BUFFER_BYTES: u64 = 1 << 27;
/// Shader code is counted, and here also aligned, in units of 128 bytes.
pub const SHADER_UNIT: u32 = 128;

/// Units of the instruction cache. Longer shaders need a workaround this module does not have.
const MAX_SHADER_UNITS: u32 = 127;
const MAX_LOCAL_SIZE: u32 = 1024;
/// 16 waves of 64 threads: a whole workgroup must fit on one shader processor.
const MAX_WORKGROUP_THREADS: u64 = 16 * 64;
const MAX_SHARED_BYTES: u32 = 32 * 1024;
const MAX_FOOTPRINT: u32 = 48;
const MAX_BRANCH_STACK: u32 = 64;

const RM6_COMPUTE: u32 = 8;
/// `SP_UPDATE_CNTL`: the state of all six shader stages, and compute and graphics UAVs.
const UPDATE_STATES_AND_UAVS: u32 = 0xff;
/// `SP_UPDATE_CNTL`: all five compute bindless sets.
const UPDATE_CS_BINDLESS: u32 = 0x1f << 9;
const CONFIG_ENABLED: u32 = 1 << 8;
const CONFIG_BINDLESS_UAV: u32 = 1 << 2;
const CNTL_0_MERGED_REGISTERS: u32 = 1 << 31;
const PRIVATE_MEMORY_PER_WAVE: u32 = 1 << 31;
const BINDLESS_DESCRIPTOR_64B: u64 = 3;
/// `CP_LOAD_STATE6`: `SS6_INDIRECT` source, `SB6_CS_SHADER` block, `ST6_SHADER` type.
const LOAD_CS_SHADER: u32 = 2 << 16 | 13 << 18;

/// `A6XX_TEX_MEMOBJ` dword 0: linear `FMT6_32_UINT`, swizzle X, Y, Z, one.
const MEMOBJ_R32_UINT: u32 = 1 << 7 | 2 << 10 | 5 << 13 | 0x4b << 22;
/// Dword 2: `A6XX_TEX_BUFFER` with structures of one texel.
const MEMOBJ_BUFFER: u32 = 4 << 29 | 1 << 4;

/// State a shader needs that this module does not emit.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Feature {
    Constants,
    PrivateMemory,
    WaveSize,
}

/// A compiled IR3 compute shader in GPU memory, as the compiler's reflection describes it.
#[derive(Clone, Copy, Debug)]
pub struct Shader {
    pub address: u64,
    /// Size of the binary, padding included: a multiple of `SHADER_UNIT`.
    pub bytes: u32,
    pub local_size: [u32; 3],
    /// Only 64 is supported.
    pub wave_threads: u32,
    pub full_registers: u32,
    pub half_registers: u32,
    /// The hardware value: even, at most 64.
    pub branch_stack: u32,
    /// Must be 0.
    pub constant_vec4s: u32,
    /// Must be 0.
    pub private_bytes: u32,
    /// Threadgroup memory of one workgroup.
    pub shared_bytes: u32,
    /// First shared register (r48.x to r55.y) that receives the workgroup id, or `NO_REGISTER`.
    pub workgroup_id: u8,
    /// First general register that receives the local id, or `NO_REGISTER`.
    pub local_id: u8,
}

impl Shader {
    fn check(&self) -> Result<(), Error> {
        address(self.address, SHADER_UNIT as u64, self.bytes as u64)?;
        let units = self.bytes / SHADER_UNIT;
        if !self.bytes.is_multiple_of(SHADER_UNIT) || units == 0 || units > MAX_SHADER_UNITS {
            return Err(Error::ShaderSize);
        }
        if self.wave_threads != 64 {
            return Err(Error::Unsupported(Feature::WaveSize));
        }
        if self.constant_vec4s != 0 {
            return Err(Error::Unsupported(Feature::Constants));
        }
        if self.private_bytes != 0 {
            return Err(Error::Unsupported(Feature::PrivateMemory));
        }
        if self.local_size.iter().any(|&n| n == 0 || n > MAX_LOCAL_SIZE)
            || self.local_size.iter().map(|&n| n as u64).product::<u64>() > MAX_WORKGROUP_THREADS
        {
            return Err(Error::LocalSize);
        }
        if self.shared_bytes > MAX_SHARED_BYTES {
            return Err(Error::SharedMemory);
        }
        if self.full_registers > MAX_FOOTPRINT
            || self.half_registers > MAX_FOOTPRINT
            || self.branch_stack > MAX_BRANCH_STACK
            || !self.branch_stack.is_multiple_of(2)
            || !(matches!(self.workgroup_id, 192..=221) || self.workgroup_id == NO_REGISTER)
            || !(self.local_id <= 189 || self.local_id == NO_REGISTER)
        {
            return Err(Error::ShaderRegisters);
        }
        Ok(())
    }
}

/// A buffer the shader loads and stores in 4-byte units (`ldib`/`stib` untyped `u32`). Only `stib`
/// has been executed: `ldib` is a valid a6xx instruction, but the QEMU model does not implement it
/// and faults.
#[derive(Clone, Copy, Debug)]
pub struct StorageBuffer {
    pub address: u64,
    pub bytes: u64,
    /// How far from `address` the dispatch can reach. The encoder cannot read this from the
    /// shader, so the caller states it, and a buffer that is too small is refused here instead of
    /// relying on what the GPU does with an out-of-bounds access.
    pub used_bytes: u64,
}

impl StorageBuffer {
    pub fn descriptor(&self) -> Result<[u32; DESCRIPTOR_DWORDS], Error> {
        address(self.address, 4, self.bytes)?;
        if self.bytes == 0 || !self.bytes.is_multiple_of(4) || self.bytes > MAX_BUFFER_BYTES {
            return Err(Error::BufferSize);
        }
        if self.used_bytes > self.bytes {
            return Err(Error::Bounds);
        }
        // The base is a multiple of 64 bytes; the rest becomes a start offset in texels.
        let [low, high] = split(self.address & !63);
        let mut words = [0; DESCRIPTOR_DWORDS];
        words[0] = MEMOBJ_R32_UINT;
        words[1] = (self.bytes / 4) as u32;
        words[2] = MEMOBJ_BUFFER | ((self.address & 63) as u32 / 4) << 16;
        words[4] = low;
        words[5] = high;
        Ok(words)
    }
}

/// Write the descriptors of `buffers` to the start of `table`, one descriptor set. The table is
/// changed only if every buffer is accepted and all of them fit.
pub fn write_descriptors(table: &mut [u32], buffers: &[StorageBuffer]) -> Result<(), Error> {
    if buffers.len() > table.len() / DESCRIPTOR_DWORDS {
        return Err(Error::Full);
    }
    for buffer in buffers {
        buffer.descriptor()?;
    }
    for (slot, buffer) in table.chunks_exact_mut(DESCRIPTOR_DWORDS).zip(buffers) {
        slot.copy_from_slice(&buffer.descriptor()?);
    }
    Ok(())
}

/// One direct dispatch.
#[derive(Clone, Copy, Debug)]
pub struct Dispatch<'a> {
    pub shader: Shader,
    pub groups: [u32; 3],
    /// GPU addresses of descriptor sets 0, 1, ...: every set the shader uses, at least one.
    pub sets: &'a [u64],
}

impl Dispatch<'_> {
    /// Dwords `Stream::dispatch` writes.
    pub const fn dwords(&self) -> usize {
        56 + 4 * self.sets.len()
    }
}

impl Stream<'_> {
    /// Program the compute state, except the two registers named as a precondition of this module,
    /// and start `job`. A refused job leaves the stream unchanged.
    /// This does not wait for the job or flush caches: a fence has to follow.
    pub fn dispatch(&mut self, job: &Dispatch) -> Result<(), Error> {
        let start = self.len;
        let result = self.emit_dispatch(job);
        if result.is_err() {
            self.len = start;
        }
        result
    }

    fn emit_dispatch(&mut self, job: &Dispatch) -> Result<(), Error> {
        let shader = &job.shader;
        shader.check()?;
        if job.sets.is_empty() || job.sets.len() > MAX_SETS {
            return Err(Error::DescriptorSets);
        }
        let mut bases = [0; 2 * MAX_SETS];
        for (base, &set) in bases.chunks_exact_mut(2).zip(job.sets) {
            address(set, 64, 64)?;
            base.copy_from_slice(&split(set | BINDLESS_DESCRIPTOR_64B));
        }
        let bases = &bases[..2 * job.sets.len()];
        let mut threads = [0; 3];
        for ((total, &groups), &local) in threads.iter_mut().zip(&job.groups).zip(&shader.local_size) {
            *total = groups.checked_mul(local).filter(|&n| n != 0).ok_or(Error::Groups)?;
        }
        let units = shader.bytes / SHADER_UNIT;
        let [code_low, code_high] = split(shader.address);
        let [local_x, local_y, local_z] = shader.local_size;
        let [groups_x, groups_y, groups_z] = job.groups;

        self.op(op::CP_SET_MARKER, &[RM6_COMPUTE])?;
        self.write_regs(reg::SP_UPDATE_CNTL, &[UPDATE_STATES_AND_UAVS])?;
        self.write_regs(reg::SP_CS_CONST_CONFIG, &[CONFIG_ENABLED])?;
        // Bindless UAVs only, so no bound UAV, texture or sampler is counted.
        self.write_regs(reg::SP_CS_CONFIG, &[CONFIG_ENABLED | CONFIG_BINDLESS_UAV])?;
        // Then SP_CS_WGE_CNTL: no linear local id, 64-thread waves.
        self.write_regs(reg::SP_CS_CONST_CONFIG_0, &[
            shader.workgroup_id as u32
                | (NO_REGISTER as u32) << 8
                | (NO_REGISTER as u32) << 16
                | (shader.local_id as u32) << 24,
            NO_REGISTER as u32,
        ])?;
        self.write_regs(reg::SP_CS_CNTL_0, &[
            CNTL_0_MERGED_REGISTERS
                | shader.half_registers << 1
                | shader.full_registers << 7
                | shader.branch_stack << 13,
        ])?;
        // Then SP_CS_BASE.
        self.write_regs(reg::SP_CS_PROGRAM_COUNTER_OFFSET, &[0, code_low, code_high])?;
        // Then SP_CS_PVT_MEM_BASE, SP_CS_PVT_MEM_SIZE and SP_CS_TSIZE: no private memory.
        self.write_regs(reg::SP_CS_PVT_MEM_PARAM, &[0, 0, 0, PRIVATE_MEMORY_PER_WAVE, 0])?;
        self.write_regs(reg::SP_CS_INSTR_SIZE, &[units])?;
        self.write_regs(reg::SP_CS_PVT_MEM_STACK_OFFSET, &[0])?;
        self.write_regs(reg::SP_CS_USIZE, &[0])?;
        self.op(op::CP_LOAD_STATE6_FRAG, &[LOAD_CS_SHADER | units << 22, code_low, code_high])?;

        self.write_regs(reg::SP_UPDATE_CNTL, &[UPDATE_CS_BINDLESS])?;
        // The a6xx needs both copies of the set addresses.
        self.write_regs(reg::SP_CS_BINDLESS_BASE, bases)?;
        self.write_regs(reg::HLSQ_CS_BINDLESS_BASE, bases)?;

        self.write_regs(reg::SP_CS_CNTL_1, &[(shader.shared_bytes.saturating_sub(1) / 1024).max(1)])?;
        // SP_CS_NDRANGE_0..6: three dimensions, then global size and offset of each, in threads.
        self.write_regs(reg::SP_CS_NDRANGE_0, &[
            3 | (local_x - 1) << 2 | (local_y - 1) << 12 | (local_z - 1) << 22,
            threads[0], 0, threads[1], 0, threads[2], 0,
        ])?;
        self.write_regs(reg::SP_CS_KERNEL_GROUP_X, &job.groups)?;
        self.op(op::CP_EXEC_CS, &[0, groups_x, groups_y, groups_z])
    }
}
