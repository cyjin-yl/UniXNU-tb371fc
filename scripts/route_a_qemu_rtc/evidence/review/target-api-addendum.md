# RTC target API addendum

Reviewer: `/root/ufs_lun`. This addendum covers only the two changes following the owner's first target compilation. The earlier independent review remains unchanged. The reviewer did not compile, rerun tests, or launch a guest.

Reviewed translation unit SHA-256: `a543684e7edaffa56880d36c566f9a83b8a41f42b036f88e98f9788eb8e36cec`.

Reviewed host shim SHA-256: `089152aeb3804c2bc665e905ab5766d0f5c13bdbbe70707d0db81712b4f52b5e`.

## Target declarations

The actual prepared `osfmk/arm/machine_routines.h`, SHA-256 `6809e5bea8edbee9ca42f44732242fd1973cf77d4dc672a8ecb0b37c55c07600`, declares `ml_io_map_unmappable(vm_offset_t, vm_size_t, uint32_t)` and `ml_io_unmap(vm_offset_t, vm_size_t)` inside its `PEXPERT_KERNEL_PRIVATE || MACH_KERNEL_PRIVATE` region. The new translation unit requires `PEXPERT_KERNEL_PRIVATE=1` for the enabled target build and includes that existing header. It introduces no hand-written substitute prototype.

The requirement is within the enabled RTC feature guard and outside the host-test shim branch. Consequently it does not impose this target-only header requirement on the disabled translation unit or host fixture.

## Registration option

The actual prepared `iokit/IOKit/IOService.h`, SHA-256 `620eec0e4e4cb7cb077c4f4d78770a0ca409dd8efcd8cbc2fa2dafc40014f71c`, defines `kIOServiceSynchronous = 0x00000002` as an option for `registerService()`. Its declaration is `virtual void registerService(IOOptionBits options = 0)`.

The target code now uses the actual `kIOServiceSynchronous` identifier, and the host shim uses the same identifier and value. This preserves the intended synchronous registration request while fixing the earlier incorrect enum name. The previously reviewed backend-ready-before-publication sequence remains intact.

No blocking issue was found in these two changes. The first target failure remains valid preserved evidence; this source inspection does not replace the owner's compile002 result. The owner reports that the same 48 host cases and disabled-feature check passed again; the reviewer did not independently execute them.
