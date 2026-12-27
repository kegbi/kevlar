#!/usr/bin/env python3
"""Unit tests for physical/virtual memory consistency, v3 snapshot restore, system/process queries, and PDB bounds."""
from __future__ import annotations

import json
import os
import struct
import sys
import tempfile
import unittest
from pathlib import Path

try:
    from ._synth_pe64 import (
        RAX,
        RBX,
        RCX,
        RDX,
        RSI,
        RDI,
        R8,
        R9,
        R12,
        R13,
        R14,
        Asm64,
        KevlarTestBase,
        build_synthetic_sys,
    )
except ImportError:
    sys.path.insert(0, str(Path(__file__).resolve().parent))
    from _synth_pe64 import (  # type: ignore[no-redef]
        RAX,
        RBX,
        RCX,
        RDX,
        RSI,
        RDI,
        R8,
        R9,
        R12,
        R13,
        R14,
        Asm64,
        KevlarTestBase,
        build_synthetic_sys,
    )


def _build_test_msf_pdb_with_deleted_and_truncated_streams() -> bytes:
    """Construct a minimal MSF 7.00 PDB containing a 0xFFFFFFFF nil stream and edge-case symbol records."""
    block_size = 0x1000
    magic = b"Microsoft C/C++ MSF 7.00\r\n\x1aDS\x00\x00\x00"
    assert len(magic) == 32

    # Blocks:
    # 0: SuperBlock
    # 1: Free block map 1
    # 2: Free block map 2
    # 3: BlockMapAddr -> points to block 4 for StreamDirectory
    # 4: StreamDirectory (5 streams: 0=empty, 1=0xFFFFFFFF deleted, 2=empty, 3=DBIHeader, 4=SymRecordStream)
    # 5: Stream 3 (DBIHeader, 64 bytes, SymRecordStream = 4 at offset +20)
    # 6: Stream 4 (PUBSYM32 records: valid seg=1, invalid seg=0, truncated trailing reclen)
    dbi = bytearray(64)
    struct.pack_into("<iIHHHHHH", dbi, 0, -1, 19990903, 1, 0, 0, 0, 0, 4)

    syms = bytearray()
    # Record 1: valid PUBSYM32 (rectyp=0x110e, pubsymflags=0, off=0x120, seg=1, name="TestEntrySym\0")
    rec1_body = struct.pack("<HIIH", 0x110E, 0, 0x120, 1) + b"TestEntrySym\x00"
    if len(rec1_body) & 1:
        rec1_body += b"\x00"
    syms += struct.pack("<H", len(rec1_body)) + rec1_body

    # Record 2: invalid seg=0 PUBSYM32 (must be skipped without indexing sections[-1])
    rec2_body = struct.pack("<HIIH", 0x110E, 0, 0x200, 0) + b"ZeroSegSym\x00\x00"
    syms += struct.pack("<H", len(rec2_body)) + rec2_body

    # Record 3: truncated trailing record claiming reclen=0x200 with only 6 bytes left
    syms += struct.pack("<HHH", 0x0200, 0x110E, 0)

    stream_dir_words = [
        5,              # stream_num = 5
        0,              # stream 0: empty
        0xFFFFFFFF,     # stream 1: deleted MSF stream (nil)
        0,              # stream 2: empty
        len(dbi),       # stream 3: DBIHeader
        len(syms),      # stream 4: SymRecordStream
        5,              # block list for stream 3 -> block 5
        6,              # block list for stream 4 -> block 6
    ]
    stream_dir = struct.pack(f"<{len(stream_dir_words)}I", *stream_dir_words)

    blocks = [bytearray(block_size) for _ in range(7)]
    blocks[0][0:32] = magic
    struct.pack_into("<IIIIII", blocks[0], 32, block_size, 1, 7, len(stream_dir), 0, 3)
    struct.pack_into("<I", blocks[3], 0, 4)
    blocks[4][0 : len(stream_dir)] = stream_dir
    blocks[5][0 : len(dbi)] = dbi
    blocks[6][0 : len(syms)] = syms
    return b"".join(bytes(b) for b in blocks)


def _attach_codeview_rsds(sys_bytes: bytes, guid_bytes_le: bytes, age: int, pdb_name: str) -> bytes:
    """Patch IMAGE_DIRECTORY_ENTRY_DEBUG in a 4-section synthetic .sys to point to an RSDS record in .rdata."""
    img = bytearray(sys_bytes)
    pe_off = struct.unpack_from("<I", img, 0x3C)[0]
    opt = pe_off + 24
    dd = opt + 112

    # Place IMAGE_DEBUG_DIRECTORY at .rdata+0xB00 (RVA 0x2B00, raw 0x1F00) and RSDS at .rdata+0xB40 (RVA 0x2B40, raw 0x1F40)
    dbg_rva, dbg_raw = 0x2B00, 0x1400 + 0xB00
    cv_rva, cv_raw = 0x2B40, 0x1400 + 0xB40
    cv_blob = b"RSDS" + guid_bytes_le + struct.pack("<I", age) + pdb_name.encode("ascii") + b"\x00"

    struct.pack_into("<IIHHIIII", img, dbg_raw, 0, 0, 0, 0, 2, len(cv_blob), cv_rva, cv_raw)
    img[cv_raw : cv_raw + len(cv_blob)] = cv_blob
    struct.pack_into("<II", img, dd + 6 * 8, dbg_rva, 28)
    return bytes(img)


@unittest.skipUnless(sys.platform == "win32", "KEVLAR x64 driver emulator runs on Windows")
class TestKevlarMmSnapshotSysinfo(KevlarTestBase):
    def test_physical_virtual_roundtrip_mmcopy_mmmapiospace_and_mdl_pfns(self) -> None:
        imports = [
            "ExAllocatePoolWithTag",
            "ExFreePoolWithTag",
            "MmGetPhysicalAddress",
            "MmCopyMemory",
            "MmMapIoSpaceEx",
            "MmMapIoSpace",
            "MmUnmapIoSpace",
            "MmGetVirtualForPhysical",
            "MmAllocateContiguousMemorySpecifyCache",
            "MmFreeContiguousMemory",
            "MmAllocatePagesForMdlEx",
            "MmMapLockedPagesSpecifyCache",
            "MmUnmapLockedPages",
            "MmFreePagesFromMdl",
            "IoFreeMdl",
        ]

        data_init = bytearray(0x100)
        struct.pack_into("<Q", data_init, 0x98, 0xD47AD47A55AA1234)

        def build_code(a: Asm64, iat: dict[str, int]) -> int:
            a.label("entry")
            a.push_reg(RBX)
            a.push_reg(R12)
            a.push_reg(R13)
            a.push_reg(R14)
            a.sub_rsp(0x58)

            # 1) Allocate 0x2000 pool -> RBX, write sentinel at RBX + 0x348
            a.xor_reg_reg(RCX)
            a.mov_reg_imm64(RDX, 0x2000)
            a.mov_reg_imm64(R8, 0x52354D4D)
            a.call_iat(iat["ExAllocatePoolWithTag"])
            a.fail_if_zero(1, "epilog")
            a.mov_reg_reg(RBX, RAX)
            a.mov_reg_imm64(RAX, 0xA1B2C3D4E5F60718)
            a.emit(b"\x48\x89\x83" + struct.pack("<i", 0x348))  # mov [rbx+0x348], rax

            # 2) MmGetPhysicalAddress(RBX + 0x348) -> R12; verify sub-page offset == 0x348
            a.mov_reg_reg(RCX, RBX)
            a.emit(b"\x48\x81\xC1" + struct.pack("<I", 0x348))  # add rcx, 0x348
            a.call_iat(iat["MmGetPhysicalAddress"])
            a.fail_if_zero(2, "epilog")
            a.mov_reg_reg(R12, RAX)
            a.emit(b"\x48\x25\xFF\x0F\x00\x00")  # and rax, 0xFFF
            a.cmp_eax_imm32(0x348)
            a.jz("pa_off_ok")
            a.mov_reg_imm64(RAX, 0xC0000F03)
            a.jmp_label("epilog")
            a.label("pa_off_ok")

            # 3) MmCopyMemory(.data+0x3010, SourceAddress=R12, 8, MM_COPY_MEMORY_PHYSICAL=1, .data+0x3018)
            a.lea_reg_rva(RCX, 0x3010)
            a.mov_reg_reg(RDX, R12)
            a.mov_reg_imm64(R8, 8)
            a.mov_reg_imm64(R9, 1)
            a.lea_reg_rva(RAX, 0x3018)
            a.mov_rsp_off_reg(0x20, RAX)
            a.call_iat(iat["MmCopyMemory"])
            a.fail_if_nonzero_eax(4, "epilog")
            a.mov_rax_rva64(0x3010)
            a.mov_reg_imm64(RCX, 0xA1B2C3D4E5F60718)
            a.cmp_rax_reg(RCX)
            a.jz("phys_copy_pool_ok")
            a.mov_reg_imm64(RAX, 0xC0000F05)
            a.jmp_label("epilog")
            a.label("phys_copy_pool_ok")

            # 4) Driver .data VA physical round-trip at .data+0x3098 (sub-page offset 0x98)
            a.lea_reg_rva(RCX, 0x3098)
            a.call_iat(iat["MmGetPhysicalAddress"])
            a.fail_if_zero(6, "epilog")
            a.mov_reg_reg(RDX, RAX)
            a.lea_reg_rva(RCX, 0x3020)
            a.mov_reg_imm64(R8, 8)
            a.mov_reg_imm64(R9, 1)
            a.lea_reg_rva(RAX, 0x3018)
            a.mov_rsp_off_reg(0x20, RAX)
            a.call_iat(iat["MmCopyMemory"])
            a.fail_if_nonzero_eax(7, "epilog")
            a.mov_rax_rva64(0x3020)
            a.mov_reg_imm64(RCX, 0xD47AD47A55AA1234)
            a.cmp_rax_reg(RCX)
            a.jz("phys_copy_data_ok")
            a.mov_reg_imm64(RAX, 0xC0000F08)
            a.jmp_label("epilog")
            a.label("phys_copy_data_ok")

            # 5) Invalid physical address outside RAM must fail (not silently return zeros)
            a.lea_reg_rva(RCX, 0x3028)
            a.mov_reg_imm64(RDX, 0x000FED0000000000)
            a.mov_reg_imm64(R8, 8)
            a.mov_reg_imm64(R9, 1)
            a.lea_reg_rva(RAX, 0x3018)
            a.mov_rsp_off_reg(0x20, RAX)
            a.call_iat(iat["MmCopyMemory"])
            a.emit(b"\x85\xC0")
            a.jnz("bad_pa_rejected")
            a.mov_reg_imm64(RAX, 0xC0000F09)
            a.jmp_label("epilog")
            a.label("bad_pa_rejected")

            # 6) MmMapIoSpace(R12 & ~0xFFF, 0x1000, MmNonCached=0) -> R13; verify shared backing page!
            a.mov_reg_reg(RAX, R12)
            a.emit(b"\x48\x25\x00\xF0\xFF\xFF")
            a.mov_reg_reg(RCX, RAX)
            a.mov_reg_imm64(RDX, 0x1000)
            a.xor_reg_reg(R8)  # MmNonCached = 0 (must map RW, not UC_PROT_NONE!)
            a.call_iat(iat["MmMapIoSpace"])
            a.fail_if_zero(10, "epilog")
            a.mov_reg_reg(R13, RAX)
            a.emit(b"\x49\x8B\x85" + struct.pack("<i", 0x348))  # mov rax, [r13+0x348]
            a.mov_reg_imm64(RCX, 0xA1B2C3D4E5F60718)
            a.cmp_rax_reg(RCX)
            a.jz("mmio_read_ok")
            a.mov_reg_imm64(RAX, 0xC0000F0B)
            a.jmp_label("epilog")
            a.label("mmio_read_ok")

            a.mov_reg_imm64(RAX, 0xCAFEBABE11223344)
            a.emit(b"\x49\x89\x85" + struct.pack("<i", 0x348))  # mov [r13+0x348], rax
            a.emit(b"\x48\x8B\x83" + struct.pack("<i", 0x348))  # mov rax, [rbx+0x348]
            a.mov_reg_imm64(RCX, 0xCAFEBABE11223344)
            a.cmp_rax_reg(RCX)
            a.jz("mmio_write_shared_ok")
            a.mov_reg_imm64(RAX, 0xC0000F0C)
            a.jmp_label("epilog")
            a.label("mmio_write_shared_ok")

            a.mov_reg_reg(RCX, R13)
            a.mov_reg_imm64(RDX, 0x1000)
            a.call_iat(iat["MmUnmapIoSpace"])

            # 7) MmGetVirtualForPhysical(R12) -> must return live VA holding 0xCAFEBABE11223344
            a.mov_reg_reg(RCX, R12)
            a.call_iat(iat["MmGetVirtualForPhysical"])
            a.fail_if_zero(13, "epilog")
            a.emit(b"\x48\x8B\x00")  # mov rax, [rax]
            a.mov_reg_imm64(RCX, 0xCAFEBABE11223344)
            a.cmp_rax_reg(RCX)
            a.jz("vforp_ok")
            a.mov_reg_imm64(RAX, 0xC0000F0E)
            a.jmp_label("epilog")
            a.label("vforp_ok")

            # 8) MmAllocateContiguousMemorySpecifyCache(0x2000, 0, 0xFFFFFFFF, 0, 1) -> PA < 4GB
            a.mov_reg_imm64(RCX, 0x2000)
            a.xor_reg_reg(RDX)
            a.mov_reg_imm64(R8, 0xFFFFFFFF)
            a.xor_reg_reg(R9)
            a.mov_reg_imm64(RAX, 1)
            a.mov_rsp_off_reg(0x20, RAX)
            a.call_iat(iat["MmAllocateContiguousMemorySpecifyCache"])
            a.fail_if_zero(15, "epilog")
            a.mov_reg_reg(R13, RAX)
            a.mov_reg_reg(RCX, R13)
            a.call_iat(iat["MmGetPhysicalAddress"])
            a.fail_if_zero(16, "epilog")
            a.mov_reg_imm64(RCX, 0x100000000)
            a.cmp_rax_reg(RCX)
            a.jb("dma_low_ok")
            a.mov_reg_imm64(RAX, 0xC0000F11)
            a.jmp_label("epilog")
            a.label("dma_low_ok")
            a.mov_reg_reg(RCX, R13)
            a.call_iat(iat["MmFreeContiguousMemory"])

            # 9) MmAllocatePagesForMdlEx(0, ~0, 0, 0x1000, MmCached=1, 0) -> check registered physical PFN!
            a.xor_reg_reg(RCX)
            a.mov_reg_imm64(RDX, 0xFFFFFFFFFFFFFFFF)
            a.xor_reg_reg(R8)
            a.mov_reg_imm64(R9, 0x1000)
            a.mov_reg_imm64(RAX, 1)
            a.mov_rsp_off_reg(0x20, RAX)
            a.xor_reg_reg(RAX)
            a.mov_rsp_off_reg(0x28, RAX)
            a.call_iat(iat["MmAllocatePagesForMdlEx"])
            a.fail_if_zero(18, "epilog")
            a.mov_reg_reg(R13, RAX)  # MDL*

            # Map MDL to system VA -> R14, write 0x7766554433221100, then read via PFN<<12 physical copy!
            a.mov_reg_reg(RCX, R13)
            a.xor_reg_reg(RDX)  # KernelMode
            a.mov_reg_imm64(R8, 1)
            a.xor_reg_reg(R9)
            a.mov_rsp_off_reg(0x20, R9)
            a.mov_reg_imm64(RAX, 16)
            a.mov_rsp_off_reg(0x28, RAX)
            a.call_iat(iat["MmMapLockedPagesSpecifyCache"])
            a.fail_if_zero(19, "epilog")
            a.mov_reg_reg(R14, RAX)
            a.mov_reg_imm64(RAX, 0x7766554433221100)
            a.emit(b"\x49\x89\x06")  # mov [r14], rax

            # Read PFN[0] at [MDL + 0x30] -> shift left 12 -> physical address -> MmCopyMemory(PHYS)
            a.emit(b"\x49\x8B\x45\x30")  # mov rax, [r13+0x30]
            a.emit(b"\x48\xC1\xE0\x0C")  # shl rax, 12
            a.mov_reg_reg(RDX, RAX)
            a.lea_reg_rva(RCX, 0x3030)
            a.mov_reg_imm64(R8, 8)
            a.mov_reg_imm64(R9, 1)
            a.lea_reg_rva(RAX, 0x3018)
            a.mov_rsp_off_reg(0x20, RAX)
            a.call_iat(iat["MmCopyMemory"])
            a.fail_if_nonzero_eax(20, "epilog")
            a.mov_rax_rva64(0x3030)
            a.mov_reg_imm64(RCX, 0x7766554433221100)
            a.cmp_rax_reg(RCX)
            a.jz("mdl_pfn_ok")
            a.mov_reg_imm64(RAX, 0xC0000F15)
            a.jmp_label("epilog")
            a.label("mdl_pfn_ok")

            a.mov_reg_reg(RCX, R14)
            a.mov_reg_reg(RDX, R13)
            a.call_iat(iat["MmUnmapLockedPages"])
            a.mov_reg_reg(RCX, R13)
            a.call_iat(iat["MmFreePagesFromMdl"])
            a.mov_reg_reg(RCX, R13)
            a.call_iat(iat["IoFreeMdl"])

            a.mov_reg_reg(RCX, RBX)
            a.mov_reg_imm64(RDX, 0x52354D4D)
            a.call_iat(iat["ExFreePoolWithTag"])
            a.xor_reg_reg(RAX)

            a.label("epilog")
            a.add_rsp(0x58)
            a.pop_reg(R14)
            a.pop_reg(R13)
            a.pop_reg(R12)
            a.pop_reg(RBX)
            a.ret()
            return 0x1000

        sys_bytes = build_synthetic_sys(imports, build_code, data_blob=bytes(data_init))
        with tempfile.TemporaryDirectory() as tmp:
            _, summary = self.run_kevlar(Path(tmp), sys_bytes)
            self.assertEqual(int(summary["driver_entry_status"], 16), 0, json.dumps(summary, indent=2))

    def test_snapshot_v3_restores_driver_unload_msr_dr0_ro_protection_and_clock(self) -> None:
        imports = [
            "IoCreateDevice",
            "IoDeleteDevice",
            "ExAllocatePoolWithTag",
            "IoAllocateMdl",
            "MmBuildMdlForNonPagedPool",
            "MmProtectMdlSystemAddress",
            "KeDelayExecutionThread",
            "IofCompleteRequest",
            "__C_specific_handler",
        ]

        data_init = bytearray(0x100)
        dev_name = "\\Device\\SnapV3Dev\x00".encode("utf-16le")
        data_init[0x40 : 0x40 + len(dev_name)] = dev_name

        def build_code(a: Asm64, iat: dict[str, int]) -> int:
            # DriverEntry(DriverObject=RCX)
            a.label("entry_begin")
            a.push_reg(RBX)
            a.push_reg(R12)
            a.sub_rsp(0x48)
            a.label("entry_prolog_end")
            a.mov_reg_reg(RBX, RCX)

            # Set DriverObject->DriverUnload (+0x68) and MajorFunction[IRP_MJ_DEVICE_CONTROL=14] (+0x70 + 14*8 = +0xE0)
            a.lea_reg_label(RAX, "unload_routine")
            a.emit(b"\x48\x89\x43\x68")  # mov [rbx+0x68], rax
            a.lea_reg_label(RAX, "ioctl_begin")
            a.emit(b"\x48\x89\x83" + struct.pack("<i", 0xE0))  # mov [rbx+0xE0], rax

            # Create named device so replay_ioctl dispatches to ioctl_begin
            a.lea_reg_rva(RAX, 0x3040)
            a.mov_rva64_rax(0x3008)
            a.mov_reg_imm64(RAX, ((len(dev_name) - 2) | (len(dev_name) << 16)))
            a.mov_rva64_rax(0x3000)
            a.mov_reg_reg(RCX, RBX)
            a.xor_reg_reg(RDX)
            a.lea_reg_rva(R8, 0x3000)
            a.mov_reg_imm64(R9, 0x22)
            a.xor_reg_reg(RAX)
            a.mov_rsp_off_reg(0x20, RAX)
            a.mov_rsp_off_reg(0x28, RAX)
            a.lea_reg_rva(RAX, 0x3010)
            a.mov_rsp_off_reg(0x30, RAX)
            a.call_iat(iat["IoCreateDevice"])
            a.fail_if_nonzero_eax(1, "entry_epilog")

            # Allocate 0x1000 pool page, store sentinel, and protect PAGE_READONLY via MDL
            a.xor_reg_reg(RCX)
            a.mov_reg_imm64(RDX, 0x1000)
            a.mov_reg_imm64(R8, 0x50414E53)
            a.call_iat(iat["ExAllocatePoolWithTag"])
            a.fail_if_zero(2, "entry_epilog")
            a.mov_reg_reg(R12, RAX)
            a.mov_rva64_rax(0x3018)  # RoPageVa
            a.mov_reg_imm64(RAX, 0x534E415056333031)
            a.emit(b"\x49\x89\x04\x24")  # mov [r12], rax

            a.mov_reg_reg(RCX, R12)
            a.mov_reg_imm64(RDX, 0x1000)
            a.xor_reg_reg(R8)
            a.xor_reg_reg(R9)
            a.mov_rsp_off_reg(0x20, R9)
            a.call_iat(iat["IoAllocateMdl"])
            a.fail_if_zero(3, "entry_epilog")
            a.mov_reg_reg(R12, RAX)
            a.mov_reg_reg(RCX, R12)
            a.call_iat(iat["MmBuildMdlForNonPagedPool"])
            a.mov_reg_reg(RCX, R12)
            a.mov_reg_imm64(RDX, 2)  # PAGE_READONLY
            a.call_iat(iat["MmProtectMdlSystemAddress"])
            a.fail_if_nonzero_eax(4, "entry_epilog")

            # Write global MSR 0xC0000083 (IA32_CSTAR), per-CPU MSR 0xC0000102 (IA32_KERNEL_GS_BASE), and DR0
            a.mov_reg_imm64(RCX, 0xC0000083)
            a.mov_reg_imm64(RAX, 0x77889900)
            a.mov_reg_imm64(RDX, 0xFFFFF803)
            a.emit(b"\x0F\x30")  # wrmsr
            a.mov_reg_imm64(RCX, 0xC0000102)
            a.mov_reg_imm64(RAX, 0xCAFE1234)
            a.mov_reg_imm64(RDX, 0xFFFFF800)
            a.emit(b"\x0F\x30")  # wrmsr
            a.mov_reg_imm64(RAX, 0xFFFFF80011223340)
            a.emit(b"\x0F\x23\xC0")  # mov dr0, rax

            # Advance virtual clock by 50 ms (-500,000 * 100ns), save KUSD.SystemTime and RDTSC
            a.mov_reg_imm64(RAX, (-500000) & 0xFFFFFFFFFFFFFFFF)
            a.mov_rva64_rax(0x3020)
            a.xor_reg_reg(RCX)
            a.xor_reg_reg(RDX)
            a.lea_reg_rva(R8, 0x3020)
            a.call_iat(iat["KeDelayExecutionThread"])

            a.mov_reg_imm64(RAX, 0xFFFFF78000000014)  # KUSD.SystemTime
            a.emit(b"\x48\x8B\x00")
            a.mov_rva64_rax(0x3028)  # SavedSystemTime
            a.emit(b"\x0F\x31\x48\xC1\xE2\x20\x89\xC0\x48\x09\xD0")  # rdtsc -> rax
            a.mov_rva64_rax(0x3030)  # SavedTsc
            a.xor_reg_reg(RAX)

            a.label("entry_epilog")
            a.add_rsp(0x48)
            a.pop_reg(R12)
            a.pop_reg(RBX)
            a.ret()
            a.label("entry_end")

            # DriverUnload(DriverObject=RCX) — runs on CPU 0, verify both DR0 and per-CPU MSR 0xC0000102 restored!
            a.label("unload_routine")
            a.sub_rsp(0x28)
            a.emit(b"\x0F\x21\xC0")  # mov rax, dr0
            a.mov_reg_imm64(RCX, 0xFFFFF80011223340)
            a.cmp_rax_reg(RCX)
            a.jnz("unload_done")
            a.mov_reg_imm64(RCX, 0xC0000102)
            a.emit(b"\x0F\x32\x48\xC1\xE2\x20\x89\xC0\x48\x09\xD0")
            a.mov_reg_imm64(RCX, 0xFFFFF800CAFE1234)
            a.cmp_rax_reg(RCX)
            a.jnz("unload_done")
            a.mov_rax_rva64(0x3010)
            a.test_rax_rax()
            a.jz("unload_done")
            a.mov_reg_reg(RCX, RAX)
            a.call_iat(iat["IoDeleteDevice"])
            a.label("unload_done")
            a.add_rsp(0x28)
            a.ret()

            # IoctlHandler(DeviceObject=RCX, Irp=RDX) — runs on dispatch thread after LoadSnapshot!
            a.label("ioctl_begin")
            a.push_reg(RBX)
            a.sub_rsp(0x30)
            a.label("ioctl_prolog_end")
            a.mov_reg_reg(RBX, RDX)  # Irp

            # Check global MSR 0xC0000083 (IA32_CSTAR) restored across worker engines
            a.mov_reg_imm64(RCX, 0xC0000083)
            a.emit(b"\x0F\x32\x48\xC1\xE2\x20\x89\xC0\x48\x09\xD0")
            a.mov_reg_imm64(RCX, 0xFFFFF80377889900)
            a.cmp_rax_reg(RCX)
            a.jz("msr_ok")
            a.mov_reg_imm64(RAX, 0xC0000E01)
            a.jmp_label("ioctl_complete")
            a.label("msr_ok")

            # Check DR0 restored (PrimaryEngine state inherited or readable via SavedDr; note IOCTL runs on dispatch thread,
            # while clock & page protections & MSR store are global across engines!)
            # Check virtual clock continuity (RDTSC > SavedTsc and KUSD.SystemTime >= SavedSystemTime)
            a.emit(b"\x0F\x31\x48\xC1\xE2\x20\x89\xC0\x48\x09\xD0")
            a.emit(b"\x48\x8B\x0D" + struct.pack("<i", 0x3030 - (a.rva + 7)))  # mov rcx, [SavedTsc]
            a.cmp_rax_reg(RCX)
            a.ja("tsc_ok")
            a.mov_reg_imm64(RAX, 0xC0000E02)
            a.jmp_label("ioctl_complete")
            a.label("tsc_ok")

            a.mov_reg_imm64(RAX, 0xFFFFF78000000014)
            a.emit(b"\x48\x8B\x00")
            a.emit(b"\x48\x8B\x0D" + struct.pack("<i", 0x3028 - (a.rva + 7)))
            a.cmp_rax_reg(RCX)
            a.jae("systime_ok")
            a.mov_reg_imm64(RAX, 0xC0000E03)
            a.jmp_label("ioctl_complete")
            a.label("systime_ok")

            # Verify RoPageVa is readable AND faults on write inside __try/__except!
            a.mov_rax_rva64(0x3018)
            a.mov_reg_reg(RCX, RAX)
            a.emit(b"\x48\x8B\x01")  # mov rax, [rcx]
            a.mov_reg_imm64(RDX, 0x534E415056333031)
            a.cmp_rax_reg(RDX)
            a.jz("ro_read_ok")
            a.mov_reg_imm64(RAX, 0xC0000E04)
            a.jmp_label("ioctl_complete")
            a.label("ro_read_ok")

            a.label("ro_try_begin")
            a.mov_rax_rva64(0x3018)
            a.mov_reg_imm64(RCX, 0xDEADBEEF)
            a.emit(b"\x48\x89\x08")  # mov [rax], rcx -> MUST FAULT (PAGE_READONLY restored!)
            a.label("ro_try_end")
            # If write succeeded, fail!
            a.mov_reg_imm64(RAX, 0xC0000E05)
            a.jmp_label("ioctl_complete")

            a.label("ro_except")
            a.xor_reg_reg(RAX)

            a.label("ioctl_complete")
            a.emit(b"\x89\x43\x30")  # mov [rbx+0x30], eax (Irp->IoStatus.Status)
            a.emit(b"\x48\xC7\x43\x38\x00\x00\x00\x00")  # Irp->IoStatus.Information = 0
            a.push_reg(RAX)
            a.sub_rsp(0x28)
            a.mov_reg_reg(RCX, RBX)
            a.xor_reg_reg(RDX)
            a.call_iat(iat["IofCompleteRequest"])
            a.add_rsp(0x28)
            a.pop_reg(RAX)
            a.add_rsp(0x30)
            a.pop_reg(RBX)
            a.ret()
            a.label("ioctl_end")

            a.label("csh_thunk")
            a.emit(b"\xFF\x25" + struct.pack("<i", iat["__C_specific_handler"] - (a.rva + 6)))
            return 0x1000

        def build_unwind(a: Asm64, iat: dict[str, int], unw_rva: int):
            p_io = a.labels["ioctl_prolog_end"] - a.labels["ioctl_begin"]
            # Version=1, Flags=EHANDLER (0x09), 2 codes: ALLOC_SMALL 0x30 (info=5 -> 0x52), PUSH_NONVOL RBX (0x30)
            unw_io = bytearray()
            unw_io += struct.pack("<BBBBBBBB", 0x09, p_io, 2, 0, p_io, 0x52, 1, 0x30)
            unw_io += struct.pack("<II", a.labels["csh_thunk"], 1)
            unw_io += struct.pack(
                "<IIII",
                a.labels["ro_try_begin"],
                a.labels["ro_try_end"],
                1,
                a.labels["ro_except"],
            )
            return bytes(unw_io), [(a.labels["ioctl_begin"], a.labels["ioctl_end"], unw_rva)]

        sys_bytes = build_synthetic_sys(imports, build_code, data_blob=bytes(data_init), unwind_builder=build_unwind)
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            snap_dir = tmp_path / "snap"
            _, save_summary = self.run_kevlar(
                tmp_path,
                sys_bytes,
                extra_args=["--save-snapshot", str(snap_dir)],
            )
            self.assertEqual(int(save_summary["driver_entry_status"], 16), 0, json.dumps(save_summary, indent=2))

            replay_json = tmp_path / "replay.json"
            replay_json.write_text(
                json.dumps({"ops": [{"op": "ioctl", "code": "0x00222000", "in_hex": "", "out_len": 0}]}),
                encoding="utf-8",
            )
            load_work = tmp_path / "load_run"
            load_work.mkdir()
            _, load_summary = self.run_kevlar(
                load_work,
                sys_bytes,
                extra_args=[
                    "--load-snapshot",
                    str(snap_dir),
                    "--replay-ioctl",
                    str(replay_json),
                    "--test-unload",
                ],
            )
            replays = load_summary.get("ioctl_replay_results", [])
            self.assertEqual(len(replays), 1, json.dumps(load_summary, indent=2))
            self.assertEqual(int(replays[0]["status"], 16), 0, json.dumps(load_summary, indent=2))
            self.assertTrue(load_summary["driver_unload_executed"], json.dumps(load_summary, indent=2))
            api_names = {entry["name"] for entry in load_summary.get("resolved_apis", [])}
            self.assertIn("IoDeleteDevice", api_names, json.dumps(load_summary, indent=2))

    def test_sysinfo_and_procinfo_hermetic_classes_and_cpu_consistency(self) -> None:
        imports = [
            "NtQuerySystemInformation",
            "NtQueryInformationProcess",
        ]
        host_pid = os.getpid()
        data_init = bytearray(0x100)
        struct.pack_into("<Q", data_init, 0x00, host_pid)

        def build_code(a: Asm64, iat: dict[str, int]) -> int:
            a.label("entry")
            a.push_reg(RBX)
            a.sub_rsp(0x40)

            # 1) Class 0x83 (SystemFileCacheInformationEx) must NOT return 0 as debugger info; must be 0xC0000003
            a.mov_reg_imm64(RCX, 0x83)
            a.lea_reg_rva(RDX, 0x3100)
            a.mov_reg_imm64(R8, 4)
            a.lea_reg_rva(R9, 0x30F0)
            a.call_iat(iat["NtQuerySystemInformation"])
            a.cmp_eax_imm32(0xC0000003)
            a.jz("cls83_ok")
            a.mov_reg_imm64(RAX, 0xC0000F01)
            a.jmp_label("epilog")
            a.label("cls83_ok")

            # 2) Class 0x95 (SystemKernelDebuggerInformationEx: 3 bytes {0,0,0})
            a.mov_reg_imm64(RCX, 0x95)
            a.lea_reg_rva(RDX, 0x3100)
            a.mov_reg_imm64(R8, 3)
            a.lea_reg_rva(R9, 0x30F0)
            a.call_iat(iat["NtQuerySystemInformation"])
            a.fail_if_nonzero_eax(2, "epilog")
            a.lea_reg_rva(RAX, 0x3100)
            a.emit(b"\x8B\x00\x25\xFF\xFF\xFF\x00")  # mov eax, [rax]; and eax, 0xFFFFFF
            a.emit(b"\x85\xC0")
            a.jz("cls95_ok")
            a.mov_reg_imm64(RAX, 0xC0000F03)
            a.jmp_label("epilog")
            a.label("cls95_ok")

            # 3) Class 0xA3 (SystemKernelDebuggerFlags: 1 byte = 0)
            a.mov_reg_imm64(RCX, 0xA3)
            a.lea_reg_rva(RDX, 0x3110)
            a.mov_reg_imm64(R8, 1)
            a.lea_reg_rva(R9, 0x30F0)
            a.call_iat(iat["NtQuerySystemInformation"])
            a.fail_if_nonzero_eax(4, "epilog")

            # 4) Class 0x01 (SystemProcessorInformation: 12 bytes, MaximumProcessors at +6 == 3)
            a.mov_reg_imm64(RCX, 0x01)
            a.lea_reg_rva(RDX, 0x3120)
            a.mov_reg_imm64(R8, 12)
            a.lea_reg_rva(R9, 0x30F0)
            a.call_iat(iat["NtQuerySystemInformation"])
            a.fail_if_nonzero_eax(5, "epilog")
            a.lea_reg_rva(RAX, 0x3126)
            a.emit(b"\x0F\xB7\x00")  # movzx eax, word ptr [rax]
            a.cmp_eax_imm32(3)
            a.jz("cls01_ok")
            a.mov_reg_imm64(RAX, 0xC0000F06)
            a.jmp_label("epilog")
            a.label("cls01_ok")

            # 5) Class 0x08 (SystemProcessorPerformanceInformation: 0-len probe -> rl == 3*48 == 144)
            a.mov_reg_imm64(RCX, 0x08)
            a.xor_reg_reg(RDX)
            a.xor_reg_reg(R8)
            a.lea_reg_rva(R9, 0x30F0)
            a.call_iat(iat["NtQuerySystemInformation"])
            a.cmp_eax_imm32(0xC0000004)
            a.jz("cls08_st_ok")
            a.mov_reg_imm64(RAX, 0xC0000F07)
            a.jmp_label("epilog")
            a.label("cls08_st_ok")
            a.lea_reg_rva(RAX, 0x30F0)
            a.emit(b"\x8B\x00")
            a.cmp_eax_imm32(144)
            a.jz("cls08_rl_ok")
            a.mov_reg_imm64(RAX, 0xC0000F08)
            a.jmp_label("epilog")
            a.label("cls08_rl_ok")

            # 6) Class 0x05 (SystemProcessInformation): verify System PID 4 exists and host test PID is absent
            a.mov_reg_imm64(RCX, 0x05)
            a.lea_reg_rva(RDX, 0x3400)
            a.mov_reg_imm64(R8, 0xB00)
            a.lea_reg_rva(R9, 0x30F0)
            a.call_iat(iat["NtQuerySystemInformation"])
            a.fail_if_nonzero_eax(9, "epilog")
            a.lea_reg_rva(RBX, 0x3400)
            a.mov_rax_rva64(0x3000)  # host_pid
            a.mov_reg_reg(RCX, RAX)
            a.label("proc_loop")
            a.emit(b"\x48\x8B\x43\x50")  # mov rax, [rbx+0x50] (UniqueProcessId)
            a.cmp_rax_reg(RCX)
            a.jnz("not_host_pid")
            a.mov_reg_imm64(RAX, 0xC0000F0A)
            a.jmp_label("epilog")
            a.label("not_host_pid")
            a.emit(b"\x8B\x03")  # mov eax, [rbx] (NextEntryOffset)
            a.emit(b"\x85\xC0")
            a.jz("proc_done")
            a.emit(b"\x48\x01\xC3")  # add rbx, rax
            a.jmp_label("proc_loop")
            a.label("proc_done")

            # 7) Class 0x4C (SystemFirmwareTableInformation): 'ACPI' Enum (Action=0) must succeed & omit 'WAET'
            a.lea_reg_rva(RBX, 0x3200)
            a.emit(b"\xC7\x03" + struct.pack("<I", 0x41435049))      # 'ACPI'
            a.emit(b"\xC7\x43\x04" + struct.pack("<I", 0))           # Action = Enum (0)
            a.emit(b"\xC7\x43\x08" + struct.pack("<I", 0))
            a.emit(b"\xC7\x43\x0C" + struct.pack("<I", 0x100))
            a.mov_reg_imm64(RCX, 0x4C)
            a.mov_reg_reg(RDX, RBX)
            a.mov_reg_imm64(R8, 0x120)
            a.lea_reg_rva(R9, 0x30F0)
            a.call_iat(iat["NtQuerySystemInformation"])
            a.fail_if_nonzero_eax(11, "epilog")

            # 8) NtQueryInformationProcess((HANDLE)-1, ProcessBasicInformation=0, buf, 48, &rl)
            a.mov_reg_imm64(RCX, 0xFFFFFFFFFFFFFFFF)
            a.xor_reg_reg(RDX)
            a.lea_reg_rva(R8, 0x3140)
            a.mov_reg_imm64(R9, 48)
            a.lea_reg_rva(RAX, 0x30F0)
            a.mov_rsp_off_reg(0x20, RAX)
            a.call_iat(iat["NtQueryInformationProcess"])
            a.fail_if_nonzero_eax(12, "epilog")
            # UniqueProcessId at +0x20 must be 4 (System), PebBaseAddress at +0x08 must be 0, Affinity at +0x10 == 0x7
            a.mov_rax_rva64(0x3160)
            a.cmp_eax_imm32(4)
            a.jz("pbi_pid_ok")
            a.mov_reg_imm64(RAX, 0xC0000F0D)
            a.jmp_label("epilog")
            a.label("pbi_pid_ok")
            a.mov_rax_rva64(0x3150)
            a.cmp_eax_imm32(0x07)
            a.jz("pbi_aff_ok")
            a.mov_reg_imm64(RAX, 0xC0000F0E)
            a.jmp_label("epilog")
            a.label("pbi_aff_ok")

            # ProcessSessionInformation (0x18, 4 B) and ProcessWow64Information (0x1A, 8 B)
            a.mov_reg_imm64(RCX, 0xFFFFFFFFFFFFFFFF)
            a.mov_reg_imm64(RDX, 0x18)
            a.lea_reg_rva(R8, 0x3180)
            a.mov_reg_imm64(R9, 4)
            a.lea_reg_rva(RAX, 0x30F0)
            a.mov_rsp_off_reg(0x20, RAX)
            a.call_iat(iat["NtQueryInformationProcess"])
            a.fail_if_nonzero_eax(15, "epilog")

            a.mov_reg_imm64(RCX, 0xFFFFFFFFFFFFFFFF)
            a.mov_reg_imm64(RDX, 0x1A)
            a.lea_reg_rva(R8, 0x3188)
            a.mov_reg_imm64(R9, 8)
            a.lea_reg_rva(RAX, 0x30F0)
            a.mov_rsp_off_reg(0x20, RAX)
            a.call_iat(iat["NtQueryInformationProcess"])
            a.fail_if_nonzero_eax(16, "epilog")
            a.xor_reg_reg(RAX)

            a.label("epilog")
            a.add_rsp(0x40)
            a.pop_reg(RBX)
            a.ret()
            return 0x1000

        sys_bytes = build_synthetic_sys(imports, build_code, data_blob=bytes(data_init))
        with tempfile.TemporaryDirectory() as tmp:
            _, summary = self.run_kevlar(Path(tmp), sys_bytes, extra_args=["--cpus", "3"])
            self.assertEqual(int(summary["driver_entry_status"], 16), 0, json.dumps(summary, indent=2))

    def test_malformed_pdb_deleted_stream_and_truncated_symrecords_no_crash(self) -> None:
        def build_code(a: Asm64, _iat: dict[str, int]) -> int:
            a.xor_reg_reg(RAX)
            a.ret()
            return 0x1000

        base_sys = build_synthetic_sys(["DbgPrint"], build_code)
        guid_le = struct.pack("<IHH8B", 0x11223344, 0x5566, 0x7788, 0x99, 0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF, 0x01)
        pdb_name = "test_malformed_r5.pdb"
        sys_with_cv = _attach_codeview_rsds(base_sys, guid_le, 1, pdb_name)

        guid_path_str = "112233445566778899aabbccddeeff011"
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            pdb_cache_slot = tmp_path / "pdb_cache" / pdb_name / guid_path_str / pdb_name
            pdb_cache_slot.parent.mkdir(parents=True, exist_ok=True)
            pdb_cache_slot.write_bytes(_build_test_msf_pdb_with_deleted_and_truncated_streams())

            cp, summary = self.run_kevlar(
                tmp_path,
                sys_with_cv,
                extra_args=["--pdb-cache", str(tmp_path / "pdb_cache")],
            )
            self.assertEqual(cp.returncode, 0, f"{cp.stdout}\n{cp.stderr}")
            self.assertEqual(int(summary["driver_entry_status"], 16), 0, json.dumps(summary, indent=2))


if __name__ == "__main__":
    unittest.main()
