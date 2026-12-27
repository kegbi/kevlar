#!/usr/bin/env python3
"""Integration tests for DMA adapter, SG lists, KeSynchronizeExecution, PoFx, and PCW APIs."""
from __future__ import annotations

import struct
import sys
import tempfile
import unittest
from pathlib import Path

try:
    from ._synth_pe64 import (
        RAX, RBX, RCX, RDX, R8, R9, R12, R13, R14, R15,
        Asm64, KevlarTestBase, build_synthetic_sys,
    )
except ImportError:
    sys.path.insert(0, str(Path(__file__).resolve().parent))
    from _synth_pe64 import (  # type: ignore[no-redef]
        RAX, RBX, RCX, RDX, R8, R9, R12, R13, R14, R15,
        Asm64, KevlarTestBase, build_synthetic_sys,
    )

DATA_RVA = 0x3000

# _DMA_OPERATIONS x64 vtable offsets
OP_PUT_ADAPTER = 0x08
OP_ALLOC_COMMON = 0x10
OP_FREE_COMMON = 0x18
OP_FLUSH_ADAPTER = 0x28
OP_GET_ALIGNMENT = 0x48
OP_GET_SG_LIST = 0x58
OP_PUT_SG_LIST = 0x60
OP_CALC_SG_LIST = 0x68
OP_BUILD_SG_LIST = 0x70
OP_BUILD_MDL_FROM_SG = 0x78


def _mov_reg_mem_disp(a: Asm64, dst: int, base: int, disp: int) -> None:
    rex = 0x48 | (0x04 if dst >= 8 else 0) | (0x01 if base >= 8 else 0)
    b = base & 7
    mod = 0x40 if -128 <= disp <= 127 else 0x80
    modrm = mod | ((dst & 7) << 3) | b
    sib = b"\x24" if b == 4 else b""
    db = struct.pack("<b", disp) if mod == 0x40 else struct.pack("<i", disp)
    a.emit(bytes([rex, 0x8B, modrm]) + sib + db)


def _mov_r32_mem_disp(a: Asm64, dst: int, base: int, disp: int) -> None:
    rex = (0x40 if (dst >= 8 or base >= 8) else 0) | (0x04 if dst >= 8 else 0) | (0x01 if base >= 8 else 0)
    b = base & 7
    mod = 0x40 if -128 <= disp <= 127 else 0x80
    modrm = mod | ((dst & 7) << 3) | b
    sib = b"\x24" if b == 4 else b""
    db = struct.pack("<b", disp) if mod == 0x40 else struct.pack("<i", disp)
    prefix = bytes([rex]) if rex else b""
    a.emit(prefix + bytes([0x8B, modrm]) + sib + db)


def _mov_mem_r64_disp(a: Asm64, base: int, disp: int, src: int) -> None:
    rex = 0x48 | (0x04 if src >= 8 else 0) | (0x01 if base >= 8 else 0)
    b = base & 7
    mod = 0x40 if -128 <= disp <= 127 else 0x80
    modrm = mod | ((src & 7) << 3) | b
    sib = b"\x24" if b == 4 else b""
    db = struct.pack("<b", disp) if mod == 0x40 else struct.pack("<i", disp)
    a.emit(bytes([rex, 0x89, modrm]) + sib + db)


def _mov_r32_imm(a: Asm64, dst: int, imm: int) -> None:
    prefix = b"\x41" if dst >= 8 else b""
    a.emit(prefix + bytes([0xB8 + (dst & 7)]) + struct.pack("<I", imm & 0xFFFFFFFF))


def _call_ops(a: Asm64, ops_reg: int, op_off: int) -> None:
    rex = b"\x41" if ops_reg >= 8 else b""
    a.emit(rex + bytes([0xFF, 0x50 | (ops_reg & 7), op_off]))


def _store_qword_rva(a: Asm64, rva: int, src: int) -> None:
    rex = 0x48 | (0x04 if src >= 8 else 0)
    disp = rva - (a.rva + 7)
    a.emit(bytes([rex, 0x89, ((src & 7) << 3) | 0x05]) + struct.pack("<i", disp))


def _load_qword_rva(a: Asm64, dst: int, rva: int) -> None:
    rex = 0x48 | (0x04 if dst >= 8 else 0)
    disp = rva - (a.rva + 7)
    a.emit(bytes([rex, 0x8B, ((dst & 7) << 3) | 0x05]) + struct.pack("<i", disp))


def _cmp_rax_imm32(a: Asm64, imm: int) -> None:
    a.emit(b"\x48\x3D" + struct.pack("<i", imm))


def _expect_status(a: Asm64, expected: int, fail_code: int, epilog: str) -> None:
    ok = f"_ok_st_{fail_code}_{len(a.buf)}"
    a.cmp_eax_imm32(expected)
    a.jz(ok)
    a.mov_reg_imm64(RAX, fail_code)
    a.jmp_label(epilog)
    a.label(ok)


def _fail_if(a: Asm64, jcc_opcode2: int, fail_code: int, epilog: str) -> None:
    ok = f"_ok_cc_{fail_code}_{len(a.buf)}"
    a.jcc_label(jcc_opcode2, ok)
    a.mov_reg_imm64(RAX, fail_code)
    a.jmp_label(epilog)
    a.label(ok)


class TestKevlarDmaPoFxAndPcw(KevlarTestBase):

    def test_dma_adapter_and_common_buffer(self) -> None:
        """IoGetDmaAdapter + AllocateCommonBuffer (<4GB PA matching MmGetPhysicalAddress) + R/W + Free."""
        data = bytearray(0x400)
        # _DEVICE_DESCRIPTION at DATA_RVA + 0x00 (Dma32BitAddresses=1, MaximumLength=0x10000)
        struct.pack_into("<I", data, 0x00, 3)       # Version
        data[0x04] = 1                              # Master
        data[0x05] = 1                              # ScatterGather
        data[0x08] = 1                              # Dma32BitAddresses
        struct.pack_into("<I", data, 0x20, 0x10000) # MaximumLength
        # Fake PDO at DATA_RVA + 0x100 with AlignmentRequirement = 0x0F (16 bytes)
        struct.pack_into("<I", data, 0x198, 0x0F)

        def build(a: Asm64, iat: dict[str, int]) -> int:
            ep = "epilog"
            a.push_reg(RBX); a.push_reg(R12); a.push_reg(R13); a.push_reg(R14); a.push_reg(R15)
            a.sub_rsp(0x48)

            # IoGetDmaAdapter(pdo, desc, &numMapRegs)
            a.lea_reg_rva(RCX, DATA_RVA + 0x100)
            a.lea_reg_rva(RDX, DATA_RVA + 0x00)
            a.lea_reg_rva(R8, DATA_RVA + 0x40)
            a.call_iat(iat["IoGetDmaAdapter"])
            a.fail_if_zero(1, ep)
            a.mov_reg_reg(R12, RAX)                 # R12 = adapter
            _mov_reg_mem_disp(a, R13, R12, 0x08)    # R13 = DmaOperations
            a.mov_reg_reg(RAX, R13); a.fail_if_zero(2, ep)

            # Check *numMapRegs > 0
            a.lea_reg_rva(RDX, DATA_RVA + 0x40)
            _mov_r32_mem_disp(a, RAX, RDX, 0)
            a.emit(b"\x85\xC0")
            _fail_if(a, 0x85, 0xC0001001, ep)

            # AllocateCommonBuffer(adapter, 0x2000, &pa, TRUE)
            a.mov_reg_reg(RCX, R12)
            _mov_r32_imm(a, RDX, 0x2000)
            a.lea_reg_rva(R8, DATA_RVA + 0x48)
            _mov_r32_imm(a, R9, 1)
            _call_ops(a, R13, OP_ALLOC_COMMON)
            a.fail_if_zero(3, ep)
            a.mov_reg_reg(R14, RAX)                 # R14 = va

            # Load logical PA into R15, check != 0 and < 4 GB
            _load_qword_rva(a, R15, DATA_RVA + 0x48)
            a.mov_reg_reg(RAX, R15); a.fail_if_zero(4, ep)
            a.mov_reg_imm64(RCX, 0x100000000)
            a.cmp_rax_reg(RCX)
            _fail_if(a, 0x82, 0xC0001002, ep)       # jb ok

            # MmGetPhysicalAddress(va) must match *LogicalAddress
            a.mov_reg_reg(RCX, R14)
            a.call_iat(iat["MmGetPhysicalAddress"])
            a.cmp_rax_reg(R15)
            _fail_if(a, 0x84, 0xC0001003, ep)       # jz ok

            # Write/read roundtrip in common buffer
            a.mov_reg_imm64(RAX, 0x1122334455667788)
            _mov_mem_r64_disp(a, R14, 0x100, RAX)
            _mov_reg_mem_disp(a, RBX, R14, 0x100)
            a.cmp_rax_reg(RBX)
            _fail_if(a, 0x84, 0xC0001004, ep)

            # FreeCommonBuffer(adapter, 0x2000, pa, va, TRUE)
            a.mov_reg_reg(RCX, R12)
            _mov_r32_imm(a, RDX, 0x2000)
            a.mov_reg_reg(R8, R15)
            a.mov_reg_reg(R9, R14)
            a.emit(b"\x48\xC7\x44\x24\x20\x01\x00\x00\x00")
            _call_ops(a, R13, OP_FREE_COMMON)

            # PutDmaAdapter(adapter)
            a.mov_reg_reg(RCX, R12)
            _call_ops(a, R13, OP_PUT_ADAPTER)

            a.xor_reg_reg(RAX)
            a.label(ep)
            a.add_rsp(0x48)
            a.pop_reg(R15); a.pop_reg(R14); a.pop_reg(R13); a.pop_reg(R12); a.pop_reg(RBX)
            a.ret()
            return 0x1000

        sys_bytes = build_synthetic_sys(
            ["IoGetDmaAdapter", "MmGetPhysicalAddress"],
            build,
            bytes(data),
        )
        with tempfile.TemporaryDirectory() as td:
            _, summary = self.run_kevlar(Path(td), sys_bytes, driver_name="dma_common.sys")
        self.assertEqual(int(summary["driver_entry_status"], 16), 0, summary)

    def test_scatter_gather_and_build_mdl(self) -> None:
        """CalculateSG + GetSG (sum==0x3000, PA matches MDL PFN) + PutSG + BuildSG (0xC0000023 & ok) + BuildMdl."""
        data = bytearray(0x600)
        struct.pack_into("<I", data, 0x00, 3)
        data[0x04] = 1
        data[0x05] = 1
        data[0x08] = 1
        struct.pack_into("<I", data, 0x20, 0x10000)
        struct.pack_into("<I", data, 0x198, 0x07)   # alignment = 8

        def build(a: Asm64, iat: dict[str, int]) -> int:
            ep = "epilog"
            cb_sg = "sg_exec_cb"

            # Callback: void SgExec(PDEVICE_OBJECT, PIRP, PSCATTER_GATHER_LIST SgList, PVOID Ctx)
            # Stores SgList pointer at [Ctx] and sums Lengths at [Ctx+8], saves Elements[0].Address at [Ctx+16]
            a.label(cb_sg)
            _mov_mem_r64_disp(a, R9, 0x00, R8)      # save SgList ptr
            _mov_r32_mem_disp(a, RCX, R8, 0x00)     # RCX = NumberOfElements
            a.emit(b"\x4D\x8D\x50\x10")             # R10 = &Elements[0]
            a.emit(b"\x4D\x8B\x1A")                 # R11 = Elements[0].Address
            a.emit(b"\x4D\x89\x59\x10")             # [R9+0x10] = R11
            a.xor_reg_reg(RAX)                      # sum = 0
            a.label("sg_loop")
            a.emit(b"\x85\xC9")                     # test ecx, ecx
            a.jz("sg_done")
            a.emit(b"\x41\x03\x42\x08")             # add eax, dword [r10+8]
            a.emit(b"\x49\x83\xC2\x18")             # add r10, 0x18
            a.emit(b"\xFF\xC9")                     # dec ecx
            a.jmp_label("sg_loop")
            a.label("sg_done")
            a.emit(b"\x41\x89\x41\x08")             # dword [R9+0x08] = sum
            a.ret()

            entry_rva = a.rva
            a.push_reg(RBX); a.push_reg(R12); a.push_reg(R13); a.push_reg(R14); a.push_reg(R15)
            a.sub_rsp(0x68)

            # IoGetDmaAdapter
            a.lea_reg_rva(RCX, DATA_RVA + 0x100)
            a.lea_reg_rva(RDX, DATA_RVA + 0x00)
            a.lea_reg_rva(R8, DATA_RVA + 0x40)
            a.call_iat(iat["IoGetDmaAdapter"])
            a.fail_if_zero(1, ep)
            a.mov_reg_reg(R12, RAX)                 # adapter
            _mov_reg_mem_disp(a, R13, R12, 0x08)    # ops

            # Allocate 0x3000 nonpaged pool buffer & build MDL
            a.xor_reg_reg(RCX)
            _mov_r32_imm(a, RDX, 0x3000)
            a.emit(b"\x41\xB8\x44\x4D\x41\x54")     # tag 'TAMD'
            a.call_iat(iat["ExAllocatePoolWithTag"])
            a.fail_if_zero(2, ep)
            a.mov_reg_reg(R14, RAX)                 # R14 = bufVa

            # IoAllocateMdl(bufVa, 0x3000, FALSE, FALSE, NULL)
            a.mov_reg_reg(RCX, R14)
            _mov_r32_imm(a, RDX, 0x3000)
            a.xor_reg_reg(R8)
            a.xor_reg_reg(R9)
            a.emit(b"\x48\xC7\x44\x24\x20\x00\x00\x00\x00")
            a.call_iat(iat["IoAllocateMdl"])
            a.fail_if_zero(3, ep)
            a.mov_reg_reg(R15, RAX)                 # R15 = mdl

            # MmBuildMdlForNonPagedPool(mdl)
            a.mov_reg_reg(RCX, R15)
            a.call_iat(iat["MmBuildMdlForNonPagedPool"])

            # CalculateScatterGatherList(adapter, mdl, bufVa, 0x3000, &sgSize, &mapRegs)
            a.mov_reg_reg(RCX, R12)
            a.mov_reg_reg(RDX, R15)
            a.mov_reg_reg(R8, R14)
            _mov_r32_imm(a, R9, 0x3000)
            a.lea_reg_rva(RAX, DATA_RVA + 0x50)
            a.mov_rsp_off_reg(0x20, RAX)
            a.lea_reg_rva(RAX, DATA_RVA + 0x58)
            a.mov_rsp_off_reg(0x28, RAX)
            _call_ops(a, R13, OP_CALC_SG_LIST)
            _expect_status(a, 0, 0xC0002001, ep)

            # sgSize >= 0x28 (0x10 header + at least one 0x18 elem)
            a.lea_reg_rva(RDX, DATA_RVA + 0x50)
            _mov_r32_mem_disp(a, RAX, RDX, 0)
            a.cmp_eax_imm32(0x28)
            _fail_if(a, 0x83, 0xC0002002, ep)       # jae ok

            # GetScatterGatherList(adapter, pdo, mdl, bufVa, 0x3000, cb_sg, &ctx, TRUE)
            a.mov_reg_reg(RCX, R12)
            a.lea_reg_rva(RDX, DATA_RVA + 0x100)
            a.mov_reg_reg(R8, R15)
            a.mov_reg_reg(R9, R14)
            a.emit(b"\x48\xC7\x44\x24\x20\x00\x30\x00\x00")
            a.lea_reg_label(RAX, cb_sg)
            a.mov_rsp_off_reg(0x28, RAX)
            a.lea_reg_rva(RAX, DATA_RVA + 0x200)
            a.mov_rsp_off_reg(0x30, RAX)
            a.emit(b"\x48\xC7\x44\x24\x38\x01\x00\x00\x00")
            _call_ops(a, R13, OP_GET_SG_LIST)
            _expect_status(a, 0, 0xC0002003, ep)

            # Verify sum == 0x3000
            a.lea_reg_rva(RDX, DATA_RVA + 0x208)
            _mov_r32_mem_disp(a, RAX, RDX, 0)
            _expect_status(a, 0x3000, 0xC0002004, ep)

            # Verify Elements[0].Address == (MDL PFN[0] << 12) + ByteOffset
            _load_qword_rva(a, RBX, DATA_RVA + 0x210)
            _mov_reg_mem_disp(a, RAX, R15, 0x30)    # MDL.Pfn[0] (sizeof(MDL)=0x30 on x64)
            a.emit(b"\x48\xC1\xE0\x0C")             # shl rax, 12
            _mov_r32_mem_disp(a, RCX, R15, 0x2C)    # MDL.ByteOffset
            a.emit(b"\x48\x01\xC8")                 # add rax, rcx
            a.cmp_rax_reg(RBX)
            _fail_if(a, 0x84, 0xC0002005, ep)

            # BuildMdlFromScatterGatherList(adapter, sgList, mdl, &newMdl)
            a.mov_reg_reg(RCX, R12)
            _load_qword_rva(a, RDX, DATA_RVA + 0x200)
            a.mov_reg_reg(R8, R15)
            a.lea_reg_rva(R9, DATA_RVA + 0x240)
            _call_ops(a, R13, OP_BUILD_MDL_FROM_SG)
            _expect_status(a, 0, 0xC0002006, ep)
            _load_qword_rva(a, RAX, DATA_RVA + 0x240)
            a.fail_if_zero(6, ep)

            # PutScatterGatherList(adapter, sgList, TRUE)
            a.mov_reg_reg(RCX, R12)
            _load_qword_rva(a, RDX, DATA_RVA + 0x200)
            _mov_r32_imm(a, R8, 1)
            _call_ops(a, R13, OP_PUT_SG_LIST)

            # BuildScatterGatherList with short buffer (0x10) -> STATUS_BUFFER_TOO_SMALL (0xC0000023)
            a.mov_reg_reg(RCX, R12)
            a.lea_reg_rva(RDX, DATA_RVA + 0x100)
            a.mov_reg_reg(R8, R15)
            a.mov_reg_reg(R9, R14)
            a.emit(b"\x48\xC7\x44\x24\x20\x00\x30\x00\x00")
            a.lea_reg_label(RAX, cb_sg)
            a.mov_rsp_off_reg(0x28, RAX)
            a.lea_reg_rva(RAX, DATA_RVA + 0x260)
            a.mov_rsp_off_reg(0x30, RAX)
            a.emit(b"\x48\xC7\x44\x24\x38\x01\x00\x00\x00")
            a.lea_reg_rva(RAX, DATA_RVA + 0x300)
            a.mov_rsp_off_reg(0x40, RAX)
            a.emit(b"\x48\xC7\x44\x24\x48\x10\x00\x00\x00")
            _call_ops(a, R13, OP_BUILD_SG_LIST)
            _expect_status(a, 0xC0000023, 0xC0002007, ep)

            # BuildScatterGatherList with valid caller buffer (0x200) -> 0 & sum==0x3000
            a.mov_reg_reg(RCX, R12)
            a.lea_reg_rva(RDX, DATA_RVA + 0x100)
            a.mov_reg_reg(R8, R15)
            a.mov_reg_reg(R9, R14)
            a.emit(b"\x48\xC7\x44\x24\x20\x00\x30\x00\x00")
            a.lea_reg_label(RAX, cb_sg)
            a.mov_rsp_off_reg(0x28, RAX)
            a.lea_reg_rva(RAX, DATA_RVA + 0x260)
            a.mov_rsp_off_reg(0x30, RAX)
            a.emit(b"\x48\xC7\x44\x24\x38\x01\x00\x00\x00")
            a.lea_reg_rva(RAX, DATA_RVA + 0x300)
            a.mov_rsp_off_reg(0x40, RAX)
            a.emit(b"\x48\xC7\x44\x24\x48\x00\x02\x00\x00")
            _call_ops(a, R13, OP_BUILD_SG_LIST)
            _expect_status(a, 0, 0xC0002008, ep)
            a.lea_reg_rva(RDX, DATA_RVA + 0x268)
            _mov_r32_mem_disp(a, RAX, RDX, 0)
            _expect_status(a, 0x3000, 0xC0002009, ep)

            # Calling PutScatterGatherList on caller-owned buffer must be a safe no-op
            a.mov_reg_reg(RCX, R12)
            a.lea_reg_rva(RDX, DATA_RVA + 0x300)
            _mov_r32_imm(a, R8, 1)
            _call_ops(a, R13, OP_PUT_SG_LIST)

            # PutDmaAdapter
            a.mov_reg_reg(RCX, R12)
            _call_ops(a, R13, OP_PUT_ADAPTER)

            a.xor_reg_reg(RAX)
            a.label(ep)
            a.add_rsp(0x68)
            a.pop_reg(R15); a.pop_reg(R14); a.pop_reg(R13); a.pop_reg(R12); a.pop_reg(RBX)
            a.ret()
            return entry_rva

        sys_bytes = build_synthetic_sys(
            ["IoGetDmaAdapter", "ExAllocatePoolWithTag", "IoAllocateMdl", "MmBuildMdlForNonPagedPool"],
            build,
            bytes(data),
        )
        with tempfile.TemporaryDirectory() as td:
            _, summary = self.run_kevlar(Path(td), sys_bytes, driver_name="dma_sg.sys")
        self.assertEqual(int(summary["driver_entry_status"], 16), 0, summary)

    def test_narrow_returns_flush_and_sync_execution(self) -> None:
        """FlushAdapterBuffers RAX==1, GetDmaAlignment upper 32 bits 0, KeFlushIoBuffers, KeSynchronizeExecution."""
        data = bytearray(0x300)
        struct.pack_into("<I", data, 0x00, 3)
        data[0x08] = 1
        struct.pack_into("<I", data, 0x20, 0x10000)
        struct.pack_into("<I", data, 0x198, 0x1F)   # alignment = 0x20
        # Interrupt #2 at DATA_RVA + 0x200 with SynchronizeIrql (+0x5D) = 8
        data[0x25D] = 8

        def build(a: Asm64, iat: dict[str, int]) -> int:
            ep = "epilog"
            sync_cb = "sync_cb"

            # BOOLEAN sync_cb(PVOID Ctx): writes KeGetCurrentIrql() to [Ctx], returns [Ctx+8] (low byte)
            a.label(sync_cb)
            a.push_reg(RBX); a.sub_rsp(0x20)
            a.mov_reg_reg(RBX, RCX)
            a.call_iat(iat["KeGetCurrentIrql"])
            a.emit(b"\x88\x03")                     # mov [rbx], al
            a.emit(b"\x0F\xB6\x43\x08")             # movzx eax, byte [rbx+8]
            a.add_rsp(0x20); a.pop_reg(RBX); a.ret()

            entry_rva = a.rva
            a.push_reg(R12); a.push_reg(R13); a.sub_rsp(0x38)

            a.lea_reg_rva(RCX, DATA_RVA + 0x100)
            a.lea_reg_rva(RDX, DATA_RVA + 0x00)
            a.lea_reg_rva(R8, DATA_RVA + 0x40)
            a.call_iat(iat["IoGetDmaAdapter"])
            a.fail_if_zero(1, ep)
            a.mov_reg_reg(R12, RAX)
            _mov_reg_mem_disp(a, R13, R12, 0x08)

            # FlushAdapterBuffers -> exact 64-bit RAX == 1
            a.mov_reg_reg(RCX, R12)
            a.xor_reg_reg(RDX); a.xor_reg_reg(R8); a.xor_reg_reg(R9)
            a.emit(b"\x48\xC7\x44\x24\x20\x00\x10\x00\x00")
            a.emit(b"\x48\xC7\x44\x24\x28\x01\x00\x00\x00")
            _call_ops(a, R13, OP_FLUSH_ADAPTER)
            _cmp_rax_imm32(a, 1)
            _fail_if(a, 0x84, 0xC0003001, ep)

            # GetDmaAlignment -> exact 64-bit RAX == 0x20 (upper 32 bits zero)
            a.mov_reg_reg(RCX, R12)
            _call_ops(a, R13, OP_GET_ALIGNMENT)
            _cmp_rax_imm32(a, 0x20)
            _fail_if(a, 0x84, 0xC0003002, ep)

            # KeFlushIoBuffers(NULL, TRUE, TRUE)
            a.xor_reg_reg(RCX); _mov_r32_imm(a, RDX, 1); _mov_r32_imm(a, R8, 1)
            a.call_iat(iat["KeFlushIoBuffers"])

            # KeSynchronizeExecution(NULL, sync_cb, &ctx) with return TRUE -> IRQL 6, RAX == 1
            a.lea_reg_rva(R8, DATA_RVA + 0x280)
            a.emit(b"\x41\xC6\x40\x08\x01")         # [r8+8] = 1
            a.xor_reg_reg(RCX)
            a.lea_reg_label(RDX, sync_cb)
            a.call_iat(iat["KeSynchronizeExecution"])
            _cmp_rax_imm32(a, 1)
            _fail_if(a, 0x84, 0xC0003003, ep)
            a.lea_reg_rva(RDX, DATA_RVA + 0x280)
            a.emit(b"\x0F\xB6\x02")
            a.cmp_eax_imm32(6)
            _fail_if(a, 0x84, 0xC0003004, ep)

            # KeSynchronizeExecution(intObj(+0x5D=8), sync_cb, &ctx) with return FALSE -> IRQL 8, RAX == 0
            a.lea_reg_rva(R8, DATA_RVA + 0x280)
            a.emit(b"\x41\xC6\x40\x08\x00")         # [r8+8] = 0
            a.lea_reg_rva(RCX, DATA_RVA + 0x200)
            a.lea_reg_label(RDX, sync_cb)
            a.call_iat(iat["KeSynchronizeExecution"])
            a.test_rax_rax()
            _fail_if(a, 0x84, 0xC0003005, ep)
            a.lea_reg_rva(RDX, DATA_RVA + 0x280)
            a.emit(b"\x0F\xB6\x02")
            a.cmp_eax_imm32(8)
            _fail_if(a, 0x84, 0xC0003006, ep)

            a.xor_reg_reg(RAX)
            a.label(ep)
            a.add_rsp(0x38); a.pop_reg(R13); a.pop_reg(R12); a.ret()
            return entry_rva

        sys_bytes = build_synthetic_sys(
            ["IoGetDmaAdapter", "KeFlushIoBuffers", "KeSynchronizeExecution", "KeGetCurrentIrql"],
            build,
            bytes(data),
        )
        with tempfile.TemporaryDirectory() as td:
            _, summary = self.run_kevlar(Path(td), sys_bytes, driver_name="dma_sync.sys")
        self.assertEqual(int(summary["driver_entry_status"], 16), 0, summary)

    def test_pofx_lifecycle(self) -> None:
        """PoFx register/invalid/start/idle(1->0)/double-idle/activate(0->1)/latency/residency/complete/unregister."""
        data = bytearray(0x200)
        # Valid _PO_FX_DEVICE_V1 at DATA_RVA + 0x00 (patched at runtime with callback pointers)
        struct.pack_into("<II", data, 0x00, 1, 2)   # Version=1, ComponentCount=2
        # Invalid version at DATA_RVA + 0x80
        struct.pack_into("<II", data, 0x80, 99, 1)
        # Invalid count at DATA_RVA + 0xC0
        struct.pack_into("<II", data, 0xC0, 1, 0)

        def build(a: Asm64, iat: dict[str, int]) -> int:
            ep = "epilog"
            cb_act, cb_idle, cb_pwr = "cb_active", "cb_idle", "cb_power_req"

            # cb_active(ctx, comp): inc dword [ctx+0]
            a.label(cb_act)
            a.emit(b"\xFF\x01")
            a.ret()
            # cb_idle(ctx, comp): inc dword [ctx+4]
            a.label(cb_idle)
            a.emit(b"\xFF\x41\x04")
            a.ret()
            # cb_power_req(ctx): inc dword [ctx+8]
            a.label(cb_pwr)
            a.emit(b"\xFF\x41\x08")
            a.ret()

            entry_rva = a.rva
            a.push_reg(R12); a.sub_rsp(0x28)

            # Invalid version -> 0xC000000D
            a.lea_reg_rva(RCX, DATA_RVA + 0x100)
            a.lea_reg_rva(RDX, DATA_RVA + 0x80)
            a.lea_reg_rva(R8, DATA_RVA + 0x140)
            a.call_iat(iat["PoFxRegisterDevice"])
            _expect_status(a, 0xC000000D, 0xC0004001, ep)

            # Invalid count -> 0xC000000D
            a.lea_reg_rva(RCX, DATA_RVA + 0x100)
            a.lea_reg_rva(RDX, DATA_RVA + 0xC0)
            a.lea_reg_rva(R8, DATA_RVA + 0x140)
            a.call_iat(iat["PoFxRegisterDevice"])
            _expect_status(a, 0xC000000D, 0xC0004002, ep)

            # Patch callbacks and context into _PO_FX_DEVICE_V1
            a.lea_reg_label(RAX, cb_act); _store_qword_rva(a, DATA_RVA + 0x08, RAX)
            a.lea_reg_label(RAX, cb_idle); _store_qword_rva(a, DATA_RVA + 0x10, RAX)
            a.lea_reg_label(RAX, cb_pwr); _store_qword_rva(a, DATA_RVA + 0x20, RAX)
            a.lea_reg_rva(RAX, DATA_RVA + 0x180); _store_qword_rva(a, DATA_RVA + 0x38, RAX)

            # Register valid device
            a.lea_reg_rva(RCX, DATA_RVA + 0x100)
            a.lea_reg_rva(RDX, DATA_RVA + 0x00)
            a.lea_reg_rva(R8, DATA_RVA + 0x140)
            a.call_iat(iat["PoFxRegisterDevice"])
            _expect_status(a, 0, 0xC0004003, ep)
            _load_qword_rva(a, R12, DATA_RVA + 0x140)
            a.mov_reg_reg(RAX, R12); a.fail_if_zero(4, ep)

            # StartDevicePowerManagement -> fires cb_power_req
            a.mov_reg_reg(RCX, R12)
            a.call_iat(iat["PoFxStartDevicePowerManagement"])

            # IdleComponent(0) 1->0 fires cb_idle once; double-idle is no-op
            a.mov_reg_reg(RCX, R12); a.xor_reg_reg(RDX); a.xor_reg_reg(R8)
            a.call_iat(iat["PoFxIdleComponent"])
            a.mov_reg_reg(RCX, R12); a.xor_reg_reg(RDX); a.xor_reg_reg(R8)
            a.call_iat(iat["PoFxIdleComponent"])

            # ActivateComponent(0) 0->1 fires cb_active once; second activate 1->2 is no-op
            a.mov_reg_reg(RCX, R12); a.xor_reg_reg(RDX); a.xor_reg_reg(R8)
            a.call_iat(iat["PoFxActivateComponent"])
            a.mov_reg_reg(RCX, R12); a.xor_reg_reg(RDX); a.xor_reg_reg(R8)
            a.call_iat(iat["PoFxActivateComponent"])

            # Remaining PoFx calls
            a.mov_reg_reg(RCX, R12); a.xor_reg_reg(RDX); a.mov_reg_imm64(R8, 1000)
            a.call_iat(iat["PoFxSetComponentLatency"])
            a.mov_reg_reg(RCX, R12); a.xor_reg_reg(RDX); a.mov_reg_imm64(R8, 5000)
            a.call_iat(iat["PoFxSetComponentResidency"])
            a.mov_reg_reg(RCX, R12); a.xor_reg_reg(RDX)
            a.call_iat(iat["PoFxCompleteIdleCondition"])
            a.mov_reg_reg(RCX, R12); a.xor_reg_reg(RDX)
            a.call_iat(iat["PoFxCompleteIdleState"])
            a.mov_reg_reg(RCX, R12)
            a.call_iat(iat["PoFxReportDevicePoweredOn"])
            a.mov_reg_reg(RCX, R12)
            a.call_iat(iat["PoFxUnregisterDevice"])

            # Verify callback counters: active==1, idle==1, power_req==1
            a.lea_reg_rva(RDX, DATA_RVA + 0x180)
            _mov_r32_mem_disp(a, RAX, RDX, 0); _expect_status(a, 1, 0xC0004004, ep)
            _mov_r32_mem_disp(a, RAX, RDX, 4); _expect_status(a, 1, 0xC0004005, ep)
            _mov_r32_mem_disp(a, RAX, RDX, 8); _expect_status(a, 1, 0xC0004006, ep)

            a.xor_reg_reg(RAX)
            a.label(ep)
            a.add_rsp(0x28); a.pop_reg(R12); a.ret()
            return entry_rva

        sys_bytes = build_synthetic_sys(
            [
                "PoFxRegisterDevice", "PoFxUnregisterDevice",
                "PoFxStartDevicePowerManagement", "PoFxActivateComponent",
                "PoFxIdleComponent", "PoFxCompleteIdleCondition",
                "PoFxCompleteIdleState", "PoFxSetComponentLatency",
                "PoFxSetComponentResidency", "PoFxReportDevicePoweredOn",
            ],
            build,
            bytes(data),
        )
        with tempfile.TemporaryDirectory() as td:
            _, summary = self.run_kevlar(Path(td), sys_bytes, driver_name="pofx_test.sys")
        self.assertEqual(int(summary["driver_entry_status"], 16), 0, summary)

    def test_pcw_lifecycle(self) -> None:
        """PCW invalid version (0xC00000F0), v1 register, create/add/close instance, unregister cascade."""
        data = bytearray(0x300)
        name_w = "KevlarPerfSet".encode("utf-16-le") + b"\x00\x00"
        data[0x100 : 0x100 + len(name_w)] = name_w
        # UNICODE_STRING at DATA_RVA + 0x00 (Buffer patched at runtime)
        struct.pack_into("<HH", data, 0x00, len(name_w) - 2, len(name_w))
        # _PCW_COUNTER_DESCRIPTOR at DATA_RVA + 0x20 (Id=1, StructIndex=0, Offset=0, Size=8)
        struct.pack_into("<HHHH", data, 0x20, 1, 0, 0, 8)
        # Invalid version _PCW_REGISTRATION_INFORMATION at DATA_RVA + 0x40
        struct.pack_into("<I", data, 0x40, 0x999)
        # Valid v1 _PCW_REGISTRATION_INFORMATION at DATA_RVA + 0x80
        struct.pack_into("<I", data, 0x80, 0x100)
        struct.pack_into("<I", data, 0x90, 1)      # CounterCount = 1
        # Valid v2 _PCW_REGISTRATION_INFORMATION at DATA_RVA + 0xC0 (Flags=1, non-zero pad at +0x34)
        struct.pack_into("<I", data, 0xC0, 0x200)
        struct.pack_into("<I", data, 0xD0, 1)      # CounterCount = 1
        struct.pack_into("<II", data, 0xF0, 1, 0xDEADBEEF)
        # Sample counter data block at DATA_RVA + 0x140
        struct.pack_into("<Q", data, 0x140, 0xCAFEBABE12345678)
        # _PCW_DATA at DATA_RVA + 0x160 (Data ptr patched at runtime, Size=8)
        struct.pack_into("<I", data, 0x168, 8)

        def build(a: Asm64, iat: dict[str, int]) -> int:
            ep = "epilog"
            a.push_reg(R12); a.push_reg(R13); a.sub_rsp(0x38)

            # Patch runtime pointers
            a.lea_reg_rva(RAX, DATA_RVA + 0x100); _store_qword_rva(a, DATA_RVA + 0x08, RAX)
            a.lea_reg_rva(RAX, DATA_RVA + 0x00); _store_qword_rva(a, DATA_RVA + 0x88, RAX)
            a.lea_reg_rva(RAX, DATA_RVA + 0x20); _store_qword_rva(a, DATA_RVA + 0x98, RAX)
            a.lea_reg_rva(RAX, DATA_RVA + 0x00); _store_qword_rva(a, DATA_RVA + 0xC8, RAX)
            a.lea_reg_rva(RAX, DATA_RVA + 0x20); _store_qword_rva(a, DATA_RVA + 0xD8, RAX)
            a.lea_reg_rva(RAX, DATA_RVA + 0x140); _store_qword_rva(a, DATA_RVA + 0x160, RAX)

            # Invalid version -> 0xC00000F0
            a.lea_reg_rva(RCX, DATA_RVA + 0x200)
            a.lea_reg_rva(RDX, DATA_RVA + 0x40)
            a.call_iat(iat["PcwRegister"])
            _expect_status(a, 0xC00000F0, 0xC0005001, ep)

            # Valid v2 register with Flags=1 and non-zero padding at +0x34..+0x37 -> 0
            a.lea_reg_rva(RCX, DATA_RVA + 0x220)
            a.lea_reg_rva(RDX, DATA_RVA + 0xC0)
            a.call_iat(iat["PcwRegister"])
            _expect_status(a, 0, 0xC0005007, ep)
            _load_qword_rva(a, RCX, DATA_RVA + 0x220)
            a.call_iat(iat["PcwUnregister"])

            # Valid v1 register
            a.lea_reg_rva(RCX, DATA_RVA + 0x200)
            a.lea_reg_rva(RDX, DATA_RVA + 0x80)
            a.call_iat(iat["PcwRegister"])
            _expect_status(a, 0, 0xC0005002, ep)
            _load_qword_rva(a, R12, DATA_RVA + 0x200)
            a.mov_reg_reg(RAX, R12); a.fail_if_zero(3, ep)

            # PcwCreateInstance #1
            a.lea_reg_rva(RCX, DATA_RVA + 0x208)
            a.mov_reg_reg(RDX, R12)
            a.lea_reg_rva(R8, DATA_RVA + 0x00)
            _mov_r32_imm(a, R9, 1)
            a.lea_reg_rva(RAX, DATA_RVA + 0x160)
            a.mov_rsp_off_reg(0x20, RAX)
            a.call_iat(iat["PcwCreateInstance"])
            _expect_status(a, 0, 0xC0005003, ep)
            _load_qword_rva(a, R13, DATA_RVA + 0x208)
            a.mov_reg_reg(RAX, R13); a.fail_if_zero(4, ep)

            # PcwCreateInstance #2 (left open to verify cascade erase on unregister)
            a.lea_reg_rva(RCX, DATA_RVA + 0x210)
            a.mov_reg_reg(RDX, R12)
            a.lea_reg_rva(R8, DATA_RVA + 0x00)
            _mov_r32_imm(a, R9, 1)
            a.lea_reg_rva(RAX, DATA_RVA + 0x160)
            a.mov_rsp_off_reg(0x20, RAX)
            a.call_iat(iat["PcwCreateInstance"])
            _expect_status(a, 0, 0xC0005004, ep)

            # PcwAddInstance
            a.lea_reg_rva(RCX, DATA_RVA + 0x240)
            a.lea_reg_rva(RDX, DATA_RVA + 0x00)
            _mov_r32_imm(a, R8, 7)
            _mov_r32_imm(a, R9, 1)
            a.lea_reg_rva(RAX, DATA_RVA + 0x160)
            a.mov_rsp_off_reg(0x20, RAX)
            a.call_iat(iat["PcwAddInstance"])
            _expect_status(a, 0, 0xC0005005, ep)

            # PcwCloseInstance #1, then PcwUnregister (cascades #2)
            a.mov_reg_reg(RCX, R13)
            a.call_iat(iat["PcwCloseInstance"])
            a.mov_reg_reg(RCX, R12)
            a.call_iat(iat["PcwUnregister"])

            # Creating instance on unregistered handle -> STATUS_INVALID_HANDLE (0xC0000008)
            a.lea_reg_rva(RCX, DATA_RVA + 0x218)
            a.mov_reg_reg(RDX, R12)
            a.lea_reg_rva(R8, DATA_RVA + 0x00)
            _mov_r32_imm(a, R9, 1)
            a.lea_reg_rva(RAX, DATA_RVA + 0x160)
            a.mov_rsp_off_reg(0x20, RAX)
            a.call_iat(iat["PcwCreateInstance"])
            _expect_status(a, 0xC0000008, 0xC0005006, ep)

            a.xor_reg_reg(RAX)
            a.label(ep)
            a.add_rsp(0x38); a.pop_reg(R13); a.pop_reg(R12); a.ret()
            return 0x1000

        sys_bytes = build_synthetic_sys(
            ["PcwRegister", "PcwUnregister", "PcwCreateInstance", "PcwCloseInstance", "PcwAddInstance"],
            build,
            bytes(data),
        )
        with tempfile.TemporaryDirectory() as td:
            _, summary = self.run_kevlar(Path(td), sys_bytes, driver_name="pcw_test.sys")
        self.assertEqual(int(summary["driver_entry_status"], 16), 0, summary)


if __name__ == "__main__":
    unittest.main()
