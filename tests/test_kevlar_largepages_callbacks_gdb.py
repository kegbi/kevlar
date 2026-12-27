#!/usr/bin/env python3
"""Adversarial unit tests for MmPteBase/2MB large-page PDE.PS=1 support, Ob/Cm/Flt/ExCallback snapshot persistence, and GDB RSP live debugging."""
from __future__ import annotations

import json
import socket
import struct
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path

try:
    from ._synth_pe64 import (
        RAX,
        RBX,
        RCX,
        RDX,
        R8,
        R9,
        R12,
        R13,
        R14,
        R15,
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
        R8,
        R9,
        R12,
        R13,
        R14,
        R15,
        Asm64,
        KevlarTestBase,
        build_synthetic_sys,
    )


def _put_wstr(buf: bytearray, off: int, text: str) -> tuple[int, int]:
    raw = text.encode("utf-16le")
    buf[off : off + len(raw) + 2] = raw + b"\x00\x00"
    return len(raw), len(raw) + 2


def _put_astr(buf: bytearray, off: int, text: str) -> int:
    raw = text.encode("ascii") + b"\x00"
    buf[off : off + len(raw)] = raw
    return len(raw) - 1


def _rsp_pack_bytes(payload: bytes) -> bytes:
    csum = sum(payload) & 0xFF
    return b"$" + payload + f"#{csum:02x}".encode("ascii")


def _rsp_pack(payload: str) -> bytes:
    return _rsp_pack_bytes(payload.encode("ascii"))


def _rsp_escape_binary(raw: bytes) -> bytes:
    out = bytearray()
    for b in raw:
        if b in (0x23, 0x24, 0x2A, 0x7D):
            out.append(0x7D)
            out.append(b ^ 0x20)
        else:
            out.append(b)
    return bytes(out)


def _rsp_recv_packet(sock: socket.socket) -> str:
    while True:
        ch = sock.recv(1)
        if not ch:
            raise ConnectionError("EOF waiting for GDB packet '$'")
        if ch == b"$":
            break
    body = bytearray()
    while True:
        ch = sock.recv(1)
        if not ch:
            raise ConnectionError("EOF inside GDB packet")
        if ch == b"#":
            break
        body.extend(ch)
    _ = sock.recv(2)
    sock.sendall(b"+")
    return body.decode("latin-1")


@unittest.skipUnless(sys.platform == "win32", "KEVLAR x64 driver emulator runs on Windows")
class TestKevlarLargePagesCallbacksGdb(KevlarTestBase):
    def test_mm_pte_base_and_2mb_large_page_pde_ps_writethrough_and_invlpg(self) -> None:
        imports = [
            "__C_specific_handler",
            "MmPteBase",
            "MmPdeBase",
            "MmGetSystemRoutineAddress",
            "RtlInitUnicodeString",
            "ExAllocatePoolWithTag",
            "MmAllocateContiguousMemorySpecifyCache",
            "MmGetPhysicalAddress",
            "MmIsAddressValid",
            "MmMapIoSpace",
            "MmUnmapIoSpace",
        ]

        data_init = bytearray(0x400)
        _put_wstr(data_init, 0x040, "MmPteBase")

        def build_code(a: Asm64, iat: dict[str, int]) -> int:
            a.label("fn_begin")
            a.push_reg(RBX)
            a.push_reg(R12)
            a.push_reg(R13)
            a.push_reg(R14)
            a.push_reg(R15)
            a.sub_rsp(0x60)
            a.label("prolog_end")

            # 1) Verify ntoskrnl!MmPteBase == 0xFFFFF68000000000 and MmPdeBase == 0xFFFFF6FB40000000
            a.mov_rax_rva64(iat["MmPteBase"])
            a.emit(b"\x48\x8B\x00")  # mov rax, [rax]
            a.mov_reg_imm64(RCX, 0xFFFFF68000000000)
            a.cmp_rax_reg(RCX)
            a.jz("pte_base_iat_ok")
            a.mov_reg_imm64(RAX, 0xC0000D60)
            a.jmp_label("epilog")
            a.label("pte_base_iat_ok")

            a.mov_rax_rva64(iat["MmPdeBase"])
            a.emit(b"\x48\x8B\x00")
            a.mov_reg_imm64(RCX, 0xFFFFF6FB40000000)
            a.cmp_rax_reg(RCX)
            a.jz("pde_base_iat_ok")
            a.mov_reg_imm64(RAX, 0xC0000D61)
            a.jmp_label("epilog")
            a.label("pde_base_iat_ok")
            a.mov_reg_reg(R15, RAX)  # R15 = MmPdeBase (0xFFFFF6FB40000000)

            # Also verify MmGetSystemRoutineAddress(L"MmPteBase") resolves to live 0xFFFFF68000000000!
            a.lea_reg_rva(RCX, 0x3100)
            a.lea_reg_rva(RDX, 0x3040)
            a.call_iat(iat["RtlInitUnicodeString"])
            a.lea_reg_rva(RCX, 0x3100)
            a.call_iat(iat["MmGetSystemRoutineAddress"])
            a.fail_if_zero(1, "epilog")
            a.emit(b"\x48\x8B\x00")
            a.mov_reg_imm64(RCX, 0xFFFFF68000000000)
            a.cmp_rax_reg(RCX)
            a.jz("pte_base_mmget_ok")
            a.mov_reg_imm64(RAX, 0xC0000D62)
            a.jmp_label("epilog")
            a.label("pte_base_mmget_ok")

            # 2) Allocate a 4 MB pool VA span and pick the 2 MB-aligned Chunk2MbVa inside it (R12)
            a.xor_reg_reg(RCX)
            a.mov_reg_imm64(RDX, 0x400000)
            a.mov_reg_imm64(R8, 0x6750674C)
            a.call_iat(iat["ExAllocatePoolWithTag"])
            a.fail_if_zero(2, "epilog")
            a.mov_reg_imm64(RCX, 0x1FFFFF)
            a.emit(b"\x48\x01\xC8")  # add rax, 0x1FFFFF
            a.mov_reg_imm64(RCX, ~0x1FFFFF & 0xFFFFFFFFFFFFFFFF)
            a.emit(b"\x48\x21\xC8")  # and rax, ~0x1FFFFF
            a.mov_reg_reg(R12, RAX)  # R12 = 2MB-aligned target VA Chunk2MbVa

            # 3) Allocate 2 MB contiguous physical RAM aligned on a 2 MB physical boundary (R13)
            a.mov_reg_imm64(RCX, 0x200000)
            a.xor_reg_reg(RDX)  # LowestPA = 0
            a.mov_reg_imm64(R8, 0x0000FFFFFFFF0000)  # HighestPA
            a.mov_reg_imm64(R9, 0x200000)  # BoundaryAddressMultiple = 2 MB!
            a.mov_reg_imm64(RAX, 1)  # MmCached
            a.mov_rsp_off_reg(0x20, RAX)
            a.call_iat(iat["MmAllocateContiguousMemorySpecifyCache"])
            a.fail_if_zero(3, "epilog")
            a.mov_reg_reg(R13, RAX)  # R13 = PhysBackingVa

            # Seed distinct signatures across start (+0x000000), middle (+0x0AB000), and tail (+0x1FF000)
            a.mov_reg_imm64(RAX, 0x1111000022220000)
            a.emit(b"\x49\x89\x45\x00")  # mov [r13], rax
            a.mov_reg_imm64(RAX, 0x3333000044440000)
            a.emit(b"\x49\x89\x85\x00\xB0\x0A\x00")  # mov [r13+0xAB000], rax
            a.mov_reg_imm64(RAX, 0x5555000066660000)
            a.emit(b"\x49\x89\x85\x00\xF0\x1F\x00")  # mov [r13+0x1FF000], rax

            a.mov_reg_reg(RCX, R13)
            a.call_iat(iat["MmGetPhysicalAddress"])
            a.fail_if_zero(4, "epilog")
            a.mov_reg_reg(RBX, RAX)  # RBX = LargePa (2MB aligned)
            a.emit(b"\xA9\xFF\xFF\x1F\x00")  # test eax, 0x1FFFFF
            a.jz("large_pa_aligned_ok")
            a.mov_reg_imm64(RAX, 0xC0000D63)
            a.jmp_label("epilog")
            a.label("large_pa_aligned_ok")

            # Compute PdeSlotVa = MmPdeBase + (((Chunk2MbVa & 0x0000FFFFFFFFFFFF) >> 21) << 3) -> R14
            a.mov_reg_reg(RAX, R12)
            a.mov_reg_imm64(RCX, 0x0000FFFFFFFFFFFF)
            a.emit(b"\x48\x21\xC8")  # and rax, rcx
            a.emit(b"\x48\xC1\xE8\x15")  # shr rax, 21
            a.emit(b"\x48\xC1\xE0\x03")  # shl rax, 3
            a.mov_reg_reg(R14, R15)
            a.emit(b"\x49\x01\xC6")  # add r14, rax -> PdeSlotVa

            # 4) Write 2 MB Large-Page PDE (LargePa | 0xE3 = P|RW|A|D|PS=1) directly to [PdeSlotVa] + INVLPG!
            a.mov_reg_reg(RAX, RBX)
            a.emit(b"\x48\x0D\xE3\x00\x00\x00")  # or rax, 0xE3
            a.emit(b"\x49\x89\x06")  # mov [r14], rax
            a.emit(b"\x41\x0F\x01\x3C\x24")  # invlpg [r12]

            # Verify reads across start, middle, and tail of the 2 MB large page!
            a.emit(b"\x49\x8B\x04\x24")  # mov rax, [r12]
            a.mov_reg_imm64(RCX, 0x1111000022220000)
            a.cmp_rax_reg(RCX)
            a.jz("lp_read_head_ok")
            a.mov_reg_imm64(RAX, 0xC0000D64)
            a.jmp_label("epilog")
            a.label("lp_read_head_ok")

            a.emit(b"\x49\x8B\x84\x24\x00\xB0\x0A\x00")  # mov rax, [r12+0xAB000]
            a.mov_reg_imm64(RCX, 0x3333000044440000)
            a.cmp_rax_reg(RCX)
            a.jz("lp_read_mid_ok")
            a.mov_reg_imm64(RAX, 0xC0000D65)
            a.jmp_label("epilog")
            a.label("lp_read_mid_ok")

            a.emit(b"\x49\x8B\x84\x24\x00\xF0\x1F\x00")  # mov rax, [r12+0x1FF000]
            a.mov_reg_imm64(RCX, 0x5555000066660000)
            a.cmp_rax_reg(RCX)
            a.jz("lp_read_tail_ok")
            a.mov_reg_imm64(RAX, 0xC0000D66)
            a.jmp_label("epilog")
            a.label("lp_read_tail_ok")

            # Store through [Chunk2MbVa + 0x155128] -> must mutate [PhysBackingVa + 0x155128]!
            a.mov_reg_imm64(RAX, 0x9999888877776666)
            a.emit(b"\x49\x89\x84\x24\x28\x51\x15\x00")  # mov [r12+0x155128], rax
            a.emit(b"\x49\x8B\x85\x28\x51\x15\x00")  # mov rax, [r13+0x155128]
            a.mov_reg_imm64(RCX, 0x9999888877776666)
            a.cmp_rax_reg(RCX)
            a.jz("lp_alias_write_ok")
            a.mov_reg_imm64(RAX, 0xC0000D67)
            a.jmp_label("epilog")
            a.label("lp_alias_write_ok")

            # MmGetPhysicalAddress(Chunk2MbVa + 0x155128) must equal LargePa + 0x155128!
            a.emit(b"\x49\x8D\x8C\x24\x28\x51\x15\x00")  # lea rcx, [r12+0x155128]
            a.call_iat(iat["MmGetPhysicalAddress"])
            a.emit(b"\x48\x8D\x8B\x28\x51\x15\x00")  # lea rcx, [rbx+0x155128]
            a.cmp_rax_reg(RCX)
            a.jz("lp_phys_query_ok")
            a.mov_reg_imm64(RAX, 0xC0000D68)
            a.jmp_label("epilog")
            a.label("lp_phys_query_ok")

            # 5) Clear RW=0 on 2 MB PDE (LargePa | 0x81 = P|PS=1, RW=0) + INVLPG -> write at +0x155128 faults 0xC0000005!
            a.mov_reg_reg(RAX, RBX)
            a.emit(b"\x48\x0D\x81\x00\x00\x00")  # or rax, 0x81
            a.emit(b"\x49\x89\x06")  # mov [r14], rax
            a.emit(b"\x41\x0F\x01\x3C\x24")  # invlpg [r12]

            a.label("try_lp_ro_begin")
            a.mov_reg_imm64(RAX, 0xDEAD)
            a.emit(b"\x49\x89\x84\x24\x28\x51\x15\x00")  # mov [r12+0x155128], rax -> #PF!
            a.mov_reg_imm64(RAX, 0xC0000D69)
            a.jmp_label("epilog")
            a.label("try_lp_ro_end")

            a.label("except_lp_ro")
            a.cmp_eax_imm32(0xC0000005)
            a.jz("lp_ro_fault_ok")
            a.mov_reg_imm64(RAX, 0xC0000D6A)
            a.jmp_label("epilog")
            a.label("lp_ro_fault_ok")

            # 6) Clear Present=0 on physical PD frame via MmMapIoSpace + INVLPG -> whole 2MB range unmapped!
            a.mov_reg_reg(RCX, R14)
            a.call_iat(iat["MmGetPhysicalAddress"])
            a.fail_if_zero(5, "epilog")
            a.mov_reg_reg(RCX, RAX)
            a.mov_reg_imm64(RDX, 8)
            a.xor_reg_reg(R8)
            a.call_iat(iat["MmMapIoSpace"])
            a.fail_if_zero(6, "epilog")
            a.mov_reg_reg(R15, RAX)

            a.xor_reg_reg(RAX)
            a.emit(b"\x49\x89\x07")  # mov [r15], 0 (clear PDE in physical PD frame!)
            a.emit(b"\x41\x0F\x01\x3C\x24")  # invlpg [r12]

            a.mov_reg_reg(RCX, R15)
            a.mov_reg_imm64(RDX, 8)
            a.call_iat(iat["MmUnmapIoSpace"])

            a.mov_reg_reg(RCX, R12)
            a.call_iat(iat["MmIsAddressValid"])
            a.test_al_al()
            a.jz("lp_unmap_head_ok")
            a.mov_reg_imm64(RAX, 0xC0000D6B)
            a.jmp_label("epilog")
            a.label("lp_unmap_head_ok")

            a.emit(b"\x49\x8D\x8C\x24\x00\xF0\x1F\x00")  # lea rcx, [r12+0x1FF000]
            a.call_iat(iat["MmIsAddressValid"])
            a.test_al_al()
            a.jz("lp_unmap_tail_ok")
            a.mov_reg_imm64(RAX, 0xC0000D6C)
            a.jmp_label("epilog")
            a.label("lp_unmap_tail_ok")

            a.xor_reg_reg(RAX)
            a.label("epilog")
            a.add_rsp(0x60)
            a.pop_reg(R15)
            a.pop_reg(R14)
            a.pop_reg(R13)
            a.pop_reg(R12)
            a.pop_reg(RBX)
            a.ret()
            return 0x1000

        def build_unwind(a: Asm64, iat: dict[str, int], unwind_rva: int) -> tuple[bytes, list[tuple[int, int, int]]]:
            prolog_size = a.labels["prolog_end"] - a.labels["fn_begin"]
            # RSP -= 0x60 -> 12 slots -> OpInfo=11; 5 pushes
            codes = [
                (prolog_size, 0xB2),
                (10, 0xF0),
                (8, 0xE0),
                (6, 0xD0),
                (4, 0xC0),
                (2, 0x30),
            ]
            hdr = bytearray([0x09, prolog_size, len(codes), 0x00])
            for off, op in codes:
                hdr.extend([off, op])
            struct.pack_into("<I", r_tail := bytearray(4 + 4 + 16), 0, iat["__C_specific_handler"])
            struct.pack_into("<I", r_tail, 4, 1)
            struct.pack_into(
                "<IIII",
                r_tail,
                8,
                a.labels["try_lp_ro_begin"],
                a.labels["try_lp_ro_end"],
                1,
                a.labels["except_lp_ro"],
            )
            unw = bytes(hdr) + bytes(r_tail)
            return unw, [(a.labels["fn_begin"], a.rva, unwind_rva)]

        sys_bytes = build_synthetic_sys(imports, build_code, data_blob=bytes(data_init), unwind_builder=build_unwind)
        with tempfile.TemporaryDirectory() as tmp:
            _, summary = self.run_kevlar(Path(tmp), sys_bytes)
            self.assertEqual(int(summary["driver_entry_status"], 16), 0, json.dumps(summary, indent=2))
            self.assertEqual(summary["seh_count"], 1, json.dumps(summary, indent=2))

    def test_snapshot_persistence_of_ob_cm_flt_and_ex_callbacks(self) -> None:
        imports = [
            "PsProcessType",
            "RtlInitUnicodeString",
            "ObRegisterCallbacks",
            "ObUnRegisterCallbacks",
            "CmRegisterCallbackEx",
            "CmUnRegisterCallback",
            "FltRegisterFilter",
            "FltStartFiltering",
            "FltUnregisterFilter",
            "ExCreateCallback",
            "ExRegisterCallback",
            "ExNotifyCallback",
            "ExUnregisterCallback",
            "ZwOpenProcess",
            "ZwCreateKey",
            "ZwSetValueKey",
            "ZwClose",
            "DbgPrint",
        ]

        data_init = bytearray(0x800)
        _put_wstr(data_init, 0x040, "321000")  # Altitude
        _put_wstr(data_init, 0x080, "\\Callback\\KevlarSnapCb")
        _put_wstr(data_init, 0x100, "\\Registry\\Machine\\Software\\KevlarSnapTest")
        _put_wstr(data_init, 0x180, "BlockedVal")
        _put_astr(data_init, 0x200, "ALL_FOUR_CALLBACK_FAMILIES_PERSISTED_OK\n")

        def build_code(a: Asm64, iat: dict[str, int]) -> int:
            a.push_reg(RBX)
            a.push_reg(R12)
            a.sub_rsp(0x58)
            a.mov_reg_reg(RBX, RCX)  # DriverObject

            # DriverObject->DriverUnload (+0x68) = driver_unload
            a.lea_reg_label(RAX, "driver_unload")
            a.emit(b"\x48\x89\x43\x68")

            # 1) ObRegisterCallbacks on PsProcessType (OperationRegistration at 0x3300, CallbackReg at 0x3340)
            a.lea_reg_rva(RCX, 0x3348)  # Altitude UNICODE_STRING inside OB_CALLBACK_REGISTRATION (+0x08)
            a.lea_reg_rva(RDX, 0x3040)
            a.call_iat(iat["RtlInitUnicodeString"])

            a.mov_rax_rva64(iat["PsProcessType"])  # ObjectType** (&PsProcessType)
            a.mov_rva64_rax(0x3300)  # OpReg.ObjectType (+0x00)
            a.mov_reg_imm64(RAX, 1)  # OB_OPERATION_HANDLE_CREATE
            a.mov_rva64_rax(0x3308)  # OpReg.Operations (+0x08)
            a.lea_reg_label(RAX, "ob_pre_cb")
            a.mov_rva64_rax(0x3310)  # OpReg.PreOperation (+0x10)

            a.mov_reg_imm64(RAX, 0x00010100)  # Version=0x0100, OperationRegistrationCount=1
            a.mov_rva64_rax(0x3340)
            a.mov_reg_imm64(RAX, 0xABCD0001)
            a.mov_rva64_rax(0x3358)  # RegistrationContext (+0x18)
            a.lea_reg_rva(RAX, 0x3300)
            a.mov_rva64_rax(0x3360)  # OperationRegistration (+0x20)

            a.lea_reg_rva(RCX, 0x3340)
            a.lea_reg_rva(RDX, 0x3400)  # &ObRegHandle
            a.call_iat(iat["ObRegisterCallbacks"])
            a.fail_if_nonzero_eax(1, "epilog")

            # 2) CmRegisterCallbackEx(cm_reg_cb, &Altitude[0x3348], DriverObject, 0xABCD0002, &CmCookie[0x3408], NULL)
            a.lea_reg_label(RCX, "cm_reg_cb")
            a.lea_reg_rva(RDX, 0x3348)
            a.mov_reg_reg(R8, RBX)
            a.mov_reg_imm64(R9, 0xABCD0002)
            a.lea_reg_rva(RAX, 0x3408)
            a.mov_rsp_off_reg(0x20, RAX)
            a.xor_reg_reg(RAX)
            a.mov_rsp_off_reg(0x28, RAX)
            a.call_iat(iat["CmRegisterCallbackEx"])
            a.fail_if_nonzero_eax(2, "epilog")

            # 3) FltRegisterFilter(DriverObject, &FltReg[0x3380], &FilterHandle[0x3410]) + FltStartFiltering
            a.mov_reg_imm64(RAX, 0x02030070)  # Size=0x70, Version=0x0203
            a.mov_rva64_rax(0x3380)
            a.lea_reg_label(RAX, "flt_unload_cb")
            a.mov_rva64_rax(0x3398)  # FilterUnloadCallback (+0x18)

            a.mov_reg_reg(RCX, RBX)
            a.lea_reg_rva(RDX, 0x3380)
            a.lea_reg_rva(R8, 0x3410)
            a.call_iat(iat["FltRegisterFilter"])
            a.fail_if_nonzero_eax(3, "epilog")

            a.mov_rax_rva64(0x3410)
            a.mov_reg_reg(RCX, RAX)
            a.call_iat(iat["FltStartFiltering"])
            a.fail_if_nonzero_eax(4, "epilog")

            # 4) ExCreateCallback(&CbObj[0x3418], &ObjAttr[0x3440], TRUE, TRUE) + ExRegisterCallback
            a.lea_reg_rva(RCX, 0x3430)
            a.lea_reg_rva(RDX, 0x3080)
            a.call_iat(iat["RtlInitUnicodeString"])

            a.mov_reg_imm64(RAX, 48)  # sizeof(OBJECT_ATTRIBUTES)
            a.mov_rva64_rax(0x3440)
            a.lea_reg_rva(RAX, 0x3430)
            a.mov_rva64_rax(0x3450)  # ObjectName (+0x10)
            a.mov_reg_imm64(RAX, 0x240)  # OBJ_CASE_INSENSITIVE | OBJ_KERNEL_HANDLE
            a.mov_rva64_rax(0x3458)  # Attributes (+0x18)

            a.lea_reg_rva(RCX, 0x3418)
            a.lea_reg_rva(RDX, 0x3440)
            a.mov_reg_imm64(R8, 1)
            a.mov_reg_imm64(R9, 1)
            a.call_iat(iat["ExCreateCallback"])
            a.fail_if_nonzero_eax(5, "epilog")

            a.mov_rax_rva64(0x3418)
            a.mov_reg_reg(RCX, RAX)
            a.lea_reg_label(RDX, "ex_cb_fn")
            a.mov_reg_imm64(R8, 0xCAFE1234)
            a.call_iat(iat["ExRegisterCallback"])
            a.fail_if_zero(6, "epilog")
            a.mov_rva64_rax(0x3420)  # ExRegHandle

            a.xor_reg_reg(RAX)
            a.label("epilog")
            a.add_rsp(0x58)
            a.pop_reg(R12)
            a.pop_reg(RBX)
            a.ret()

            # ob_pre_cb(RegistrationContext [RCX], OperationInfo [RDX]) -> OB_PREOP_CALLBACK_STATUS (0)
            a.label("ob_pre_cb")
            a.mov_rax_rva64(0x3500)
            a.emit(b"\x48\xFF\xC0")
            a.mov_rva64_rax(0x3500)
            a.mov_reg_reg(RAX, RCX)
            a.mov_rva64_rax(0x3508)
            a.xor_reg_reg(RAX)
            a.ret()

            # cm_reg_cb(CallbackContext [RCX], Argument1/NotifyClass [RDX], Argument2 [R8]) -> NTSTATUS
            # Veto RegNtPreSetValueKey (NotifyClass == 1) with STATUS_ACCESS_DENIED (0xC0000022)!
            a.label("cm_reg_cb")
            a.mov_rax_rva64(0x3510)
            a.emit(b"\x48\xFF\xC0")
            a.mov_rva64_rax(0x3510)
            a.emit(b"\x83\xFA\x01")  # cmp edx, 1 (RegNtPreSetValueKey)
            a.jz("cm_veto_setval")
            a.xor_reg_reg(RAX)
            a.ret()
            a.label("cm_veto_setval")
            a.mov_reg_imm64(RAX, 0xC0000022)
            a.ret()

            # flt_unload_cb(Flags [ECX]) -> NTSTATUS (0)
            a.label("flt_unload_cb")
            a.sub_rsp(0x28)
            a.mov_rax_rva64(0x3520)
            a.emit(b"\x48\xFF\xC0")
            a.mov_rva64_rax(0x3520)
            a.mov_rax_rva64(0x3410)
            a.mov_reg_reg(RCX, RAX)
            a.call_iat(iat["FltUnregisterFilter"])
            a.xor_reg_reg(RAX)
            a.add_rsp(0x28)
            a.ret()

            # ex_cb_fn(CallbackContext [RCX], Argument1 [RDX], Argument2 [R8])
            a.label("ex_cb_fn")
            a.mov_reg_reg(RAX, RCX)
            a.mov_rva64_rax(0x3530)
            a.mov_reg_reg(RAX, RDX)
            a.mov_rva64_rax(0x3538)
            a.mov_reg_reg(RAX, R8)
            a.mov_rva64_rax(0x3540)
            a.ret()

            # DriverUnload: runs in fresh --load-snapshot process after FltTriggerFilterUnload!
            a.label("driver_unload")
            a.sub_rsp(0x58)

            # A) Verify Flt FilterUnloadCallback ALREADY ran on --test-unload ([0x3520] == 1)!
            a.mov_rax_rva64(0x3520)
            a.cmp_eax_imm32(1)
            a.jnz("unload_fail")

            # B) Trigger restored ObRegisterCallbacks via ZwOpenProcess on PID 0x400!
            a.mov_reg_imm64(RAX, 48)
            a.mov_rva64_rax(0x3600)  # OBJECT_ATTRIBUTES.Length
            a.mov_reg_imm64(RAX, 0x400)
            a.mov_rva64_rax(0x3640)  # CLIENT_ID.UniqueProcess = 0x400
            a.lea_reg_rva(RCX, 0x3650)  # &ProcHandle
            a.mov_reg_imm64(RDX, 0x1FFFFF)
            a.lea_reg_rva(R8, 0x3600)
            a.lea_reg_rva(R9, 0x3640)
            a.call_iat(iat["ZwOpenProcess"])
            a.emit(b"\x85\xC0")
            a.jnz("unload_fail")
            a.mov_rax_rva64(0x3650)
            a.mov_reg_reg(RCX, RAX)
            a.call_iat(iat["ZwClose"])

            a.mov_rax_rva64(0x3500)  # ob_pre_cb hit count >= 1
            a.test_rax_rax()
            a.jz("unload_fail")
            a.mov_rax_rva64(0x3508)  # RegistrationContext == 0xABCD0001
            a.cmp_eax_imm32(0xABCD0001)
            a.jnz("unload_fail")

            # C) Trigger restored CmRegisterCallbackEx via ZwCreateKey + ZwSetValueKey (must veto with 0xC0000022!)
            a.lea_reg_rva(RCX, 0x3660)
            a.lea_reg_rva(RDX, 0x3100)
            a.call_iat(iat["RtlInitUnicodeString"])
            a.mov_reg_imm64(RAX, 48)
            a.mov_rva64_rax(0x3670)
            a.lea_reg_rva(RAX, 0x3660)
            a.mov_rva64_rax(0x3680)
            a.mov_reg_imm64(RAX, 0x240)
            a.mov_rva64_rax(0x3688)

            a.lea_reg_rva(RCX, 0x36B0)  # &KeyHandle
            a.mov_reg_imm64(RDX, 0xF003F)
            a.lea_reg_rva(R8, 0x3670)
            a.xor_reg_reg(R9)
            a.mov_rsp_off_reg(0x20, R9)
            a.mov_rsp_off_reg(0x28, R9)
            a.mov_rsp_off_reg(0x30, R9)
            a.call_iat(iat["ZwCreateKey"])
            a.emit(b"\x85\xC0")
            a.jnz("unload_fail")

            a.lea_reg_rva(RCX, 0x36C0)
            a.lea_reg_rva(RDX, 0x3180)  # L"BlockedVal"
            a.call_iat(iat["RtlInitUnicodeString"])
            a.mov_reg_imm64(RAX, 0x12345678)
            a.mov_rva64_rax(0x36D0)

            a.mov_rax_rva64(0x36B0)
            a.mov_reg_reg(RCX, RAX)
            a.lea_reg_rva(RDX, 0x36C0)
            a.xor_reg_reg(R8)
            a.mov_reg_imm64(R9, 4)  # REG_DWORD
            a.lea_reg_rva(RAX, 0x36D0)
            a.mov_rsp_off_reg(0x20, RAX)
            a.mov_reg_imm64(RAX, 4)
            a.mov_rsp_off_reg(0x28, RAX)
            a.call_iat(iat["ZwSetValueKey"])
            a.cmp_eax_imm32(0xC0000022)
            a.jnz("unload_fail")

            a.mov_rax_rva64(0x36B0)
            a.mov_reg_reg(RCX, RAX)
            a.call_iat(iat["ZwClose"])

            # D) Trigger restored ExRegisterCallback via ExNotifyCallback(CbObj, 0x1111, 0x2222)
            a.mov_rax_rva64(0x3418)
            a.mov_reg_reg(RCX, RAX)
            a.mov_reg_imm64(RDX, 0x1111)
            a.mov_reg_imm64(R8, 0x2222)
            a.call_iat(iat["ExNotifyCallback"])

            a.mov_rax_rva64(0x3530)
            a.cmp_eax_imm32(0xCAFE1234)
            a.jnz("unload_fail")
            a.mov_rax_rva64(0x3538)
            a.cmp_eax_imm32(0x1111)
            a.jnz("unload_fail")
            a.mov_rax_rva64(0x3540)
            a.cmp_eax_imm32(0x2222)
            a.jnz("unload_fail")

            # Cleanly unregister restored Ex, Cm, and Ob callbacks!
            a.mov_rax_rva64(0x3420)
            a.mov_reg_reg(RCX, RAX)
            a.call_iat(iat["ExUnregisterCallback"])

            a.mov_rax_rva64(0x3408)
            a.mov_reg_reg(RCX, RAX)
            a.call_iat(iat["CmUnRegisterCallback"])
            a.emit(b"\x85\xC0")
            a.jnz("unload_fail")

            a.mov_rax_rva64(0x3400)
            a.mov_reg_reg(RCX, RAX)
            a.call_iat(iat["ObUnRegisterCallbacks"])

            a.lea_reg_rva(RCX, 0x3200)
            a.call_iat(iat["DbgPrint"])

            a.label("unload_fail")
            a.add_rsp(0x58)
            a.ret()
            return 0x1000

        sys_bytes = build_synthetic_sys(imports, build_code, data_blob=bytes(data_init))
        with tempfile.TemporaryDirectory() as tmp:
            tpath = Path(tmp)
            save_dir = tpath / "save_run"
            snap_dir = tpath / "snap"
            save_dir.mkdir()
            _, sum_save = self.run_kevlar(save_dir, sys_bytes, extra_args=["--save-snapshot", str(snap_dir)])
            self.assertEqual(int(sum_save["driver_entry_status"], 16), 0, json.dumps(sum_save, indent=2))

            cb_tsv = (snap_dir / "callbacks.tsv").read_text(encoding="utf-8")
            for tag in ("ob_set\t", "ob_op\t", "cm\t", "flt\t", "ex_named\t", "ex_reg\t"):
                self.assertIn(tag, cb_tsv, f"Missing '{tag}' in snapshot callbacks.tsv:\n{cb_tsv}")

            load_dir = tpath / "load_run"
            load_dir.mkdir()
            cp_load, sum_load = self.run_kevlar(
                load_dir,
                sys_bytes,
                extra_args=["--load-snapshot", str(snap_dir), "--test-unload"],
            )
            self.assertTrue(sum_load["driver_unload_executed"], json.dumps(sum_load, indent=2))
            self.assertIn("ALL_FOUR_CALLBACK_FAMILIES_PERSISTED_OK", cp_load.stdout, cp_load.stdout[-2500:])

    def test_gdb_rsp_timer_freeze_binary_write_monitor_lazy_mem_int3_and_crash_traps(self) -> None:
        # Part A: Embedded INT3, timer frozen during GDB pause, X binary write (with escaped $/}/#/* + NUL),
        #         qRcmd monitor introspection, lazy unfaulted PXE_SELFMAP read, and DbgBreakPoint!
        imports_a = [
            "KeInitializeTimerEx",
            "KeInitializeDpc",
            "KeSetTimerEx",
            "KeDelayExecutionThread",
            "DbgBreakPoint",
        ]
        rva_a: dict[str, int] = {}

        def build_code_a(a: Asm64, iat: dict[str, int]) -> int:
            a.sub_rsp(0x38)

            # Arm 120 ms relative timer whose DPC writes [0x3050] = 1
            a.lea_reg_rva(RCX, 0x3100)
            a.xor_reg_reg(RDX)
            a.call_iat(iat["KeInitializeTimerEx"])
            a.lea_reg_rva(RCX, 0x3180)
            a.lea_reg_label(RDX, "gdb_timer_dpc")
            a.xor_reg_reg(R8)
            a.call_iat(iat["KeInitializeDpc"])
            a.lea_reg_rva(RCX, 0x3100)
            a.mov_reg_imm64(RDX, (-1_200_000) & 0xFFFFFFFFFFFFFFFF)  # 120 ms
            a.xor_reg_reg(R8)
            a.lea_reg_rva(R9, 0x3180)
            a.call_iat(iat["KeSetTimerEx"])

            # Embedded INT 3 (0xCC) -> must notify GDB with T05 at exact int3_site!
            a.label("int3_site")
            a.emit(b"\xCC")

            # DbgBreakPoint() -> must notify GDB with T05 at after_dbgbreak!
            a.call_iat(iat["DbgBreakPoint"])
            a.label("after_dbgbreak")

            # Advance virtual clock 200 ms so the 120 ms timer NOW fires after GDB resumes!
            a.mov_reg_imm64(RAX, (-2_000_000) & 0xFFFFFFFFFFFFFFFF)
            a.mov_rva64_rax(0x3040)
            a.xor_reg_reg(RCX)
            a.xor_reg_reg(RDX)
            a.lea_reg_rva(R8, 0x3040)
            a.call_iat(iat["KeDelayExecutionThread"])

            # Verify timer DPC ran ([0x3050] == 1) and X-written escaped binary payload is at [0x3060]!
            a.mov_rax_rva64(0x3050)
            a.cmp_eax_imm32(1)
            a.jz("timer_after_resume_ok")
            a.mov_reg_imm64(RAX, 0xC0000D70)
            a.jmp_label("epilog_a")
            a.label("timer_after_resume_ok")

            expected_qword = struct.unpack("<Q", b"\x24\x23\x7D\x2A\x00\x5A\xA5\xFF")[0]
            a.mov_rax_rva64(0x3060)
            a.mov_reg_imm64(RCX, expected_qword)
            a.cmp_rax_reg(RCX)
            a.jz("x_payload_ok")
            a.mov_reg_imm64(RAX, 0xC0000D71)
            a.jmp_label("epilog_a")
            a.label("x_payload_ok")

            a.xor_reg_reg(RAX)
            a.label("epilog_a")
            a.add_rsp(0x38)
            a.ret()

            a.label("gdb_timer_dpc")
            a.mov_reg_imm64(RAX, 1)
            a.mov_rva64_rax(0x3050)
            a.ret()
            return 0x1000

        def wrap_a(a: Asm64, iat: dict[str, int]) -> int:
            ep = build_code_a(a, iat)
            rva_a["int3_site"] = a.labels["int3_site"]
            rva_a["after_dbgbreak"] = a.labels["after_dbgbreak"]
            return ep

        sys_a = build_synthetic_sys(imports_a, wrap_a)
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as probe:
            probe.bind(("127.0.0.1", 0))
            port_a = probe.getsockname()[1]

        with tempfile.TemporaryDirectory() as tmp:
            tdir = Path(tmp)
            drv_a = tdir / "synth_gdb_a.sys"
            drv_a.write_bytes(sys_a)
            out_a = tdir / "out_a"
            out_a.mkdir()
            sum_a_path = tdir / "sum_a.json"
            log_a = (tdir / "gdb_a.log").open("w", encoding="utf-8")

            proc = subprocess.Popen(
                [
                    str(self.kevlar_exe),
                    str(drv_a),
                    "--offline",
                    "--max-seconds",
                    "25",
                    "--gdb",
                    str(port_a),
                    "--out-dir",
                    str(out_a),
                    "--summary-json",
                    str(sum_a_path),
                ],
                cwd=str(tdir),
                stdout=log_a,
                stderr=subprocess.STDOUT,
            )
            try:
                sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                sock.settimeout(10.0)
                for _ in range(100):
                    try:
                        sock.connect(("127.0.0.1", port_a))
                        break
                    except OSError:
                        time.sleep(0.05)

                with sock:
                    sock.sendall(_rsp_pack("qSupported:multiprocess+;xmlRegisters=i386"))
                    _ = _rsp_recv_packet(sock)
                    sock.sendall(_rsp_pack("p10"))
                    drv_base = struct.unpack("<Q", bytes.fromhex(_rsp_recv_packet(sock)))[0] - 0x1000

                    # 1) Read lazy unfaulted PXE_SELFMAP (0xFFFFF6FB7DBEDF68) via 'm' BEFORE guest touches it!
                    sock.sendall(_rsp_pack("mfffff6fb7dbedf68,8"))
                    pxe_hex = _rsp_recv_packet(sock)
                    self.assertEqual(len(pxe_hex), 16, f"Expected 8-byte hex from PXE_SELFMAP, got {pxe_hex}")
                    pxe_val = struct.unpack("<Q", bytes.fromhex(pxe_hex))[0]
                    self.assertEqual(pxe_val & 0xFFF, 0x063)

                    # 2) Continue -> must stop on embedded 0xCC (INT 3) with T05 at int3_site!
                    sock.sendall(_rsp_pack("c"))
                    stop_int3 = _rsp_recv_packet(sock)
                    self.assertTrue(stop_int3.startswith("T05"), stop_int3)
                    sock.sendall(_rsp_pack("p10"))
                    rip_int3 = struct.unpack("<Q", bytes.fromhex(_rsp_recv_packet(sock)))[0]
                    self.assertEqual(rip_int3, drv_base + rva_a["int3_site"])

                    # 3) Pause 0.35s while 120 ms timer is armed -> timer MUST remain frozen ([0x3050] == 0)!
                    time.sleep(0.35)
                    sock.sendall(_rsp_pack(f"m{drv_base + 0x3050:x},8"))
                    timer_flag = struct.unpack("<Q", bytes.fromhex(_rsp_recv_packet(sock)))[0]
                    self.assertEqual(timer_flag, 0, "Timer fired while frozen in GDB CommandLoop!")

                    # 4) Binary write 'X' 0-length probe + escaped binary payload ($, #, }, *, NUL)
                    target_data_va = drv_base + 0x3060
                    sock.sendall(_rsp_pack(f"X{target_data_va:x},0:"))
                    self.assertEqual(_rsp_recv_packet(sock), "OK")

                    raw_bin = b"\x24\x23\x7D\x2A\x00\x5A\xA5\xFF"
                    x_pkt = f"X{target_data_va:x},{len(raw_bin):x}:".encode("ascii") + _rsp_escape_binary(raw_bin)
                    sock.sendall(_rsp_pack_bytes(x_pkt))
                    self.assertEqual(_rsp_recv_packet(sock), "OK")

                    sock.sendall(_rsp_pack(f"m{target_data_va:x},8"))
                    self.assertEqual(bytes.fromhex(_rsp_recv_packet(sock)), raw_bin)

                    # 5) qRcmd monitor commands: info modules, cr3, irql, va2pa, threads
                    for mon_cmd, expected_sub in (
                        ("info modules", "ntoskrnl.exe"),
                        ("cr3", "CR3=0x"),
                        ("irql", "PASSIVE_LEVEL"),
                        (f"va2pa 0x{drv_base:x}", "PA=0x"),
                        ("threads", "TID=0x4"),
                    ):
                        sock.sendall(_rsp_pack("qRcmd," + mon_cmd.encode("ascii").hex()))
                        mon_resp = bytes.fromhex(_rsp_recv_packet(sock)).decode("ascii", errors="replace")
                        self.assertIn(expected_sub, mon_resp, f"monitor '{mon_cmd}' output:\n{mon_resp}")

                    # 6) Continue past INT 3 -> must hit DbgBreakPoint() at after_dbgbreak!
                    sock.sendall(_rsp_pack("c"))
                    stop_dbg = _rsp_recv_packet(sock)
                    self.assertTrue(stop_dbg.startswith("T05"), stop_dbg)
                    sock.sendall(_rsp_pack("p10"))
                    rip_dbg = struct.unpack("<Q", bytes.fromhex(_rsp_recv_packet(sock)))[0]
                    self.assertEqual(rip_dbg, drv_base + rva_a["after_dbgbreak"])

                    sock.sendall(_rsp_pack("c"))
                    self.assertEqual(_rsp_recv_packet(sock), "W00")

                rc = proc.wait(timeout=15)
                log_a.close()
                self.assertEqual(rc, 0)
                sum_a = json.loads(sum_a_path.read_text(encoding="utf-8"))
                self.assertEqual(int(sum_a["driver_entry_status"], 16), 0, json.dumps(sum_a, indent=2))
            finally:
                if not log_a.closed:
                    log_a.close()
                if proc.poll() is None:
                    proc.kill()
                    proc.wait()

        # Part B: Unhandled #PF notifies GDB with T0b (SIGSEGV), $rip redirect recovers into KeBugCheckEx,
        #         and KeBugCheckEx notifies GDB with T05 (SIGTRAP) + bugcheck parameters before halting!
        imports_b = ["KeBugCheckEx"]
        rva_b: dict[str, int] = {}

        def build_code_b(a: Asm64, iat: dict[str, int]) -> int:
            a.sub_rsp(0x38)
            a.mov_reg_imm64(RAX, 0x0000DEAD00000000)
            a.label("pf_fault_site")
            a.emit(b"\x48\x8B\x00")  # mov rax, [rax] -> unhandled #PF!

            a.label("bugcheck_site")
            a.mov_reg_imm64(RCX, 0xDEADDEAD)
            a.mov_reg_imm64(RDX, 0x11)
            a.mov_reg_imm64(R8, 0x22)
            a.mov_reg_imm64(R9, 0x33)
            a.mov_reg_imm64(RAX, 0x44)
            a.mov_rsp_off_reg(0x20, RAX)
            a.call_iat(iat["KeBugCheckEx"])
            a.add_rsp(0x38)
            a.ret()
            return 0x1000

        def wrap_b(a: Asm64, iat: dict[str, int]) -> int:
            ep = build_code_b(a, iat)
            rva_b["pf_fault_site"] = a.labels["pf_fault_site"]
            rva_b["bugcheck_site"] = a.labels["bugcheck_site"]
            return ep

        sys_b = build_synthetic_sys(imports_b, wrap_b)
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as probe:
            probe.bind(("127.0.0.1", 0))
            port_b = probe.getsockname()[1]

        with tempfile.TemporaryDirectory() as tmp:
            tdir = Path(tmp)
            drv_b = tdir / "synth_gdb_b.sys"
            drv_b.write_bytes(sys_b)
            out_b = tdir / "out_b"
            out_b.mkdir()
            sum_b_path = tdir / "sum_b.json"
            log_b = (tdir / "gdb_b.log").open("w", encoding="utf-8")

            proc = subprocess.Popen(
                [
                    str(self.kevlar_exe),
                    str(drv_b),
                    "--offline",
                    "--max-seconds",
                    "20",
                    "--gdb",
                    str(port_b),
                    "--out-dir",
                    str(out_b),
                    "--summary-json",
                    str(sum_b_path),
                ],
                cwd=str(tdir),
                stdout=log_b,
                stderr=subprocess.STDOUT,
            )
            try:
                sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                sock.settimeout(10.0)
                for _ in range(100):
                    try:
                        sock.connect(("127.0.0.1", port_b))
                        break
                    except OSError:
                        time.sleep(0.05)

                with sock:
                    sock.sendall(_rsp_pack("p10"))
                    drv_base = struct.unpack("<Q", bytes.fromhex(_rsp_recv_packet(sock)))[0] - 0x1000

                    # Continue -> unhandled #PF must trap with T0b (SIGSEGV = 11) at pf_fault_site!
                    sock.sendall(_rsp_pack("c"))
                    stop_pf = _rsp_recv_packet(sock)
                    self.assertTrue(stop_pf.startswith("T0b"), f"Expected T0b SIGSEGV, got {stop_pf}")
                    sock.sendall(_rsp_pack("p10"))
                    rip_pf = struct.unpack("<Q", bytes.fromhex(_rsp_recv_packet(sock)))[0]
                    self.assertEqual(rip_pf, drv_base + rva_b["pf_fault_site"])

                    # Redirect $rip to bugcheck_site and continue -> KeBugCheckEx traps with T05!
                    new_rip_hex = struct.pack("<Q", drv_base + rva_b["bugcheck_site"]).hex()
                    sock.sendall(_rsp_pack(f"P10={new_rip_hex}"))
                    self.assertEqual(_rsp_recv_packet(sock), "OK")

                    sock.sendall(_rsp_pack("c"))
                    stop_bc = _rsp_recv_packet(sock)
                    self.assertTrue(stop_bc.startswith("T05"), f"Expected T05 SIGTRAP on KeBugCheckEx, got {stop_bc}")
                    sock.sendall(_rsp_pack("p2"))  # RCX = BugCheckCode
                    bc_code = struct.unpack("<Q", bytes.fromhex(_rsp_recv_packet(sock)))[0]
                    self.assertEqual(bc_code & 0xFFFFFFFF, 0xDEADDEAD)

                    sock.sendall(_rsp_pack("c"))
                    self.assertEqual(_rsp_recv_packet(sock), "W00")

                proc.wait(timeout=15)
                log_b.close()
                sum_b = json.loads(sum_b_path.read_text(encoding="utf-8"))
                self.assertEqual(sum_b["stop_reason"], "bugcheck", json.dumps(sum_b, indent=2))
            finally:
                if not log_b.closed:
                    log_b.close()
                if proc.poll() is None:
                    proc.kill()
                    proc.wait()


if __name__ == "__main__":
    unittest.main()
