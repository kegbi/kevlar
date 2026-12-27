#!/usr/bin/env python3
"""Integration tests verifying build-keyed _EPROCESS, _ETHREAD, and _KPRCB.LockQueue offsets."""
from __future__ import annotations

import json
import struct
import tempfile
import unittest
from pathlib import Path

from _synth_pe64 import (
    Asm64,
    KevlarTestBase,
    R12,
    R13,
    R14,
    R15,
    RAX,
    RBX,
    RCX,
    RDX,
    build_synthetic_sys,
)


def _build_offset_probe_sys() -> bytes:
    """Read build-keyed offsets directly from _EPROCESS, _ETHREAD, and _KPRCB."""
    imports = [
        "RtlGetVersion",
        "PsGetCurrentProcess",
        "PsGetCurrentThread",
        "PsGetCurrentProcessId",
        "PsGetCurrentThreadId",
        "PsGetProcessImageFileName",
        "PsLookupProcessByProcessId",
    ]
    # 0x3000: RTL_OSVERSIONINFOW (0x114 bytes; dwOSVersionInfoSize at +0, dwBuildNumber at +0x0C)
    # 0x3120: OutProcess pointer for PsLookupProcessByProcessId(0x400, &out)
    data = bytearray(0x200)
    struct.pack_into("<I", data, 0x00, 0x114)

    def code(asm: Asm64, iat: dict[str, int]) -> int:
        ep = asm.label("entry")
        asm.push_reg(RBX)
        asm.push_reg(R12)
        asm.push_reg(R13)
        asm.push_reg(R14)
        asm.push_reg(R15)
        asm.sub_rsp(0x30)

        # RtlGetVersion(&verInfo)
        asm.lea_reg_rva(RCX, 0x3000)
        asm.call_iat(iat["RtlGetVersion"])
        asm.fail_if_nonzero_eax(1, "epilog")

        # rbx = dwBuildNumber
        asm.emit(b"\x8B\x1D" + struct.pack("<i", 0x300C - (asm.rva + 6)))  # mov ebx, [0x300C]

        # Select expected offset set into r14/r15/stack:
        #   if build >= 26100 -> tier 24H2
        #   elif build >= 22621 -> tier 22H2
        #   else -> tier Win10
        asm.call_iat(iat["PsGetCurrentProcess"])
        asm.mov_reg_reg(R12, RAX)  # r12 = System _EPROCESS
        asm.fail_if_zero(2, "epilog")

        asm.call_iat(iat["PsGetCurrentThread"])
        asm.mov_reg_reg(R13, RAX)  # r13 = Primary _ETHREAD
        asm.fail_if_zero(3, "epilog")

        # Populate synthetic child list via PsLookupProcessByProcessId(0x400, &out)
        asm.mov_reg_imm64(RCX, 0x400)
        asm.lea_reg_rva(RDX, 0x3120)
        asm.call_iat(iat["PsLookupProcessByProcessId"])
        asm.fail_if_nonzero_eax(4, "epilog")

        # Verify API consistency: PsGetCurrentProcessId() == 4, PsGetCurrentThreadId() == 8
        asm.call_iat(iat["PsGetCurrentProcessId"])
        asm.emit(b"\x48\x83\xF8\x04")  # cmp rax, 4
        asm.jz("api_pid_ok")
        asm.mov_reg_imm64(RAX, 0xC0000F05)
        asm.jmp_label("epilog")
        asm.label("api_pid_ok")

        asm.call_iat(iat["PsGetCurrentThreadId"])
        asm.emit(b"\x48\x83\xF8\x08")  # cmp rax, 8
        asm.jz("api_tid_ok")
        asm.mov_reg_imm64(RAX, 0xC0000F06)
        asm.jmp_label("epilog")
        asm.label("api_tid_ok")

        # Branch on build number in ebx
        asm.emit(b"\x81\xFB" + struct.pack("<I", 26100))
        asm.jae("tier_26100")
        asm.emit(b"\x81\xFB" + struct.pack("<I", 22621))
        asm.jae("tier_22621")

        # Win10 19041-19045
        asm.label("tier_19045")
        asm.emit(b"\x49\x8B\x84\x24" + struct.pack("<I", 0x440))  # UniqueProcessId
        asm.mov_reg_reg(R14, RAX)
        asm.emit(b"\x49\x8D\x84\x24" + struct.pack("<I", 0x5A8))  # ImageFileName
        asm.mov_reg_reg(R15, RAX)
        asm.emit(b"\x49\x8B\x8D" + struct.pack("<I", 0x478))      # ETHREAD.Cid.UniqueProcess
        asm.emit(b"\x48\x83\xF9\x04")
        asm.jnz("fail_cid")
        asm.emit(b"\x49\x8B\x8D" + struct.pack("<I", 0x480))      # ETHREAD.Cid.UniqueThread
        asm.emit(b"\x48\x83\xF9\x08")
        asm.jnz("fail_cid")
        asm.emit(b"\x49\x8B\x84\x24" + struct.pack("<I", 0x448))  # ActiveProcessLinks.Flink
        asm.emit(b"\x48\x2D" + struct.pack("<I", 0x448))          # child _EPROCESS
        asm.emit(b"\x48\x8B\x80" + struct.pack("<I", 0x440))      # mov rax, [rax + 0x440] (child UniqueProcessId)
        asm.emit(b"\x48\x3D" + struct.pack("<I", 0x400))
        asm.jnz("fail_links")
        asm.emit(b"\x41\x0F\xB6\x84\x24" + struct.pack("<I", 0x87A))  # Protection.Level
        asm.emit(b"\x3C\x07")
        asm.jnz("fail_prot")
        asm.emit(b"\x65\x48\x8B\x04\x25\x20\x00\x00\x00")          # gs:[0x20] = KPRCB
        asm.emit(b"\x48\x8B\x80" + struct.pack("<I", 0x780 + 6 * 16 + 8))
        asm.jmp_label("check_common")

        # Win11 22621-22631
        asm.label("tier_22621")
        asm.emit(b"\x49\x8B\x84\x24" + struct.pack("<I", 0x440))
        asm.mov_reg_reg(R14, RAX)
        asm.emit(b"\x49\x8D\x84\x24" + struct.pack("<I", 0x5A8))
        asm.mov_reg_reg(R15, RAX)
        asm.emit(b"\x49\x8B\x8D" + struct.pack("<I", 0x4C8))      # ETHREAD.Cid.UniqueProcess (+0x50)
        asm.emit(b"\x48\x83\xF9\x04")
        asm.jnz("fail_cid")
        asm.emit(b"\x49\x8B\x8D" + struct.pack("<I", 0x4D0))      # ETHREAD.Cid.UniqueThread
        asm.emit(b"\x48\x83\xF9\x08")
        asm.jnz("fail_cid")
        asm.emit(b"\x49\x8B\x84\x24" + struct.pack("<I", 0x448))
        asm.emit(b"\x48\x2D" + struct.pack("<I", 0x448))
        asm.emit(b"\x48\x8B\x80" + struct.pack("<I", 0x440))
        asm.emit(b"\x48\x3D" + struct.pack("<I", 0x400))
        asm.jnz("fail_links")
        asm.emit(b"\x41\x0F\xB6\x84\x24" + struct.pack("<I", 0x87A))
        asm.emit(b"\x3C\x07")
        asm.jnz("fail_prot")
        asm.emit(b"\x65\x48\x8B\x04\x25\x20\x00\x00\x00")
        asm.emit(b"\x48\x8B\x80" + struct.pack("<I", 0x780 + 6 * 16 + 8))
        asm.jmp_label("check_common")

        # Win11 24H2 (26100+)
        asm.label("tier_26100")
        asm.emit(b"\x49\x8B\x84\x24" + struct.pack("<I", 0x1D0))  # UniqueProcessId
        asm.mov_reg_reg(R14, RAX)
        asm.emit(b"\x49\x8D\x84\x24" + struct.pack("<I", 0x338))  # ImageFileName
        asm.mov_reg_reg(R15, RAX)
        asm.emit(b"\x49\x8B\x8D" + struct.pack("<I", 0x508))      # ETHREAD.Cid.UniqueProcess
        asm.emit(b"\x48\x83\xF9\x04")
        asm.jnz("fail_cid")
        asm.emit(b"\x49\x8B\x8D" + struct.pack("<I", 0x510))      # ETHREAD.Cid.UniqueThread
        asm.emit(b"\x48\x83\xF9\x08")
        asm.jnz("fail_cid")
        asm.emit(b"\x49\x8B\x84\x24" + struct.pack("<I", 0x1D8))  # ActiveProcessLinks.Flink
        asm.emit(b"\x48\x2D" + struct.pack("<I", 0x1D8))          # child _EPROCESS
        asm.emit(b"\x48\x8B\x80" + struct.pack("<I", 0x1D0))      # mov rax, [rax + 0x1D0] (child UniqueProcessId)
        asm.emit(b"\x48\x3D" + struct.pack("<I", 0x400))
        asm.jnz("fail_links")
        asm.emit(b"\x41\x0F\xB6\x84\x24" + struct.pack("<I", 0x5FA))  # Protection.Level
        asm.emit(b"\x3C\x07")
        asm.jnz("fail_prot")
        asm.emit(b"\x65\x48\x8B\x04\x25\x20\x00\x00\x00")
        asm.emit(b"\x48\x8B\x80" + struct.pack("<I", 0x6F0 + 6 * 16 + 8))

        asm.label("check_common")
        # rax = KPRCB.LockQueue[6].Lock (must be non-zero)
        asm.fail_if_zero(20, "epilog")
        # r14 = UniqueProcessId == 4
        asm.emit(b"\x49\x83\xFE\x04")
        asm.jz("ep_pid_ok")
        asm.mov_reg_imm64(RAX, 0xC0000F21)
        asm.jmp_label("epilog")
        asm.label("ep_pid_ok")
        # r15 points to "System" (check first 4 bytes 'Syst')
        asm.emit(b"\x41\x81\x3F\x53\x79\x73\x74")  # cmp dword ptr [r15], 'tsyS'
        asm.jz("ep_name_ok")
        asm.mov_reg_imm64(RAX, 0xC0000F22)
        asm.jmp_label("epilog")
        asm.label("ep_name_ok")
        # PsGetProcessImageFileName(System) must equal r15
        asm.mov_reg_reg(RCX, R12)
        asm.call_iat(iat["PsGetProcessImageFileName"])
        asm.cmp_rax_reg(R15)
        asm.jz("done_ok")
        asm.mov_reg_imm64(RAX, 0xC0000F23)
        asm.jmp_label("epilog")

        asm.label("fail_cid")
        asm.mov_reg_imm64(RAX, 0xC0000F30)
        asm.jmp_label("epilog")
        asm.label("fail_links")
        asm.mov_reg_imm64(RAX, 0xC0000F31)
        asm.jmp_label("epilog")
        asm.label("fail_prot")
        asm.mov_reg_imm64(RAX, 0xC0000F32)
        asm.jmp_label("epilog")

        asm.label("done_ok")
        asm.xor_reg_reg(RAX)

        asm.label("epilog")
        asm.add_rsp(0x30)
        asm.pop_reg(R15)
        asm.pop_reg(R14)
        asm.pop_reg(R13)
        asm.pop_reg(R12)
        asm.pop_reg(RBX)
        asm.ret()
        return ep

    return build_synthetic_sys(imports, code, bytes(data))


class TestKevlarOsLayoutProfiles(KevlarTestBase):
    def test_os_layout_direct_offsets_all_tiers(self) -> None:
        drv = _build_offset_probe_sys()
        cases = [
            ("default_26100", None),
            ("profile_22631", {"name": "win11_23h2", "os": {"major": 10, "minor": 0, "build": 22631}}),
            ("profile_19045", {"name": "win10_22h2", "os": {"major": 10, "minor": 0, "build": 19045}}),
        ]
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            for label, profile in cases:
                case_dir = root / label
                case_dir.mkdir()
                extra: list[str] = []
                if profile is not None:
                    pf = case_dir / "profile.json"
                    pf.write_text(json.dumps(profile), encoding="utf-8")
                    extra = ["--profile", str(pf)]
                cp, summary = self.run_kevlar(case_dir, drv, extra)
                self.assertEqual(cp.returncode, 0, f"{label}: {cp.stdout}\n{cp.stderr}")
                self.assertEqual(summary["stop_reason"], "completed", label)
                self.assertEqual(int(summary["driver_entry_status"], 16), 0, f"{label}: status={summary['driver_entry_status']}")


if __name__ == "__main__":
    unittest.main()
