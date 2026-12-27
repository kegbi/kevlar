#!/usr/bin/env python3
"""Synthetic PE64 .sys tests for IoMiscExt, IoWmiPower, and NtKtm."""
from __future__ import annotations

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
        RSP,
        RSI,
        RDI,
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
        RSP,
        RSI,
        RDI,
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


def _prolog(a: Asm64, stack_sz: int = 0x60) -> None:
    for r in (RBX, RSI, RDI, R12, R13, R14, R15):
        a.push_reg(r)
    a.sub_rsp(stack_sz)


def _epilog(a: Asm64, label: str = "epilog", stack_sz: int = 0x60) -> None:
    a.label(label)
    a.add_rsp(stack_sz)
    for r in (R15, R14, R13, R12, RDI, RSI, RBX):
        a.pop_reg(r)
    a.ret()


def _fail_if_ne_imm32(a: Asm64, imm: int, step: int, epilog: str = "epilog") -> None:
    ok = f"_eq_{step}_{len(a.buf)}"
    a.cmp_eax_imm32(imm)
    a.jz(ok)
    a.mov_reg_imm64(RAX, 0xC0000D00 + step)
    a.jmp_label(epilog)
    a.label(ok)


def _mov_rsp_off_imm64_via_rax(a: Asm64, off: int, val: int) -> None:
    a.mov_reg_imm64(RAX, val)
    a.mov_rsp_off_reg(off, RAX)


def _load_dword_rva(a: Asm64, dst: int, rva: int) -> None:
    disp = rva - (a.rva + 6)
    if dst >= 8:
        a.emit(bytes([0x44, 0x8B, ((dst & 7) << 3) | 0x05]) + struct.pack("<i", disp))
    else:
        a.emit(bytes([0x8B, ((dst & 7) << 3) | 0x05]) + struct.pack("<i", disp))


class TestIoWmiPowerAndKtm(KevlarTestBase):
    def test_io_misc_wmi_and_power(self) -> None:
        imports = [
            "IoGetInitialStack",
            "IoWithinStackLimits",
            "IoSetIoPriorityHint",
            "IoGetIoPriorityHint",
            "IoSetShareAccess",
            "IoCheckShareAccess",
            "IoRemoveShareAccess",
            "IoSetFileObjectIgnoreSharing",
            "IoIsFileObjectIgnoringSharing",
            "IoSetFileOrigin",
            "IoIsFileOriginRemote",
            "IoConnectInterrupt",
            "IoDisconnectInterrupt",
            "IoGetDeviceNumaNode",
            "IoSetThreadHardErrorMode",
            "IoGetBootDiskInformation",
            "FsRtlIsTotalDeviceFailure",
            "IoWMIAllocateInstanceIds",
            "IoWMIDeviceObjectToInstanceName",
            "IoWMIDeviceObjectToProviderId",
            "PoCreatePowerRequest",
            "PoSetPowerRequest",
            "PoClearPowerRequest",
            "PoDeletePowerRequest",
            "PoRegisterSystemState",
            "PoUnregisterSystemState",
            "PoSetSystemWake",
            "PoGetSystemWake",
            "PoFxPowerControl",
        ]
        data = bytearray(0x1000)
        # +0x000: SHARE_ACCESS (28B)
        # +0x020: IntObj out (8B)
        # +0x030: NumaNode out (2B)
        # +0x040: BootDiskInfo (24B)
        # +0x060: WmiFirstId out (4B)
        # +0x070: WmiInstName UNICODE_STRING (16B)
        # +0x090: PowerRequest out (8B)
        # +0x0A0: PoFxBytesRet out (8B)

        def code(a: Asm64, iat: dict[str, int]) -> int:
            _prolog(a, 0x60)
            a.mov_reg_reg(RBX, RCX)  # DriverObject used as opaque object key

            # 1. IoGetInitialStack / IoWithinStackLimits
            a.call_iat(iat["IoGetInitialStack"])
            a.fail_if_zero(1, "epilog")
            a.mov_reg_reg(RCX, RSP)
            a.mov_reg_imm64(RDX, 0x10)
            a.call_iat(iat["IoWithinStackLimits"])
            a.test_al_al()
            a.jnz("_stk_ok")
            a.mov_reg_imm64(RAX, 0xC0000D02)
            a.jmp_label("epilog")
            a.label("_stk_ok")

            # 2. IoSetIoPriorityHint / IoGetIoPriorityHint
            a.mov_reg_reg(RCX, RBX)
            a.mov_reg_imm64(RDX, 4)
            a.call_iat(iat["IoSetIoPriorityHint"])
            a.fail_if_nonzero_eax(3, "epilog")
            a.mov_reg_reg(RCX, RBX)
            a.call_iat(iat["IoGetIoPriorityHint"])
            _fail_if_ne_imm32(a, 4, 4)

            # 3. Share access: set read+share_read -> check read+share_read (ok) -> check write (violation) -> remove
            a.mov_reg_imm64(RCX, 0x1)  # FILE_READ_DATA
            a.mov_reg_imm64(RDX, 0x1)  # FILE_SHARE_READ
            a.mov_reg_reg(R8, RBX)
            a.lea_reg_rva(R9, 0x3000)
            a.call_iat(iat["IoSetShareAccess"])

            a.mov_reg_imm64(RCX, 0x1)
            a.mov_reg_imm64(RDX, 0x1)
            a.mov_reg_reg(R8, RBX)
            a.lea_reg_rva(R9, 0x3000)
            _mov_rsp_off_imm64_via_rax(a, 0x20, 1)
            a.call_iat(iat["IoCheckShareAccess"])
            a.fail_if_nonzero_eax(5, "epilog")

            a.mov_reg_imm64(RCX, 0x2)  # FILE_WRITE_DATA (not shared)
            a.mov_reg_imm64(RDX, 0x1)
            a.mov_reg_reg(R8, RBX)
            a.lea_reg_rva(R9, 0x3000)
            _mov_rsp_off_imm64_via_rax(a, 0x20, 0)
            a.call_iat(iat["IoCheckShareAccess"])
            _fail_if_ne_imm32(a, 0xC0000043, 6)  # STATUS_SHARING_VIOLATION

            a.mov_reg_reg(RCX, RBX)
            a.lea_reg_rva(RDX, 0x3000)
            a.call_iat(iat["IoRemoveShareAccess"])

            # 4. IgnoreSharing & FileOrigin
            a.mov_reg_reg(RCX, RBX)
            a.call_iat(iat["IoSetFileObjectIgnoreSharing"])
            a.fail_if_nonzero_eax(7, "epilog")
            a.mov_reg_reg(RCX, RBX)
            a.call_iat(iat["IoIsFileObjectIgnoringSharing"])
            a.test_al_al()
            a.jnz("_ign_ok")
            a.mov_reg_imm64(RAX, 0xC0000D08)
            a.jmp_label("epilog")
            a.label("_ign_ok")

            a.mov_reg_reg(RCX, RBX)
            a.mov_reg_imm64(RDX, 1)
            a.call_iat(iat["IoSetFileOrigin"])
            a.fail_if_nonzero_eax(9, "epilog")
            a.mov_reg_reg(RCX, RBX)
            a.call_iat(iat["IoIsFileOriginRemote"])
            a.test_al_al()
            a.jnz("_org_ok")
            a.mov_reg_imm64(RAX, 0xC0000D0A)
            a.jmp_label("epilog")
            a.label("_org_ok")

            # 5. IoConnectInterrupt / IoDisconnectInterrupt
            a.lea_reg_rva(RCX, 0x3020)
            a.xor_reg_reg(RDX)
            a.xor_reg_reg(R8)
            a.xor_reg_reg(R9)
            for off in (0x20, 0x28, 0x30, 0x38, 0x40, 0x48, 0x50):
                _mov_rsp_off_imm64_via_rax(a, off, 0)
            a.call_iat(iat["IoConnectInterrupt"])
            a.fail_if_nonzero_eax(11, "epilog")
            a.mov_rax_rva64(0x3020)
            a.fail_if_zero(12, "epilog")
            a.mov_reg_reg(RCX, RAX)
            a.call_iat(iat["IoDisconnectInterrupt"])

            # 6. NUMA, HardError, BootDisk, FsRtlIsTotalDeviceFailure
            a.mov_reg_reg(RCX, RBX)
            a.lea_reg_rva(RDX, 0x3030)
            a.call_iat(iat["IoGetDeviceNumaNode"])
            a.fail_if_nonzero_eax(13, "epilog")

            a.xor_reg_reg(RCX)
            a.call_iat(iat["IoSetThreadHardErrorMode"])

            a.lea_reg_rva(RCX, 0x3040)
            a.mov_reg_imm64(RDX, 24)
            a.call_iat(iat["IoGetBootDiskInformation"])
            a.fail_if_nonzero_eax(14, "epilog")
            _load_dword_rva(a, RAX, 0x3050)
            _fail_if_ne_imm32(a, 0x4B45564C, 15)

            a.mov_reg_imm64(RCX, 0xC000000E)
            a.call_iat(iat["FsRtlIsTotalDeviceFailure"])
            a.test_al_al()
            a.jnz("_tdf_ok")
            a.mov_reg_imm64(RAX, 0xC0000D10)
            a.jmp_label("epilog")
            a.label("_tdf_ok")

            # 7. WMI
            a.xor_reg_reg(RCX)
            a.mov_reg_imm64(RDX, 3)
            a.lea_reg_rva(R8, 0x3060)
            a.call_iat(iat["IoWMIAllocateInstanceIds"])
            a.fail_if_nonzero_eax(17, "epilog")
            _load_dword_rva(a, RAX, 0x3060)
            a.fail_if_zero(18, "epilog")

            a.xor_reg_reg(RCX)
            a.mov_reg_reg(RDX, RBX)
            a.lea_reg_rva(R8, 0x3070)
            a.call_iat(iat["IoWMIDeviceObjectToInstanceName"])
            a.fail_if_nonzero_eax(19, "epilog")

            a.mov_reg_reg(RCX, RBX)
            a.call_iat(iat["IoWMIDeviceObjectToProviderId"])
            a.fail_if_zero(20, "epilog")

            # 8. Power requests, system state, wake, PoFx
            a.lea_reg_rva(RCX, 0x3090)
            a.mov_reg_reg(RDX, RBX)
            a.xor_reg_reg(R8)
            a.call_iat(iat["PoCreatePowerRequest"])
            a.fail_if_nonzero_eax(21, "epilog")
            a.mov_rax_rva64(0x3090)
            a.mov_reg_reg(R12, RAX)
            a.mov_reg_reg(RCX, R12)
            a.mov_reg_imm64(RDX, 1)
            a.call_iat(iat["PoSetPowerRequest"])
            a.fail_if_nonzero_eax(22, "epilog")
            a.mov_reg_reg(RCX, R12)
            a.mov_reg_imm64(RDX, 1)
            a.call_iat(iat["PoClearPowerRequest"])
            a.fail_if_nonzero_eax(23, "epilog")
            a.mov_reg_reg(RCX, R12)
            a.call_iat(iat["PoDeletePowerRequest"])

            a.xor_reg_reg(RCX)
            a.mov_reg_imm64(RDX, 1)
            a.call_iat(iat["PoRegisterSystemState"])
            a.fail_if_zero(24, "epilog")
            a.mov_reg_reg(RCX, RAX)
            a.call_iat(iat["PoUnregisterSystemState"])

            a.mov_reg_reg(RCX, RBX)
            a.call_iat(iat["PoSetSystemWake"])
            a.mov_reg_reg(RCX, RBX)
            a.call_iat(iat["PoGetSystemWake"])
            a.test_al_al()
            a.jnz("_wake_ok")
            a.mov_reg_imm64(RAX, 0xC0000D19)
            a.jmp_label("epilog")
            a.label("_wake_ok")

            a.xor_reg_reg(RCX)
            a.xor_reg_reg(RDX)
            a.xor_reg_reg(R8)
            a.xor_reg_reg(R9)
            _mov_rsp_off_imm64_via_rax(a, 0x20, 0)
            _mov_rsp_off_imm64_via_rax(a, 0x28, 0)
            a.lea_reg_rva(RAX, 0x30A0)
            a.mov_rsp_off_reg(0x30, RAX)
            a.call_iat(iat["PoFxPowerControl"])
            _fail_if_ne_imm32(a, 0xC00000BB, 26)  # STATUS_NOT_SUPPORTED

            a.xor_reg_reg(RAX)
            _epilog(a, "epilog", 0x60)
            return 0x1000

        sys_bytes = build_synthetic_sys(imports, code, bytes(data))
        with tempfile.TemporaryDirectory(prefix="kevlar_io_wmi_po_") as tmp:
            cp, summary = self.run_kevlar(Path(tmp), sys_bytes)
            self.assertEqual(cp.returncode, 0, cp.stdout + "\n" + cp.stderr)
            self.assertEqual(summary.get("driver_entry_status"), "0x0", f"summary={summary}")
            self.assertEqual(summary.get("seh_count", 0), 0, f"summary={summary}")
            self.assertEqual(summary.get("unimplemented_stubs", []), [], f"summary={summary}")

    def test_ktm_lifecycle_and_transacted_keys(self) -> None:
        imports = [
            "NtCreateTransactionManager",
            "NtRecoverTransactionManager",
            "NtQueryInformationTransactionManager",
            "NtCreateResourceManager",
            "NtRecoverResourceManager",
            "NtCreateTransaction",
            "TmIsTransactionActive",
            "TmGetTransactionId",
            "NtQueryInformationTransaction",
            "NtCreateEnlistment",
            "TmReferenceEnlistmentKey",
            "NtCommitTransaction",
            "ZwCreateKeyTransacted",
            "ZwOpenKeyTransacted",
            "ZwOpenKeyTransactedEx",
            "ZwClose",
        ]
        data = bytearray(0x1000)
        # +0x000..0x020: TmH, RmH, TxH, EnH
        # +0x030: ReturnLen (4B)
        # +0x040: InfoBuf (0x40B)
        # +0x090: TxId GUID (16B)
        # +0x0B0: EnKeyOut (8B)
        # +0x0C0: KeyPath UNICODE_STRING + OBJECT_ATTRIBUTES
        drv_base = 0xFFFFF80100000000
        key_path = r"\Registry\Machine\SOFTWARE\KtmTestKey"
        kp_bytes = key_path.encode("utf-16le")
        data[0x120 : 0x120 + len(kp_bytes)] = kp_bytes
        struct.pack_into("<HH4xQ", data, 0x0C0, len(kp_bytes), len(kp_bytes) + 2, drv_base + 0x3120)
        # OBJECT_ATTRIBUTES (0x30B): Length, RootDir, ObjectName, Attributes
        struct.pack_into("<I4xQQI", data, 0x0D8, 0x30, 0, drv_base + 0x30C0, 0x40)
        # +0x180: KeyH1, +0x188: KeyH2, +0x190: KeyH3, +0x198: Disp (4B)

        def code(a: Asm64, iat: dict[str, int]) -> int:
            _prolog(a, 0x60)

            # 1. Create + Recover + Query TM
            a.lea_reg_rva(RCX, 0x3000)
            a.mov_reg_imm64(RDX, 0x1F0001)
            a.xor_reg_reg(R8)
            a.xor_reg_reg(R9)
            _mov_rsp_off_imm64_via_rax(a, 0x20, 0)
            _mov_rsp_off_imm64_via_rax(a, 0x28, 0)
            a.call_iat(iat["NtCreateTransactionManager"])
            a.fail_if_nonzero_eax(1, "epilog")
            a.mov_rax_rva64(0x3000)
            a.mov_reg_reg(R12, RAX)  # TmH
            a.mov_reg_reg(RCX, R12)
            a.call_iat(iat["NtRecoverTransactionManager"])
            a.fail_if_nonzero_eax(2, "epilog")
            a.mov_reg_reg(RCX, R12)
            a.xor_reg_reg(RDX)
            a.lea_reg_rva(R8, 0x3040)
            a.mov_reg_imm64(R9, 0x40)
            a.lea_reg_rva(RAX, 0x3030)
            a.mov_rsp_off_reg(0x20, RAX)
            a.call_iat(iat["NtQueryInformationTransactionManager"])
            a.fail_if_nonzero_eax(3, "epilog")

            # 2. Create + Recover RM
            a.lea_reg_rva(RCX, 0x3008)
            a.mov_reg_imm64(RDX, 0x1F0001)
            a.mov_reg_reg(R8, R12)
            a.xor_reg_reg(R9)
            _mov_rsp_off_imm64_via_rax(a, 0x20, 0)
            _mov_rsp_off_imm64_via_rax(a, 0x28, 0)
            _mov_rsp_off_imm64_via_rax(a, 0x30, 0)
            a.call_iat(iat["NtCreateResourceManager"])
            a.fail_if_nonzero_eax(4, "epilog")
            a.mov_rax_rva64(0x3008)
            a.mov_reg_reg(R13, RAX)  # RmH
            a.mov_reg_reg(RCX, R13)
            a.call_iat(iat["NtRecoverResourceManager"])
            a.fail_if_nonzero_eax(5, "epilog")

            # 3. Create Transaction -> Active==TRUE -> GetTransactionId -> QueryInfo
            a.lea_reg_rva(RCX, 0x3010)
            a.mov_reg_imm64(RDX, 0x1F0001)
            a.xor_reg_reg(R8)
            a.xor_reg_reg(R9)
            a.mov_rsp_off_reg(0x20, R12)
            for off in (0x28, 0x30, 0x38, 0x40, 0x48):
                _mov_rsp_off_imm64_via_rax(a, off, 0)
            a.call_iat(iat["NtCreateTransaction"])
            a.fail_if_nonzero_eax(6, "epilog")
            a.mov_rax_rva64(0x3010)
            a.mov_reg_reg(R14, RAX)  # TxH

            a.mov_reg_reg(RCX, R14)
            a.call_iat(iat["TmIsTransactionActive"])
            a.test_al_al()
            a.jnz("_tx_act_ok")
            a.mov_reg_imm64(RAX, 0xC0000D07)
            a.jmp_label("epilog")
            a.label("_tx_act_ok")

            a.mov_reg_reg(RCX, R14)
            a.lea_reg_rva(RDX, 0x3090)
            a.call_iat(iat["TmGetTransactionId"])
            a.mov_rax_rva64(0x3090)
            a.fail_if_zero(8, "epilog")

            a.mov_reg_reg(RCX, R14)
            a.xor_reg_reg(RDX)
            a.lea_reg_rva(R8, 0x3040)
            a.mov_reg_imm64(R9, 0x40)
            a.lea_reg_rva(RAX, 0x3030)
            a.mov_rsp_off_reg(0x20, RAX)
            a.call_iat(iat["NtQueryInformationTransaction"])
            a.fail_if_nonzero_eax(9, "epilog")

            # 4. Create Enlistment -> TmReferenceEnlistmentKey == 0xCAFEBABE
            a.lea_reg_rva(RCX, 0x3018)
            a.mov_reg_imm64(RDX, 0x1F0001)
            a.mov_reg_reg(R8, R13)
            a.mov_reg_reg(R9, R14)
            _mov_rsp_off_imm64_via_rax(a, 0x20, 0)
            _mov_rsp_off_imm64_via_rax(a, 0x28, 0)
            _mov_rsp_off_imm64_via_rax(a, 0x30, 0x1F)
            _mov_rsp_off_imm64_via_rax(a, 0x38, 0xCAFEBABE)
            a.call_iat(iat["NtCreateEnlistment"])
            a.fail_if_nonzero_eax(10, "epilog")
            a.mov_rax_rva64(0x3018)
            a.mov_reg_reg(RCX, RAX)
            a.lea_reg_rva(RDX, 0x30B0)
            a.call_iat(iat["TmReferenceEnlistmentKey"])
            a.fail_if_nonzero_eax(11, "epilog")
            a.mov_rax_rva64(0x30B0)
            _fail_if_ne_imm32(a, 0xCAFEBABE, 12)

            # 5. Commit Transaction -> Active==FALSE
            a.mov_reg_reg(RCX, R14)
            a.mov_reg_imm64(RDX, 1)
            a.call_iat(iat["NtCommitTransaction"])
            a.fail_if_nonzero_eax(13, "epilog")
            a.mov_reg_reg(RCX, R14)
            a.call_iat(iat["TmIsTransactionActive"])
            a.test_al_al()
            a.jz("_tx_done_ok")
            a.mov_reg_imm64(RAX, 0xC0000D0E)
            a.jmp_label("epilog")
            a.label("_tx_done_ok")

            # 6. Transacted registry key roundtrip in VReg
            a.lea_reg_rva(RCX, 0x3180)
            a.mov_reg_imm64(RDX, 0x2001F)  # KEY_ALL_ACCESS
            a.lea_reg_rva(R8, 0x30D8)
            a.xor_reg_reg(R9)
            _mov_rsp_off_imm64_via_rax(a, 0x20, 0)
            _mov_rsp_off_imm64_via_rax(a, 0x28, 0)
            a.mov_rsp_off_reg(0x30, R14)
            a.lea_reg_rva(RAX, 0x3198)
            a.mov_rsp_off_reg(0x38, RAX)
            a.call_iat(iat["ZwCreateKeyTransacted"])
            a.fail_if_nonzero_eax(15, "epilog")
            a.mov_rax_rva64(0x3180)
            a.mov_reg_reg(RCX, RAX)
            a.call_iat(iat["ZwClose"])

            a.lea_reg_rva(RCX, 0x3188)
            a.mov_reg_imm64(RDX, 0x20019)  # KEY_READ
            a.lea_reg_rva(R8, 0x30D8)
            a.mov_reg_reg(R9, R14)
            a.call_iat(iat["ZwOpenKeyTransacted"])
            a.fail_if_nonzero_eax(16, "epilog")
            a.mov_rax_rva64(0x3188)
            a.mov_reg_reg(RCX, RAX)
            a.call_iat(iat["ZwClose"])

            a.lea_reg_rva(RCX, 0x3190)
            a.mov_reg_imm64(RDX, 0x20019)
            a.lea_reg_rva(R8, 0x30D8)
            a.xor_reg_reg(R9)
            a.mov_rsp_off_reg(0x20, R14)
            a.call_iat(iat["ZwOpenKeyTransactedEx"])
            a.fail_if_nonzero_eax(17, "epilog")
            a.mov_rax_rva64(0x3190)
            a.mov_reg_reg(RCX, RAX)
            a.call_iat(iat["ZwClose"])

            a.xor_reg_reg(RAX)
            _epilog(a, "epilog", 0x60)
            return 0x1000

        sys_bytes = build_synthetic_sys(imports, code, bytes(data))
        with tempfile.TemporaryDirectory(prefix="kevlar_ktm_") as tmp:
            cp, summary = self.run_kevlar(Path(tmp), sys_bytes)
            self.assertEqual(cp.returncode, 0, cp.stdout + "\n" + cp.stderr)
            self.assertEqual(summary.get("driver_entry_status"), "0x0", f"summary={summary}")
            self.assertEqual(summary.get("seh_count", 0), 0, f"summary={summary}")
            self.assertEqual(summary.get("unimplemented_stubs", []), [], f"summary={summary}")


if __name__ == "__main__":
    unittest.main()
