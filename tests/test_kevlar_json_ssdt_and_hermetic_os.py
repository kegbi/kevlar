#!/usr/bin/env python3
"""Regression tests for RFC-8259 MiniJson, hermetic OS version APIs, and x64 shifted SSDT decoding."""
from __future__ import annotations

import json
import struct
import subprocess
import tempfile
import unittest
from pathlib import Path

from _synth_pe64 import (
    Asm64,
    KEVLAR_ROOT,
    KevlarTestBase,
    R8,
    R9,
    R12,
    R13,
    R14,
    RAX,
    RBX,
    RCX,
    RDX,
    build_synthetic_sys,
)

KUSD_BASE = 0xFFFFF78000000000
VER_INFO_W_SIZE = 276
VER_INFO_EX_W_SIZE = 284


def _decode_x64_ssdt_entry(table_rva: int, raw_entry: int, module_size: int) -> tuple[int, int] | None:
    """Reference model matching DecodeX64SsdtEntry in unicorn_hooks.cpp."""
    rel = (raw_entry & 0xFFFFFFFF)
    if rel & 0x80000000:
        rel -= 0x100000000
    target = table_rva + (rel >> 4)
    if target <= 0 or target >= module_size:
        return None
    return target, (raw_entry & 0x0F)


def _build_ret0_sys() -> bytes:
    def code(asm: Asm64, _iat: dict[str, int]) -> int:
        ep = asm.rva
        asm.xor_reg_reg(RAX)
        asm.ret()
        return ep

    return build_synthetic_sys([], code)


def _build_os_version_probe_sys(exp_major: int, exp_minor: int, exp_build: int, exp_product: int, exp_suite: int) -> bytes:
    """Verify KUSD, NtBuildNumber, RtlGetVersion (INFOW & INFOEXW), and PsGetVersion agree."""
    imports = ["RtlGetVersion", "PsGetVersion", "NtBuildNumber"]
    data = bytearray(0x400)
    # 0x3000: RTL_OSVERSIONINFOW (276 B)
    # 0x3140: RTL_OSVERSIONINFOEXW (284 B)
    # 0x3280: major, minor, build (ULONG x3), csd UNICODE_STRING (16 B at 0x3290)
    # 0x32A0: invalid-size RTL_OSVERSIONINFOW (size = 8)

    def code(asm: Asm64, iat: dict[str, int]) -> int:
        ep = asm.label("entry")
        asm.push_reg(RBX)
        asm.push_reg(R12)
        asm.push_reg(R13)
        asm.push_reg(R14)
        asm.sub_rsp(0x38)

        # 1) KUSER_SHARED_DATA checks (+0x260 Build, +0x264 ProductType, +0x268 Valid, +0x26A Arch, +0x26C Major, +0x270 Minor)
        asm.mov_reg_imm64(RBX, KUSD_BASE)
        asm.emit(b"\x8B\x83\x60\x02\x00\x00")  # mov eax, [rbx+0x260]
        asm.cmp_eax_imm32(exp_build)
        asm.jnz("fail_1")
        asm.emit(b"\x8B\x83\x6C\x02\x00\x00")  # mov eax, [rbx+0x26C]
        asm.cmp_eax_imm32(exp_major)
        asm.jnz("fail_2")
        asm.emit(b"\x8B\x83\x70\x02\x00\x00")  # mov eax, [rbx+0x270]
        asm.cmp_eax_imm32(exp_minor)
        asm.jnz("fail_3")
        asm.emit(b"\x8B\x83\x64\x02\x00\x00")  # mov eax, [rbx+0x264]
        asm.cmp_eax_imm32(exp_product)
        asm.jnz("fail_4")
        asm.emit(b"\x0F\xB6\x83\x68\x02\x00\x00")  # movzx eax, byte ptr [rbx+0x268]
        asm.cmp_eax_imm32(1)
        asm.jnz("fail_5")
        asm.emit(b"\x0F\xB7\x83\x6A\x02\x00\x00")  # movzx eax, word ptr [rbx+0x26A]
        asm.cmp_eax_imm32(9)
        asm.jnz("fail_6")
        asm.emit(b"\x8B\x83\xD0\x02\x00\x00")  # mov eax, [rbx+0x2D0] (SuiteMask)
        asm.cmp_eax_imm32(exp_suite)
        asm.jnz("fail_7")

        # 2) NtBuildNumber data import == 0xF0000000 | exp_build
        asm.mov_rax_rva64(iat["NtBuildNumber"])
        asm.test_rax_rax()
        asm.jz("fail_8")
        asm.emit(b"\x8B\x00")  # mov eax, [rax]
        asm.cmp_eax_imm32(0xF0000000 | exp_build)
        asm.jnz("fail_9")

        # 3) RtlGetVersion with invalid small size must return STATUS_INVALID_PARAMETER (0xC000000D)
        asm.lea_reg_rva(RCX, 0x32A0)
        asm.emit(b"\xC7\x01\x08\x00\x00\x00")  # dwOSVersionInfoSize = 8
        asm.call_iat(iat["RtlGetVersion"])
        asm.cmp_eax_imm32(0xC000000D)
        asm.jnz("fail_10")

        # 4) RtlGetVersion (RTL_OSVERSIONINFOW)
        asm.lea_reg_rva(R12, 0x3000)
        asm.emit(b"\x41\xC7\x04\x24" + struct.pack("<I", VER_INFO_W_SIZE))
        asm.mov_reg_reg(RCX, R12)
        asm.call_iat(iat["RtlGetVersion"])
        asm.test_rax_rax()
        asm.jnz("fail_11")
        asm.emit(b"\x41\x8B\x44\x24\x04")  # dwMajorVersion
        asm.cmp_eax_imm32(exp_major)
        asm.jnz("fail_12")
        asm.emit(b"\x41\x8B\x44\x24\x08")  # dwMinorVersion
        asm.cmp_eax_imm32(exp_minor)
        asm.jnz("fail_13")
        asm.emit(b"\x41\x8B\x44\x24\x0C")  # dwBuildNumber
        asm.cmp_eax_imm32(exp_build)
        asm.jnz("fail_14")
        asm.emit(b"\x41\x8B\x44\x24\x10")  # dwPlatformId (VER_PLATFORM_WIN32_NT=2)
        asm.cmp_eax_imm32(2)
        asm.jnz("fail_15")

        # 5) RtlGetVersion (RTL_OSVERSIONINFOEXW)
        asm.lea_reg_rva(R13, 0x3140)
        asm.emit(b"\x41\xC7\x45\x00" + struct.pack("<I", VER_INFO_EX_W_SIZE))
        asm.mov_reg_reg(RCX, R13)
        asm.call_iat(iat["RtlGetVersion"])
        asm.test_rax_rax()
        asm.jnz("fail_16")
        asm.emit(b"\x41\x8B\x45\x0C")  # dwBuildNumber
        asm.cmp_eax_imm32(exp_build)
        asm.jnz("fail_17")
        asm.emit(b"\x41\x0F\xB7\x85\x18\x01\x00\x00")  # wSuiteMask (+0x118)
        asm.cmp_eax_imm32(exp_suite)
        asm.jnz("fail_18")
        asm.emit(b"\x41\x0F\xB6\x85\x1A\x01\x00\x00")  # wProductType (+0x11A)
        asm.cmp_eax_imm32(exp_product)
        asm.jnz("fail_19")

        # 6) PsGetVersion(&maj, &min, &bld, &csd) must return FALSE (0) and agree
        asm.lea_reg_rva(R14, 0x3280)
        asm.mov_reg_reg(RCX, R14)
        asm.lea_reg_rva(RDX, 0x3284)
        asm.lea_reg_rva(R8, 0x3288)
        asm.lea_reg_rva(R9, 0x3290)
        asm.emit(b"\x66\x41\xC7\x41\x00\x20\x00")  # csd.Length = 0x20 (must be zeroed)
        asm.call_iat(iat["PsGetVersion"])
        asm.test_al_al()
        asm.jnz("fail_20")
        asm.emit(b"\x41\x8B\x06")  # major
        asm.cmp_eax_imm32(exp_major)
        asm.jnz("fail_21")
        asm.emit(b"\x41\x8B\x46\x04")  # minor
        asm.cmp_eax_imm32(exp_minor)
        asm.jnz("fail_22")
        asm.emit(b"\x41\x8B\x46\x08")  # build
        asm.cmp_eax_imm32(exp_build)
        asm.jnz("fail_23")
        asm.emit(b"\x41\x0F\xB7\x46\x10")  # csd.Length
        asm.cmp_eax_imm32(0)
        asm.jnz("fail_24")

        asm.xor_reg_reg(RAX)
        asm.jmp_label("epilog")

        for idx in range(1, 25):
            asm.label(f"fail_{idx}")
            asm.mov_reg_imm64(RAX, 0xE0000000 | idx)
            asm.jmp_label("epilog")

        asm.label("epilog")
        asm.add_rsp(0x38)
        asm.pop_reg(R14)
        asm.pop_reg(R13)
        asm.pop_reg(R12)
        asm.pop_reg(RBX)
        asm.ret()
        return ep

    return build_synthetic_sys(imports, code, bytes(data))


class TestKevlarJsonSsdtAndHermeticOs(KevlarTestBase):
    def _run_raw(self, args: list[str], cwd: Path) -> subprocess.CompletedProcess[str]:
        assert self.kevlar_exe is not None
        return subprocess.run(
            [str(self.kevlar_exe), *args],
            cwd=str(cwd),
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=30,
        )

    def test_rfc8259_escapes_surrogates_shadowing_and_malformed_rejection(self) -> None:
        ret0 = _build_ret0_sys()
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)

            # 1) Valid escapes, \uXXXX BMP, UTF-16 surrogate pair (U+1F600), and nested shadowing keys
            prof_ok = root / "prof_ok.json"
            prof_ok.write_text(
                '{\n'
                '  "cpu": {"name": "inner_shadow", "vendor": "AuthenticAMD"},\n'
                '  "meta": {"os_build": 19045, "name": "nested_shadow"},\n'
                '  "name": "q=\\" bs=\\\\ nl=\\n tab=\\t bmp=\\u0041 emo=\\uD83D\\uDE00",\n'
                '  "os": {"major": 10, "minor": 0, "build": 22631, "ubr": 4169}\n'
                '}\n',
                encoding="utf-8",
            )
            ok_dir = root / "ok_escapes"
            ok_dir.mkdir()
            cp, summary = self.run_kevlar(ok_dir, ret0, ["--profile", str(prof_ok)])
            self.assertEqual(cp.returncode, 0, cp.stdout + cp.stderr)
            self.assertEqual(summary["profile"]["name"], 'q=" bs=\\ nl=\n tab=\t bmp=A emo=\U0001f600')
            self.assertEqual(summary["profile"]["os_build"], 22631)
            self.assertEqual(summary["profile"]["os_ubr"], 4169)

            # 2) Reject malformed RFC-8259 profile JSON inputs
            drv = root / "ret0.sys"
            drv.write_bytes(ret0)
            deep_nested = ("[" * 65) + "0" + ("]" * 65)
            bad_payloads = {
                "trailing_comma": '{"name": "x",}',
                "line_comment": '// comment\n{"name": "x"}',
                "block_comment": '/* c */ {"name": "x"}',
                "leading_plus": '{"os_build": +10}',
                "leading_zero": '{"os_build": 01}',
                "bad_literal": '{"hypervisor_present": truefoo}',
                "unclosed_str": '{"name": "abc}',
                "lone_high_surrogate": '{"name": "\\uD800"}',
                "lone_low_surrogate": '{"name": "\\uDC00"}',
                "depth_gt_64": f'{{"x": {deep_nested}}}',
                "trailing_garbage": '{"name": "ok"} garbage',
                "single_quotes": "{'name': 'x'}",
                "unquoted_key": "{name: \"x\"}",
            }
            for tag, raw in bad_payloads.items():
                p = root / f"bad_{tag}.json"
                p.write_text(raw, encoding="utf-8")
                cp_bad = self._run_raw(["--offline", "--profile", str(p), str(drv)], root)
                self.assertNotEqual(cp_bad.returncode, 0, f"Profile {tag} should be rejected")
                self.assertIn("Failed to load profile JSON", cp_bad.stderr, f"Missing error for {tag}")

            # 3) Reject malformed --replay-ioctl JSON
            rep_bad = root / "bad_replay.json"
            rep_bad.write_text('{"ops": [{"op": "create",}]}', encoding="utf-8")
            rep_dir = root / "rep_bad_dir"
            rep_dir.mkdir()
            cp_rep, sum_rep = self.run_kevlar(rep_dir, ret0, ["--replay-ioctl", str(rep_bad)])
            self.assertNotEqual(cp_rep.returncode, 0)
            self.assertEqual(sum_rep["stop_reason"], "replay_failed")

    def test_hermetic_os_version_agreement_default_and_override(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)

            # Default hermetic version: 10.0.26100, NtProductWinNt (1), VER_SUITE_SINGLEUSERTS (0x0100)
            def_dir = root / "default_os"
            def_dir.mkdir()
            def_sys = _build_os_version_probe_sys(10, 0, 26100, 1, 0x0100)
            cp_def, sum_def = self.run_kevlar(def_dir, def_sys, [])
            self.assertEqual(cp_def.returncode, 0, cp_def.stdout + cp_def.stderr)
            self.assertEqual(int(sum_def["driver_entry_status"], 16), 0, json.dumps(sum_def, indent=2))
            self.assertEqual(sum_def["profile"]["os_build"], 26100)

            # Profile override: 10.0.22631, product_type=1, suite_mask=0x0100
            ovr_dir = root / "override_os"
            ovr_dir.mkdir()
            prof = ovr_dir / "win11_22h2.json"
            prof.write_text(
                json.dumps({"name": "win11_22631", "os": {"major": 10, "minor": 0, "build": 22631, "ubr": 3880}}),
                encoding="utf-8",
            )
            ovr_sys = _build_os_version_probe_sys(10, 0, 22631, 1, 0x0100)
            cp_ovr, sum_ovr = self.run_kevlar(ovr_dir, ovr_sys, ["--profile", str(prof)])
            self.assertEqual(cp_ovr.returncode, 0, cp_ovr.stdout + cp_ovr.stderr)
            self.assertEqual(int(sum_ovr["driver_entry_status"], 16), 0, json.dumps(sum_ovr, indent=2))
            self.assertEqual(sum_ovr["profile"]["os_build"], 22631)
            self.assertEqual(sum_ovr["profile"]["os_ubr"], 3880)

    def test_x64_ssdt_shifted_decode_and_static_guards(self) -> None:
        table_rva = 0x200000
        mod_size = 0x800000

        # Positive signed offset (+0x12340) with 5 stack args
        pos_raw = ((0x12340 << 4) | 5) & 0xFFFFFFFF
        pos_dec = _decode_x64_ssdt_entry(table_rva, pos_raw, mod_size)
        self.assertEqual(pos_dec, (table_rva + 0x12340, 5))

        # Negative signed offset (-0x24680) with 3 stack args
        neg_raw = ((-0x24680 << 4) | 3) & 0xFFFFFFFF
        neg_dec = _decode_x64_ssdt_entry(table_rva, neg_raw, mod_size)
        self.assertEqual(neg_dec, (table_rva - 0x24680, 3))

        # Out-of-bounds target rejected
        oob_raw = ((0x700000 << 4) | 0) & 0xFFFFFFFF
        self.assertIsNone(_decode_x64_ssdt_entry(table_rva, oob_raw, mod_size))
        underflow_raw = ((-0x300000 << 4) | 0) & 0xFFFFFFFF
        self.assertIsNone(_decode_x64_ssdt_entry(table_rva, underflow_raw, mod_size))

        hooks_src = (
            (KEVLAR_ROOT / "KEVLAR" / "core" / "exec" / "unicorn_hooks_sysmod.cpp").read_text(encoding="utf-8")
        )
        self.assertIn("DecodeX64SsdtEntry", hooks_src)
        self.assertIn("const int32_t* Tbl", hooks_src)
        self.assertNotIn("const uint32_t* Tbl", hooks_src)
        self.assertIn(">> 4", hooks_src)

        mapper_src = (KEVLAR_ROOT / "KEVLAR" / "core" / "exec" / "module_mapper_system.cpp").read_text(encoding="utf-8")
        self.assertNotIn("memcpy(KusdBlock, (void*)0x7FFE0000", mapper_src)
        rtl_src = (KEVLAR_ROOT / "KEVLAR" / "api" / "rtl" / "rtl_misc.cpp").read_text(encoding="utf-8")
        self.assertNotIn('__NtRoutine("RtlGetVersion"', rtl_src)
        static_src = (KEVLAR_ROOT / "KEVLAR" / "host" / "providers" / "static_export_provider.cpp").read_text(encoding="utf-8")
        self.assertNotIn("0x7FFE0000", static_src)
        kevlar_src = (KEVLAR_ROOT / "KEVLAR" / "host" / "main" / "kevlar.cpp").read_text(encoding="utf-8")
        self.assertIn("DriverBase = DRIVER_BASE_UC", kevlar_src)


if __name__ == "__main__":
    unittest.main()
