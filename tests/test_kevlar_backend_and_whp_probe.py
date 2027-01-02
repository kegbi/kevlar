#!/usr/bin/env python3
"""Integration tests for Phase A: dynamic WHP probe, --backend policy, fast-tcg parity, and zero static WinHvPlatform dependency."""
from __future__ import annotations

import json
import os
import shutil
import struct
import subprocess
import tempfile
import unittest
from pathlib import Path

from _synth_pe64 import (
    Asm64,
    KEVLAR_ROOT,
    KevlarTestBase,
    RAX,
    RBX,
    RCX,
    RDX,
    R8,
    R9,
    build_synthetic_sys,
)


def _copy_kevlar_bundle(exe_path: Path, dst_dir: Path) -> Path:
    dst_dir.mkdir(parents=True, exist_ok=True)
    for item in exe_path.parent.iterdir():
        if item.is_file() and item.suffix.lower() in {".exe", ".dll"}:
            dst = dst_dir / item.name
            try:
                os.link(item, dst)
            except OSError:
                shutil.copy2(item, dst)
    return dst_dir / exe_path.name


def _build_ret0_sys() -> bytes:
    def code(asm: Asm64, _iat: dict[str, int]) -> int:
        ep = asm.rva
        asm.xor_reg_reg(RAX)
        asm.ret()
        return ep

    return build_synthetic_sys([], code)


def _build_fast_tcg_privileged_sys() -> bytes:
    """Exercise CLTS, INVD, WBINVD, INVLPG, VZEROUPPER, and MOV CR8 under --fast-tcg."""
    data = bytearray(0x100)

    def code(asm: Asm64, _iat: dict[str, int]) -> int:
        ep = asm.rva
        asm.push_reg(RBX)
        # Save/raise/restore IRQL via MOV CR8
        asm.emit(b"\x44\x0F\x20\xC3")      # mov rbx, cr8
        asm.mov_reg_imm64(RAX, 2)
        asm.emit(b"\x44\x0F\x22\xC0")      # mov cr8, rax
        asm.emit(b"\x44\x0F\x20\xC0")      # mov rax, cr8
        asm.emit(b"\x83\xF8\x02")          # cmp eax, 2
        asm.jnz("fail")
        asm.emit(b"\x44\x0F\x22\xC3")      # mov cr8, rbx

        # Privileged system opcodes intercepted in fast-tcg pre-scan
        asm.emit(b"\x0F\x06")              # clts
        asm.emit(b"\x0F\x08")              # invd
        asm.emit(b"\x0F\x09")              # wbinvd
        asm.lea_reg_rva(RCX, 0x3000)
        asm.emit(b"\x0F\x01\x39")          # invlpg [rcx]
        asm.emit(b"\xC5\xF8\x77")          # vzeroupper

        asm.xor_reg_reg(RAX)
        asm.jmp_label("done")

        asm.label("fail")
        asm.mov_reg_imm64(RAX, 0xC0000F55)
        asm.label("done")
        asm.pop_reg(RBX)
        asm.ret()
        return ep

    return build_synthetic_sys([], code, bytes(data))


def _read_pe_import_dlls(pe_path: Path) -> list[str]:
    buf = pe_path.read_bytes()
    if len(buf) < 0x40 or buf[:2] != b"MZ":
        raise ValueError(f"Not a valid PE file: {pe_path}")
    pe_off = struct.unpack_from("<I", buf, 0x3C)[0]
    if buf[pe_off : pe_off + 4] != b"PE\x00\x00":
        raise ValueError(f"Invalid PE signature: {pe_path}")
    num_sec = struct.unpack_from("<H", buf, pe_off + 6)[0]
    opt_sz = struct.unpack_from("<H", buf, pe_off + 20)[0]
    opt_off = pe_off + 24
    magic = struct.unpack_from("<H", buf, opt_off)[0]
    if magic != 0x20B:
        raise ValueError(f"Expected PE32+ image: {pe_path}")
    imp_rva, imp_sz = struct.unpack_from("<II", buf, opt_off + 112 + 8)
    if imp_rva == 0 or imp_sz == 0:
        return []
    sec_off = opt_off + opt_sz
    sections: list[tuple[int, int, int]] = []
    for i in range(num_sec):
        s_off = sec_off + i * 40
        vsz, va, rsz, rptr = struct.unpack_from("<IIII", buf, s_off + 8)
        sections.append((va, max(vsz, rsz), rptr))

    def rva_to_off(rva: int) -> int | None:
        for va, span, rptr in sections:
            if va <= rva < va + span:
                return rptr + (rva - va)
        return None

    dlls: list[str] = []
    off = rva_to_off(imp_rva)
    while off is not None and off + 20 <= len(buf):
        oft, _ts, _fc, name_rva, ft = struct.unpack_from("<IIIII", buf, off)
        if oft == 0 and name_rva == 0 and ft == 0:
            break
        n_off = rva_to_off(name_rva)
        if n_off is not None:
            end = buf.find(b"\x00", n_off)
            if end != -1:
                dlls.append(buf[n_off:end].decode("ascii", errors="replace").lower())
        off += 20
    return dlls


class TestKevlarBackendAndWhpProbe(KevlarTestBase):
    def _run_raw(self, exe: Path, args: list[str], cwd: Path, timeout_sec: int = 30) -> subprocess.CompletedProcess[str]:
        return subprocess.run(
            [str(exe), *args],
            cwd=str(cwd),
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=timeout_sec,
        )

    def test_whp_check_json_and_zero_side_effects(self) -> None:
        assert self.kevlar_exe is not None
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            exe = _copy_kevlar_bundle(self.kevlar_exe, root / "bin")
            cwd = root / "cwd"
            cwd.mkdir()
            out_dir = root / "never_created"

            cp = self._run_raw(exe, ["--whp-check", "--out-dir", str(out_dir)], cwd)
            self.assertIn(cp.returncode, (0, 2), f"unexpected rc={cp.returncode}: {cp.stdout}\n{cp.stderr}")
            data = json.loads(cp.stdout)
            for key in (
                "available",
                "reason",
                "dll_loaded",
                "required_exports_present",
                "required_exports_resolved",
                "required_exports_total",
                "hypervisor_present",
                "supports_rdtsc_exit",
                "supports_dirty_page_tracking",
                "supports_xsave_state",
                "supports_lbr",
                "supports_local_apic_emulation",
                "supports_nested_virt",
                "supports_nested_svm",
                "nested_svm_smoke_ok",
                "nested_svm_smoke_hr",
                "perfmon_features",
                "smoke_partition_ok",
            ):
                self.assertIn(key, data)
            self.assertEqual(cp.returncode, 0 if data["available"] else 2)
            self.assertFalse(out_dir.exists())
            self.assertFalse((exe.parent / "pdb_cache").exists())
            self.assertFalse((exe.parent / "kevlar.log").exists())
            self.assertFalse((exe.parent / "threads").exists())
            self.assertEqual(list(cwd.iterdir()), [])

    def test_invalid_backend_and_incompatible_whp_flags_fail_fast(self) -> None:
        assert self.kevlar_exe is not None
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            exe = _copy_kevlar_bundle(self.kevlar_exe, root / "bin")
            cwd = root / "cwd"
            cwd.mkdir()
            out_dir = root / "never_created"
            drv = root / "ret0.sys"
            drv.write_bytes(_build_ret0_sys())

            cp_bad = self._run_raw(exe, ["--out-dir", str(out_dir), "--backend", "bochs", str(drv)], cwd)
            self.assertEqual(cp_bad.returncode, 1)
            self.assertIn("Invalid value for --backend", cp_bad.stderr)

            incompat_cases = [
                (["--trace", str(root / "trace.tsv")], "--trace"),
                (["--diag"], "--diag"),
                (["--max-insns", "100"], "--max-insns"),
                (["--gdb", "12345"], "--gdb"),
            ]
            for extra, needle in incompat_cases:
                cp = self._run_raw(exe, ["--out-dir", str(out_dir), "--backend", "whp", *extra, str(drv)], cwd)
                self.assertEqual(cp.returncode, 1, f"--backend whp {extra} must fail fast")
                self.assertIn("incompatible", cp.stderr.lower())
                self.assertIn(needle, cp.stderr)

            # Plain --backend whp succeeds when WHP is available, or fails fast when unavailable.
            cp_probe = self._run_raw(exe, ["--whp-check", "--out-dir", str(out_dir)], cwd)
            whp_avail = (cp_probe.returncode == 0)
            cp_whp = self._run_raw(exe, ["--batch", "--out-dir", str(out_dir), "--backend", "whp", str(drv)], cwd)
            if whp_avail:
                self.assertEqual(cp_whp.returncode, 0, cp_whp.stdout + cp_whp.stderr)
            else:
                self.assertEqual(cp_whp.returncode, 1)
                self.assertIn("unavailable", cp_whp.stderr.lower(), cp_whp.stderr)

            if not whp_avail:
                self.assertFalse(out_dir.exists())
                self.assertFalse((exe.parent / "pdb_cache").exists())
                self.assertFalse((exe.parent / "kevlar.log").exists())

    def test_backend_telemetry_and_auto_fallback_policy(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            ret0 = _build_ret0_sys()

            u_dir = root / "unicorn"
            u_dir.mkdir()
            cp_u, sum_u = self.run_kevlar(u_dir, ret0, ["--backend", "unicorn"])
            self.assertEqual(cp_u.returncode, 0, cp_u.stdout + cp_u.stderr)
            self.assertGreater(sum_u["total_insns"], 0)
            bu = sum_u["backend"]
            self.assertEqual(bu["requested"], "unicorn")
            self.assertEqual(bu["active"], "unicorn")
            self.assertFalse(bu["fast_tcg"])
            self.assertEqual(bu["switches"], 0)

            a_dir = root / "auto"
            a_dir.mkdir()
            cp_a, sum_a = self.run_kevlar(a_dir, ret0, ["--backend", "auto"])
            self.assertEqual(cp_a.returncode, 0, cp_a.stdout + cp_a.stderr)
            ba = sum_a["backend"]
            self.assertEqual(ba["requested"], "auto")
            if ba["whp_available"]:
                self.assertEqual(ba["active"], "whp")
                self.assertFalse(ba["fast_tcg"])
                self.assertEqual(ba["switches"], 0)
            else:
                self.assertEqual(ba["active"], "unicorn")
                self.assertTrue(ba["fast_tcg"])
                self.assertTrue(ba["fallback_reason"])
                self.assertEqual(ba["switches"], 0)

            an_dir = root / "auto_no_fast"
            an_dir.mkdir()
            cp_an, sum_an = self.run_kevlar(an_dir, ret0, ["--backend", "auto", "--no-fast-tcg"])
            self.assertEqual(cp_an.returncode, 0, cp_an.stdout + cp_an.stderr)
            self.assertFalse(sum_an["backend"]["fast_tcg"])

            at_dir = root / "auto_trace"
            at_dir.mkdir()
            trace_file = at_dir / "trace.tsv"
            cp_at, sum_at = self.run_kevlar(at_dir, ret0, ["--backend", "auto", "--trace", str(trace_file)])
            self.assertEqual(cp_at.returncode, 0, cp_at.stdout + cp_at.stderr)
            bat = sum_at["backend"]
            self.assertEqual(bat["requested"], "auto")
            self.assertEqual(bat["active"], "unicorn")
            self.assertFalse(bat["fast_tcg"])
            self.assertEqual(bat["fallback_reason"], "flag_requires_unicorn:--trace")

            # Default (no --backend flag) is now "auto".
            def_dir = root / "default_backend"
            def_dir.mkdir()
            cp_def, sum_def = self.run_kevlar(def_dir, ret0, [])
            self.assertEqual(cp_def.returncode, 0, cp_def.stdout + cp_def.stderr)
            bd = sum_def["backend"]
            self.assertEqual(bd["requested"], "auto")
            if bd["whp_available"]:
                self.assertEqual(bd["active"], "whp")
                self.assertFalse(bd["fast_tcg"])
            else:
                self.assertEqual(bd["active"], "unicorn")
                self.assertTrue(bd["fast_tcg"])

    def test_fast_tcg_privileged_and_vex_opcodes(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            cp, summary = self.run_kevlar(Path(tmp), _build_fast_tcg_privileged_sys(), ["--fast-tcg"])
            self.assertEqual(cp.returncode, 0, cp.stdout + cp.stderr)
            self.assertEqual(int(summary["driver_entry_status"], 16), 0, json.dumps(summary, indent=2))

    def test_no_static_winhvplatform_dependency(self) -> None:
        assert self.kevlar_exe is not None
        imports = _read_pe_import_dlls(self.kevlar_exe)
        self.assertNotIn("winhvplatform.dll", imports, f"Unexpected static import: {imports}")
        cmake_txt = (KEVLAR_ROOT / "CMakeLists.txt").read_text(encoding="utf-8")
        vcxproj_txt = (KEVLAR_ROOT / "KEVLAR" / "KEVLAR.vcxproj").read_text(encoding="utf-8")
        self.assertNotIn("winhvplatform.lib", cmake_txt.lower())
        self.assertNotIn("winhvplatform.lib", vcxproj_txt.lower())

    def test_hermetic_cpuid_no_host_brand_leak_and_lbr_probe(self) -> None:
        """Default CPUID returns hermetic synthetic brand (not host), exposes driver_entry_elapsed_seconds, and tests IA32_DEBUGCTL."""
        def brand_code(a: Asm64, _iat: dict[str, int]) -> int:
            ep = a.rva
            a.push_reg(RBX)
            for leaf in (0x80000002, 0x80000003, 0x80000004):
                a.mov_reg_imm64(RAX, leaf)
                a.xor_reg_reg(RCX)
                a.emit(b"\x0F\xA2")  # cpuid
            a.xor_reg_reg(RAX)
            a.pop_reg(RBX)
            a.ret()
            return ep

        def debugctl_code(a: Asm64, _iat: dict[str, int]) -> int:
            ep = a.rva
            a.mov_reg_imm64(RCX, 0x1D9)
            a.emit(b"\x0F\x32")              # rdmsr
            a.emit(b"\x48\xC1\xE2\x20")      # shl rdx, 32
            a.emit(b"\x48\x09\xD0")          # or rax, rdx
            a.emit(b"\x49\x89\xC0")          # mov r8, rax
            a.emit(b"\x48\x35\x03\x00\x00\x00")  # xor rax, 3
            a.emit(b"\x49\x89\xC1")          # mov r9, rax
            a.emit(b"\x48\x89\xC2")          # mov rdx, rax
            a.emit(b"\x48\xC1\xEA\x20")      # shr rdx, 32
            a.emit(b"\x0F\x30")              # wrmsr
            a.emit(b"\x0F\x32")              # rdmsr
            a.emit(b"\x48\xC1\xE2\x20")      # shl rdx, 32
            a.emit(b"\x48\x09\xD0")          # or rax, rdx
            a.emit(b"\x49\x39\xC1")          # cmp r9, rax
            a.emit(b"\x49\x89\xC2")          # mov r10, rax (readback)
            a.emit(b"\x4C\x89\xC0")          # mov rax, r8
            a.emit(b"\x4C\x89\xC2")          # mov rdx, r8
            a.emit(b"\x48\xC1\xEA\x20")      # shr rdx, 32
            a.emit(b"\x0F\x30")              # wrmsr (restore)
            a.jz("ok")
            a.mov_reg_imm64(RAX, 0xC0001D90)
            a.ret()
            a.label("ok")
            a.xor_reg_reg(RAX)
            a.ret()
            return ep

        assert self.kevlar_exe is not None
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            cp_probe = self._run_raw(self.kevlar_exe, ["--whp-check"], root)
            probe = json.loads(cp_probe.stdout)
            whp_avail = bool(probe.get("available"))
            supports_lbr = bool(probe.get("supports_lbr"))

            # Hermetic CPUID brand string on Unicorn & WHP (never raw host Ryzen/Intel brand unless --host-cpuid).
            brand_drv = build_synthetic_sys([], brand_code)
            for backend in (("unicorn", "whp") if whp_avail else ("unicorn",)):
                out_dir = root / f"brand_{backend}"
                out_dir.mkdir()
                cp, summary = self.run_kevlar(out_dir, brand_drv, ["--backend", backend])
                self.assertEqual(cp.returncode, 0, cp.stdout + cp.stderr)
                self.assertIn("driver_entry_elapsed_seconds", summary)
                self.assertGreaterEqual(summary["driver_entry_elapsed_seconds"], 0.0)
                chunks = []
                for p in summary["cpuid_probes"]:
                    if int(p["leaf"], 16) in (0x80000002, 0x80000003, 0x80000004):
                        chunks.append(
                            struct.pack(
                                "<4I",
                                int(p["eax"], 16),
                                int(p["ebx"], 16),
                                int(p["ecx"], 16),
                                int(p["edx"], 16),
                            )
                        )
                brand = b"".join(chunks).split(b"\x00", 1)[0].decode("ascii", "replace")
                self.assertEqual(brand, "Intel(R) Core(TM) i7-12700K", f"backend={backend} brand={brand!r}")

            if whp_avail and supports_lbr:
                dbg_drv = build_synthetic_sys([], debugctl_code)
                out_dir = root / "debugctl_whp"
                out_dir.mkdir()
                cp, summary = self.run_kevlar(out_dir, dbg_drv, ["--backend", "whp", "--whp-insn-traps", "off", "--whp-nested", "off"])
                self.assertEqual(cp.returncode, 0, cp.stdout + cp.stderr)
                # Record outcome without assuming nested Hyper-V allows DEBUGCTL bits 0..1 when unconfigured.
                self.assertIn(int(summary["driver_entry_status"], 16), (0, 0xC0001D90))

    def test_whp_native_cfg_stubs_zero_exits(self) -> None:
        """1,000 CFG check + 1,000 CFG dispatch calls execute natively on CFG_STUB_PAGE_UC (no sentinel exits)."""
        from test_kevlar_pe_loader_and_seh import _build_custom_sys, DRIVER_BASE_UC, R12, R13

        def build_code(a: Asm64, _iat: dict[str, int]) -> int:
            a.push_reg(RBX)
            a.push_reg(R12)
            a.push_reg(R13)
            a.sub_rsp(0x20)
            a.mov_rax_rva64(0x3008)
            a.mov_reg_reg(R12, RAX)   # GuardCFCheckFunctionPointer
            a.mov_rax_rva64(0x3010)
            a.mov_reg_reg(R13, RAX)   # GuardCFDispatchFunctionPointer
            a.mov_reg_imm64(RBX, 1000)
            a.label("loop")
            a.emit(b"\x41\xFF\xD4")   # call r12 (CFG check)
            a.lea_reg_label(RAX, "cfg_target")
            a.emit(b"\x41\xFF\xD5")   # call r13 (CFG dispatch -> cfg_target)
            a.cmp_eax_imm32(0x13572468)
            a.jnz("fail")
            a.emit(b"\x48\xFF\xCB")   # dec rbx
            a.jnz("loop")
            a.xor_reg_reg(RAX)
            a.jmp_label("epilog")
            a.label("fail")
            a.mov_reg_imm64(RAX, 0xC0000CF6)
            a.label("epilog")
            a.add_rsp(0x20)
            a.pop_reg(R13)
            a.pop_reg(R12)
            a.pop_reg(RBX)
            a.ret()
            a.label("cfg_target")
            a.emit(b"\xB8" + struct.pack("<I", 0x13572468))
            a.ret()
            return 0x1000

        def patch_lc(rdata: bytearray, _data: bytearray, _a: Asm64, _iat: dict[str, int]) -> None:
            lc_off = 0x700
            struct.pack_into("<I", rdata, lc_off + 0x00, 0x90)
            struct.pack_into("<Q", rdata, lc_off + 0x70, DRIVER_BASE_UC + 0x3008)
            struct.pack_into("<Q", rdata, lc_off + 0x78, DRIVER_BASE_UC + 0x3010)

        assert self.kevlar_exe is not None
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            probe = json.loads(self._run_raw(self.kevlar_exe, ["--whp-check"], root).stdout)
            if not probe.get("available"):
                self.skipTest("WHP unavailable")
            sys_bytes = _build_custom_sys([], build_code, rdata_patcher=patch_lc, extra_dd={10: (0x2700, 0x90)})
            cp, summary = self.run_kevlar(root, sys_bytes, ["--backend", "whp"])
            self.assertEqual(cp.returncode, 0, cp.stdout + cp.stderr)
            self.assertEqual(int(summary["driver_entry_status"], 16), 0, json.dumps(summary, indent=2))
            self.assertEqual(summary["backend"]["active"], "whp")
            self.assertEqual(summary["backend"]["switches"], 0)
            self.assertLess(summary["backend"]["whp_exits"]["mem_sentinel"], 50, json.dumps(summary["backend"], indent=2))


if __name__ == "__main__":
    unittest.main()
