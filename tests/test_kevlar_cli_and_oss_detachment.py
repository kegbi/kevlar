#!/usr/bin/env python3
"""Regression tests for KEVLAR CLI validation, lifecycle exit codes, replay checks, and OSS detachment."""
from __future__ import annotations

import json
import os
import re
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
    R8,
    R9,
    R12,
    R13,
    R14,
    R15,
    RAX,
    RBX,
    RCX,
    RDX,
    RSP,
    build_synthetic_sys,
)

EXCLUDED_DIRS = {"vcpkg_installed", "build", "builds", "builds2", "x64", "Debug", "Release", "__pycache__", ".vs", "docs"}
SELF_NAME = Path(__file__).name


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


def _build_spin_sys() -> bytes:
    def code(asm: Asm64, _iat: dict[str, int]) -> int:
        ep = asm.rva
        asm.label("spin")
        asm.emit(b"\x90")  # nop
        asm.jmp_label("spin")
        return ep

    return build_synthetic_sys([], code)


def _build_fastfail_sys() -> bytes:
    def code(asm: Asm64, _iat: dict[str, int]) -> int:
        ep = asm.rva
        asm.mov_reg_imm64(RCX, 1)
        asm.emit(b"\xCD\x29")  # int 0x29 (__fastfail)
        asm.xor_reg_reg(RAX)
        asm.ret()
        return ep

    return build_synthetic_sys([], code)


def _build_ioctl_device_sys() -> bytes:
    imports = ["RtlInitUnicodeString", "IoCreateDevice", "IofCompleteRequest"]
    dev_name = "\\Device\\KevlarCliTest\x00".encode("utf-16le")
    data = bytearray(0x100)
    data[0 : len(dev_name)] = dev_name

    def code(asm: Asm64, iat: dict[str, int]) -> int:
        ep = asm.label("entry")
        asm.push_reg(R12)
        asm.sub_rsp(0x50)
        asm.mov_reg_reg(R12, RCX)  # DriverObject

        # RtlInitUnicodeString(&us, L"\\Device\\KevlarCliTest")
        asm.lea_reg_rva(RCX, 0x3080)
        asm.lea_reg_rva(RDX, 0x3000)
        asm.call_iat(iat["RtlInitUnicodeString"])

        # IoCreateDevice(DriverObject, 0, &us, FILE_DEVICE_UNKNOWN=0x22, 0, FALSE, &devOut)
        asm.mov_reg_reg(RCX, R12)
        asm.xor_reg_reg(RDX)
        asm.lea_reg_rva(R8, 0x3080)
        asm.mov_reg_imm64(R9, 0x22)
        asm.emit(b"\x48\xC7\x44\x24\x20\x00\x00\x00\x00")  # Characteristics = 0
        asm.emit(b"\xC6\x44\x24\x28\x00")                  # Exclusive = FALSE
        asm.lea_reg_rva(RAX, 0x30A0)
        asm.mov_rsp_off_reg(0x30, RAX)
        asm.call_iat(iat["IoCreateDevice"])
        asm.fail_if_nonzero_eax(1, "epilog")

        # DriverObject->MajorFunction[IRP_MJ_CREATE=0, CLOSE=2, DEVICE_CONTROL=0x0E] = dispatch
        asm.lea_reg_label(RAX, "dispatch")
        asm.emit(b"\x49\x89\x44\x24\x70")                  # [r12+0x70] = MajorFunction[0]
        asm.emit(b"\x49\x89\x84\x24\x80\x00\x00\x00")      # [r12+0x80] = MajorFunction[2]
        asm.emit(b"\x49\x89\x84\x24\xE0\x00\x00\x00")      # [r12+0xE0] = MajorFunction[14]
        asm.xor_reg_reg(RAX)

        asm.label("epilog")
        asm.add_rsp(0x50)
        asm.pop_reg(R12)
        asm.ret()

        # dispatch(DeviceObject, Irp)
        asm.label("dispatch")
        asm.sub_rsp(0x28)
        asm.mov_reg_reg(RCX, RDX)  # Irp
        asm.emit(b"\xC7\x41\x30\x00\x00\x00\x00")          # Irp->IoStatus.Status = 0
        asm.emit(b"\x48\xC7\x41\x38\x40\x00\x00\x00")      # Irp->IoStatus.Information = 64
        asm.xor_reg_reg(RDX)                                # IO_NO_INCREMENT
        asm.call_iat(iat["IofCompleteRequest"])
        asm.xor_reg_reg(RAX)
        asm.add_rsp(0x28)
        asm.ret()
        return ep

    return build_synthetic_sys(imports, code, bytes(data))


def _build_sysmod_reader_sys() -> bytes:
    """Walk DriverSection->InLoadOrderLinks and read 1 byte from other loaded modules."""

    def code(asm: Asm64, _iat: dict[str, int]) -> int:
        ep = asm.rva
        asm.push_reg(RBX)
        asm.push_reg(R12)
        asm.push_reg(R13)
        asm.push_reg(R14)
        asm.push_reg(R15)

        asm.emit(b"\x4C\x8B\x61\x28")                      # r12 = DriverObject->DriverSection
        asm.emit(b"\x4C\x8B\x69\x18")                      # r13 = DriverObject->DriverStart
        asm.mov_reg_reg(RBX, R12)                          # cur = DriverSection
        asm.mov_reg_imm64(R14, 16)                         # max steps
        asm.xor_reg_reg(R15)                               # reads done

        asm.label("loop")
        asm.emit(b"\x48\x8B\x1B")                          # rbx = cur->Flink
        asm.emit(b"\x48\x85\xDB")                          # test rbx, rbx
        asm.jz("done")
        asm.emit(b"\x49\x39\xDC")                          # cmp r12, rbx
        asm.jz("done")
        asm.emit(b"\x48\x8B\x43\x30")                      # rax = entry->DllBase
        asm.test_rax_rax()
        asm.jz("next")
        asm.cmp_rax_reg(R13)
        asm.jz("next")
        # Read 1 word from DllBase (triggers OnSysModRead for hal.dll/ci.dll/etc.)
        asm.emit(b"\x0F\xB7\x00")                          # movzx eax, word ptr [rax]
        asm.emit(b"\x49\xFF\xC7")                          # inc r15
        asm.label("next")
        asm.emit(b"\x49\xFF\xCE")                          # dec r14
        asm.jnz("loop")

        asm.label("done")
        asm.xor_reg_reg(RAX)
        asm.pop_reg(R15)
        asm.pop_reg(R14)
        asm.pop_reg(R13)
        asm.pop_reg(R12)
        asm.pop_reg(RBX)
        asm.ret()
        return ep

    return build_synthetic_sys([], code)


def _find_classifier_exe() -> Path | None:
    for cand in (
        KEVLAR_ROOT / "build" / "Release" / "zydis_vm_classifier.exe",
        KEVLAR_ROOT / "x64" / "Release" / "zydis_vm_classifier.exe",
    ):
        if cand.is_file():
            return cand
    return None


class TestKevlarCliAndOssDetachment(KevlarTestBase):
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

    def test_help_and_version_create_no_side_effects(self) -> None:
        assert self.kevlar_exe is not None
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            exe = _copy_kevlar_bundle(self.kevlar_exe, root / "bin")
            cwd = root / "cwd"
            cwd.mkdir()
            out_dir = root / "should_not_exist"

            for flag, needle in (("--help", "Usage:"), ("-h", "Usage:"), ("--version", "KEVLAR 1.0.0")):
                cp = self._run_raw(exe, [flag, "--out-dir", str(out_dir)], cwd)
                self.assertEqual(cp.returncode, 0, f"{flag} failed: {cp.stdout}\n{cp.stderr}")
                self.assertIn(needle, cp.stdout)
                self.assertFalse(out_dir.exists(), f"{flag} must not create --out-dir")
                self.assertFalse((exe.parent / "pdb_cache").exists(), f"{flag} must not create pdb_cache")
                self.assertFalse((exe.parent / "kevlar.log").exists(), f"{flag} must not create kevlar.log")
                self.assertFalse((exe.parent / "threads").exists(), f"{flag} must not create threads/")
                self.assertEqual(list(cwd.iterdir()), [], f"{flag} polluted cwd")

    def test_missing_args_invalid_numerics_and_removed_flags(self) -> None:
        assert self.kevlar_exe is not None
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            exe = _copy_kevlar_bundle(self.kevlar_exe, root / "bin")
            cwd = root / "cwd"
            cwd.mkdir()
            drv = root / "dummy.sys"
            drv.write_bytes(_build_ret0_sys())
            out_dir = root / "never_created"

            missing_opts = [
                "--cpus", "--out-dir", "--profile", "--timing-model", "--replay-ioctl",
                "--gdb", "--bb-ring", "--max-seconds", "--max-insns",
                "--watch-drv-writes", "--summary-json", "--pdb-cache",
            ]
            for opt in missing_opts:
                cp = self._run_raw(exe, [str(drv), opt], cwd)
                self.assertNotEqual(cp.returncode, 0, f"{opt} with missing arg must fail")
                self.assertIn(f"Missing argument for {opt}", cp.stderr)

            bad_numerics = [
                ("--cpus", "0"), ("--cpus", "65"), ("--cpus", "-1"), ("--cpus", "4abc"), ("--cpus", " 4"),
                ("--max-seconds", "86401"), ("--max-seconds", "-5"), ("--max-seconds", "10s"),
                ("--max-insns", "abc"), ("--max-insns", "-1"), ("--max-insns", "100x"),
                ("--bb-ring", "1000001"), ("--bb-ring", "-2"),
                ("--gdb", "0"), ("--gdb", "65536"), ("--gdb", "port"),
                ("--watch-drv-writes", "bad"), ("--watch-drv-writes", "0x2000:0x1000"),
                ("--watch-drv-writes", "0x1000:0x1000"), ("--watch-drv-writes", "0x1000:"),
            ]
            for opt, val in bad_numerics:
                cp = self._run_raw(exe, ["--out-dir", str(out_dir), str(drv), opt, val], cwd)
                self.assertNotEqual(cp.returncode, 0, f"{opt} {val!r} must fail")
                self.assertIn("Invalid", cp.stderr)

            removed_flags = ["--vgk-override", "--devirt", "--trace-eac-diag", "--watch-r12-status"]
            for opt in removed_flags:
                cp = self._run_raw(exe, ["--out-dir", str(out_dir), str(drv), opt], cwd)
                self.assertNotEqual(cp.returncode, 0, f"{opt} must be rejected")
                self.assertIn("Unknown option", cp.stderr)

            self.assertFalse(out_dir.exists(), "invalid CLI runs must not create --out-dir")
            self.assertFalse((exe.parent / "pdb_cache").exists(), "invalid CLI runs must not create pdb_cache")
            self.assertFalse((exe.parent / "kevlar.log").exists(), "invalid CLI runs must not create kevlar.log")

    def test_exit_codes_and_profile_order(self) -> None:
        assert self.kevlar_exe is not None
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)

            ok_dir = root / "ok"
            ok_dir.mkdir(parents=True, exist_ok=True)
            cp, summary = self.run_kevlar(ok_dir, _build_ret0_sys(), ["--batch"])
            self.assertEqual(cp.returncode, 0, cp.stdout + cp.stderr)
            self.assertEqual(summary["stop_reason"], "completed")

            insn_dir = root / "insn"
            insn_dir.mkdir(parents=True, exist_ok=True)
            cp_insn, sum_insn = self.run_kevlar(insn_dir, _build_spin_sys(), ["--max-insns", "200"])
            self.assertEqual(cp_insn.returncode, 0, cp_insn.stdout + cp_insn.stderr)
            self.assertEqual(sum_insn["stop_reason"], "max_insns")

            sec_dir = root / "sec"
            sec_dir.mkdir(parents=True, exist_ok=True)
            cp_sec, sum_sec = self.run_kevlar(sec_dir, _build_spin_sys(), ["--max-seconds", "1"])
            self.assertEqual(cp_sec.returncode, 0, cp_sec.stdout + cp_sec.stderr)
            self.assertEqual(sum_sec["stop_reason"], "max_seconds")

            ff_dir = root / "ff"
            ff_dir.mkdir(parents=True, exist_ok=True)
            cp_ff, sum_ff = self.run_kevlar(ff_dir, _build_fastfail_sys(), ["--batch"])
            self.assertNotEqual(cp_ff.returncode, 0)
            self.assertEqual(sum_ff["stop_reason"], "fastfail")

            drv = root / "ret0.sys"
            drv.write_bytes(_build_ret0_sys())

            cp_missing = self._run_raw(self.kevlar_exe, ["--offline", str(root / "no_such_driver.sys")], root)
            self.assertNotEqual(cp_missing.returncode, 0)

            cp_bad_prof = self._run_raw(self.kevlar_exe, ["--offline", "--profile", str(root / "missing_prof.json"), str(drv)], root)
            self.assertNotEqual(cp_bad_prof.returncode, 0)

            cp_bad_tm = self._run_raw(self.kevlar_exe, ["--offline", "--timing-model", str(root / "missing_tm.json"), str(drv)], root)
            self.assertNotEqual(cp_bad_tm.returncode, 0)

            cp_bad_rep = self._run_raw(self.kevlar_exe, ["--offline", "--replay-ioctl", str(root / "missing_rep.json"), str(drv)], root)
            self.assertNotEqual(cp_bad_rep.returncode, 0)

            # Verify --timing-model before --profile still matches profile name
            prof = root / "prof.json"
            prof.write_text(json.dumps({"name": "alpha_box", "cpu_vendor": "AuthenticAMD", "bios_vendor": "TestBIOS"}), encoding="utf-8")
            tm = root / "tm.json"
            tm.write_text(json.dumps({"profiles": [
                {"profile_name": "other_box", "cpuid_cycles_mean": 999.0},
                {"profile_name": "alpha_box", "cpuid_cycles_mean": 123.0},
            ]}), encoding="utf-8")
            order_dir = root / "order"
            order_dir.mkdir(parents=True, exist_ok=True)
            cp_ord, sum_ord = self.run_kevlar(
                order_dir,
                _build_ret0_sys(),
                ["--timing-model", str(tm), "--profile", str(prof)],
            )
            self.assertEqual(cp_ord.returncode, 0, cp_ord.stdout + cp_ord.stderr)
            self.assertEqual(sum_ord["timing_model"]["profile_name"], "alpha_box")
            self.assertAlmostEqual(sum_ord["timing_model"]["cpuid_cycles_mean"], 123.0, places=3)

    def test_replay_validation_and_xxtea_framed_schema(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            ioctl_sys = _build_ioctl_device_sys()

            invalid_scripts = {
                "seed_no_list": {"ops": [{"op": "seed_process_context"}]},
                "notify_no_cb": {"ops": [{"op": "fire_process_notify", "pid": 4920}]},
                "watch_missing": {"ops": [{"op": "watch_drv_writes"}]},
                "watch_bad_range": {"ops": [{"op": "watch_drv_writes", "rva_lo": "0x2000", "rva_hi": "0x1000"}]},
                "xxtea_partial": {"ops": [{"op": "ioctl", "ioctl": "0x222003", "out_len": 64, "in_place": True, "xxtea_bytes": 64}]},
                "xxtea_bad_bytes": {
                    "ops": [{
                        "op": "ioctl", "ioctl": "0x222003", "out_len": 64, "in_place": True,
                        "xxtea_bytes": 10, "xxtea_rounds": 6,
                        "xxtea_buf_xor": "0x1111111122222222", "xxtea_pid_xor": "0x33333333", "xxtea_key_word3": 42,
                    }]
                },
            }
            for name, payload in invalid_scripts.items():
                case_dir = root / name
                case_dir.mkdir()
                script = case_dir / "replay.json"
                script.write_text(json.dumps(payload), encoding="utf-8")
                cp, summary = self.run_kevlar(case_dir, ioctl_sys, ["--replay-ioctl", str(script)])
                self.assertNotEqual(cp.returncode, 0, f"{name} should fail")
                self.assertEqual(summary["stop_reason"], "replay_failed")

            # Removed ops should not crash
            rem_dir = root / "removed_ops"
            rem_dir.mkdir()
            rem_script = rem_dir / "replay.json"
            rem_script.write_text(json.dumps({"ops": [
                {"op": "watch_ioctl_buf_writes"},
                {"op": "trace_post_kd"},
                {"op": "trace_post_bcrypt_worker"},
            ]}), encoding="utf-8")
            cp_rem, _ = self.run_kevlar(rem_dir, ioctl_sys, ["--replay-ioctl", str(rem_script)])
            self.assertEqual(cp_rem.returncode, 0, cp_rem.stdout + cp_rem.stderr)

            # Valid explicit XXTEA IOCTL emits xxtea_framed and none of the removed keys
            ok_dir = root / "xxtea_ok"
            ok_dir.mkdir()
            ok_script = ok_dir / "replay.json"
            ok_script.write_text(json.dumps({"ops": [
                {"op": "create"},
                {
                    "op": "ioctl",
                    "ioctl": "0x222003",
                    "in_hex": "00" * 64,
                    "out_len": 64,
                    "in_place": True,
                    "xxtea_bytes": 64,
                    "xxtea_rounds": 6,
                    "xxtea_buf_xor": "0x0102030405060708",
                    "xxtea_pid_xor": "0x11223344",
                    "xxtea_key_word3": 99,
                },
                {"op": "close"},
            ]}), encoding="utf-8")
            cp_ok, sum_ok = self.run_kevlar(ok_dir, ioctl_sys, ["--replay-ioctl", str(ok_script)])
            self.assertEqual(cp_ok.returncode, 0, cp_ok.stdout + cp_ok.stderr)
            replays = sum_ok["ioctl_replay_results"]
            self.assertEqual(len(replays), 3)
            ioctl_rec = replays[1]
            self.assertTrue(ioctl_rec.get("xxtea_framed"))
            self.assertNotIn("xxtea_eac_init", ioctl_rec)
            self.assertNotIn("eac_status", ioctl_rec)
            self.assertNotIn("extra_vecs", ioctl_rec)

    def test_modreads_outdir_and_no_tpm_vreg_clean(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            mr_dir = root / "modreads_case"
            mr_dir.mkdir()
            cp, _ = self.run_kevlar(mr_dir, _build_sysmod_reader_sys(), ["--modreads"])
            self.assertEqual(cp.returncode, 0, cp.stdout + cp.stderr)
            self.assertTrue((mr_dir / "out" / "modreads.tsv").is_file(), "modreads.tsv must be created in --out-dir")
            self.assertFalse((mr_dir / "modreads.tsv").exists(), "modreads.tsv must not be written to CWD")

            nt_dir = root / "notpm_case"
            nt_dir.mkdir()
            prof = nt_dir / "phys.json"
            prof.write_text(json.dumps({"name": "phys_generic", "hypervisor_present": False}), encoding="utf-8")
            cp_nt, _ = self.run_kevlar(nt_dir, _build_ret0_sys(), ["--no-tpm", "--profile", str(prof)], driver_name="mytest.sys")
            self.assertEqual(cp_nt.returncode, 0, cp_nt.stdout + cp_nt.stderr)
            vreg_root = nt_dir / "out" / "mytest" / "vreg"
            vfs_root = nt_dir / "out" / "mytest" / "vfs"
            hits = [str(p) for p in vreg_root.rglob("*") if "easyanticheat" in p.name.lower()] if vreg_root.exists() else []
            self.assertEqual(hits, [], f"Unexpected EasyAntiCheat VReg entries: {hits}")
            self.assertFalse((vfs_root / "C" / "Windows" / "vgkbootstatus.dat").exists())
            sys_svc = vreg_root / "HKEY_LOCAL_MACHINE" / "SYSTEM" / "CurrentControlSet" / "Services" / "mytestSys"
            self.assertFalse(sys_svc.exists(), "Services\\<drv>Sys must not be seeded")

    def test_zydis_classifier_malformed_pe_bounds(self) -> None:
        clf = _find_classifier_exe()
        if clf is None:
            self.skipTest("zydis_vm_classifier.exe is not built")
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            # Negative e_lfanew
            neg_pe = bytearray(0x200)
            neg_pe[0:2] = b"MZ"
            struct.pack_into("<i", neg_pe, 0x3C, -16)
            neg_path = root / "neg_lfanew.sys"
            neg_path.write_bytes(neg_pe)

            # Valid NT header with bogus huge NumberOfSections
            bad_sec = bytearray(0x200)
            bad_sec[0:2] = b"MZ"
            struct.pack_into("<I", bad_sec, 0x3C, 0x80)
            bad_sec[0x80:0x84] = b"PE\x00\x00"
            struct.pack_into("<HHIIIHH", bad_sec, 0x84, 0x8664, 0x7FFF, 0, 0, 0, 0xF0, 0x0022)
            struct.pack_into("<H", bad_sec, 0x98, 0x020B)
            bad_path = root / "bad_sections.sys"
            bad_path.write_bytes(bad_sec)

            out_json = root / "report.json"
            cp = subprocess.run([str(clf), "--json-out", str(out_json), str(neg_path), str(bad_path)], capture_output=True, text=True)
            self.assertEqual(cp.returncode, 0, cp.stdout + cp.stderr)
            report = json.loads(out_json.read_text(encoding="utf-8"))
            self.assertFalse(report["targets"][0]["ok"])
            self.assertEqual(report["targets"][0]["error"], "invalid_pe")
            self.assertFalse(report["targets"][1]["ok"])
            self.assertEqual(report["targets"][1]["error"], "invalid_section_table")


class TestKevlarStaticOssDetachment(unittest.TestCase):
    def test_static_oss_detachment_and_build_parity(self) -> None:
        self.assertFalse((KEVLAR_ROOT / "KEVLAR" / "host" / "config" / "target_profile.h").exists())

        banned = re.compile(
            r"target_profile\.h|KevlarTargetProfile|VgkErrorOverrideEnabled|DevirtualizationTest|"
            r"TraceEacDiag|WatchR12Status|CheckWatchR12OnBlock|xxtea_eac_init|dump_22e053_vecs|"
            r"eac_status|extra_vecs|PBW_EAC0|vgkbootstatus|EasyAntiCheat|EacQuoteKey|"
            r"20261209|faceit_ac\.sys|vgk\.sys|MS-7D78|MS-7D91|KVLR-7D91|07D782209148302|"
            r"M80-7D780104921|B650M|Micro-Star|American Megatrends|hookaccess|--vgk-override|"
            r"--trace-eac-diag|--watch-r12-status|--devirt"
        )
        text_exts = {".cpp", ".h", ".hpp", ".c", ".txt", ".vcxproj", ".filters", ".md", ".bat", ".py"}
        offenders: list[str] = []
        for path in KEVLAR_ROOT.rglob("*"):
            if not path.is_file() or path.name == SELF_NAME:
                continue
            rel = path.relative_to(KEVLAR_ROOT)
            if any(part in EXCLUDED_DIRS for part in rel.parts):
                continue
            if path.suffix.lower() not in text_exts:
                continue
            txt = path.read_text(encoding="utf-8", errors="ignore")
            for idx, line in enumerate(txt.splitlines(), start=1):
                m = banned.search(line)
                if m:
                    offenders.append(f"{rel.as_posix()}:{idx}: {m.group(0)}")
        self.assertEqual(offenders, [], "Residual target-specific references:\n" + "\n".join(offenders[:30]))

        cmake_txt = (KEVLAR_ROOT / "CMakeLists.txt").read_text(encoding="utf-8")
        vcxproj_txt = (KEVLAR_ROOT / "KEVLAR" / "KEVLAR.vcxproj").read_text(encoding="utf-8")
        filters_txt = (KEVLAR_ROOT / "KEVLAR" / "KEVLAR.vcxproj.filters").read_text(encoding="utf-8")
        bat_txt = (KEVLAR_ROOT / "build_kevlar_x64_release.bat").read_text(encoding="utf-8")

        self.assertIn("FATAL_ERROR", cmake_txt)
        self.assertIn("TARGET_RUNTIME_DLLS:KEVLAR", cmake_txt)
        self.assertIn("TARGET_RUNTIME_DLLS:zydis_classifier", cmake_txt)
        self.assertIn("KEVLAR/host/main/kevlar_cli.cpp", cmake_txt)
        self.assertIn(r"host\main\kevlar_cli.cpp", vcxproj_txt)
        self.assertIn(r"host\main\kevlar_cli.h", vcxproj_txt)
        self.assertIn(r"host\main\kevlar_cli.cpp", filters_txt)
        self.assertIn(r"host\main\kevlar_cli.h", filters_txt)
        self.assertNotIn("target_profile.h", vcxproj_txt)
        self.assertNotIn("target_profile.h", filters_txt)
        for hdr in (
            r"api\ke\ke_apc.h",
            r"api\nt\nt_memory_internal.h",
            r"core\debug\gdb_stub_internal.h",
            r"core\memory\guest_page_tables_internal.h",
        ):
            self.assertIn(hdr, filters_txt)

        dbg_block = vcxproj_txt.split("Debug|x64", 1)[1]
        self.assertIn("<ExceptionHandling>Sync</ExceptionHandling>", vcxproj_txt.split("Release|x64", 1)[1])
        self.assertEqual(vcxproj_txt.count("<ExceptionHandling>Sync</ExceptionHandling>"), 2)
        self.assertEqual(vcxproj_txt.count("<ExceptionHandling>Async</ExceptionHandling>"), 15)
        self.assertIsNotNone(dbg_block)

        for lib in ("unicorn.lib", "Zydis.lib", "Zycore.lib"):
            self.assertIn(lib, bat_txt)
        self.assertIn(r"VC\vcpkg\vcpkg.exe", bat_txt)


if __name__ == "__main__":
    unittest.main()
