#!/usr/bin/env python3
"""Integration tests for opt-in WHP one-shot 0xCC basic-block/node coverage."""
from __future__ import annotations

import json
import struct
import subprocess
import sys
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
    build_synthetic_sys,
)


def _build_branch_and_int3_sys() -> tuple[bytes, dict[str, int]]:
    """Build a synthetic driver with a taken branch, an untaken cold branch, and a genuine guest INT3 under SEH."""
    imports = ["__C_specific_handler"]
    rvas: dict[str, int] = {}

    def code(a: Asm64, iat: dict[str, int]) -> int:
        a.label("fn_begin")
        a.sub_rsp(0x28)
        a.label("prolog_end")

        a.label("entry_node")
        rvas["entry"] = a.rva
        a.mov_reg_imm64(RAX, 1)
        a.test_rax_rax()
        a.jnz("taken_node")

        a.label("cold_node")
        rvas["cold"] = a.rva
        a.mov_reg_imm64(RAX, 0xC0009901)
        a.jmp_label("epilog")

        a.label("taken_node")
        rvas["taken"] = a.rva
        a.emit(b"\x48\xC7\xC0\x05\x00\x00\x00")  # mov rax, 5

        # Genuine guest INT3 inside __try/__except: must STILL dispatch to SEH even when coverage probes are armed.
        a.label("try_bp_begin")
        a.emit(b"\xCC")
        a.label("try_bp_end")
        a.mov_reg_imm64(RAX, 0xC0009902)
        a.jmp_label("epilog")

        a.label("except_bp")
        rvas["except"] = a.rva
        a.cmp_eax_imm32(0x80000003)  # STATUS_BREAKPOINT
        a.jz("bp_ok")
        a.mov_reg_imm64(RAX, 0xC0009903)
        a.jmp_label("epilog")

        a.label("bp_ok")
        a.xor_reg_reg(RAX)

        a.label("epilog")
        a.add_rsp(0x28)
        a.ret()
        a.label("fn_end")
        rvas["fn_end"] = a.rva

        a.label("csh_thunk")
        a.emit(b"\xFF\x25" + struct.pack("<i", iat["__C_specific_handler"] - (a.rva + 6)))
        return 0x1000

    def build_unwind(a: Asm64, _iat: dict[str, int], unw_rva: int):
        prolog_sz = a.labels["prolog_end"] - a.labels["fn_begin"]
        unw = bytearray()
        unw += struct.pack("<BBBBBBH", 0x09, prolog_sz, 1, 0, prolog_sz, 0x42, 0)
        unw += struct.pack("<II", a.labels["csh_thunk"], 1)
        unw += struct.pack(
            "<IIII",
            a.labels["try_bp_begin"],
            a.labels["try_bp_end"],
            1,
            a.labels["except_bp"],
        )
        return bytes(unw), [(a.labels["fn_begin"], a.labels["fn_end"], unw_rva)]

    return build_synthetic_sys(imports, code, unwind_builder=build_unwind), rvas


@unittest.skipUnless(sys.platform == "win32", "KEVLAR x64 driver emulator runs on Windows")
class TestKevlarWhpCoverage(KevlarTestBase):
    def test_whp_node_coverage_explicit_nodes_range_and_cli_validation(self) -> None:
        assert self.kevlar_exe is not None
        sys_bytes, rvas = _build_branch_and_int3_sys()

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)

            # 1) Explicit node file (entry + taken + cold + except), genuine guest INT3 still hits SEH.
            d1 = root / "explicit"
            d1.mkdir()
            nodes_file = d1 / "nodes.txt"
            cov1_out = d1 / "cov.json"
            nodes_file.write_text(
                "\n".join(
                    [
                        "# WHP one-shot node coverage test RVAs",
                        hex(rvas["entry"]),
                        hex(rvas["taken"]),
                        hex(rvas["cold"]),
                        hex(rvas["except"]),
                    ]
                )
                + "\n",
                encoding="utf-8",
            )
            cp1, sum1 = self.run_kevlar(
                d1,
                sys_bytes,
                ["--backend", "whp", "--whp-cov-nodes", str(nodes_file), "--whp-cov-out", str(cov1_out)],
            )
            self.assertEqual(cp1.returncode, 0, cp1.stdout + cp1.stderr)
            self.assertEqual(int(sum1["driver_entry_status"], 16), 0, json.dumps(sum1, indent=2))
            self.assertEqual(sum1["backend"]["active"], "whp")
            self.assertEqual(sum1["backend"]["switches"], 0)
            self.assertEqual(sum1["seh_count"], 1, json.dumps(sum1, indent=2))

            cov1 = json.loads(cov1_out.read_text(encoding="utf-8"))
            self.assertEqual(cov1["armed_nodes"], 4, cov1)
            self.assertEqual(cov1["hit_nodes"], 3, cov1)
            self.assertGreaterEqual(cov1["pristine_forked_pages"], 1, cov1)
            hit_set = {int(x, 16) for x in cov1["hit_rvas"]}
            missed_set = {int(x, 16) for x in cov1["missed_rvas"]}
            self.assertEqual(hit_set, {rvas["entry"], rvas["taken"], rvas["except"]}, cov1)
            self.assertEqual(missed_set, {rvas["cold"]}, cov1)

            # 2) Zydis auto-discovered BB-head range scan.
            d2 = root / "range"
            d2.mkdir()
            cov2_out = d2 / "cov_range.json"
            range_spec = f"0x1000:{hex(rvas['fn_end'])}"
            cp2, sum2 = self.run_kevlar(
                d2,
                sys_bytes,
                ["--backend", "whp", "--whp-cov-range", range_spec, "--whp-cov-out", str(cov2_out)],
            )
            self.assertEqual(cp2.returncode, 0, cp2.stdout + cp2.stderr)
            self.assertEqual(int(sum2["driver_entry_status"], 16), 0, json.dumps(sum2, indent=2))
            self.assertEqual(sum2["backend"]["active"], "whp")
            self.assertEqual(sum2["backend"]["switches"], 0)
            self.assertEqual(sum2["seh_count"], 1, json.dumps(sum2, indent=2))

            cov2 = json.loads(cov2_out.read_text(encoding="utf-8"))
            self.assertGreaterEqual(cov2["armed_nodes"], 3, cov2)
            self.assertGreaterEqual(cov2["hit_nodes"], 2, cov2)
            self.assertGreaterEqual(cov2["pristine_forked_pages"], 1, cov2)

            # 3) CLI validation: missing inputs/outputs, bad range, and explicit --backend unicorn rejected.
            drv = root / "synth.sys"
            drv.write_bytes(sys_bytes)
            for bad_args in (
                ["--offline", "--whp-cov-out", str(root / "bad1.json"), str(drv)],
                ["--offline", "--whp-cov-nodes", str(nodes_file), str(drv)],
                ["--offline", "--whp-cov-range", "0x2000:0x1000", "--whp-cov-out", str(root / "bad2.json"), str(drv)],
                [
                    "--offline",
                    "--backend",
                    "unicorn",
                    "--whp-cov-nodes",
                    str(nodes_file),
                    "--whp-cov-out",
                    str(root / "bad3.json"),
                    str(drv),
                ],
            ):
                cp_bad = subprocess.run(
                    [str(self.kevlar_exe), *bad_args],
                    cwd=str(root),
                    capture_output=True,
                    text=True,
                    encoding="utf-8",
                    errors="replace",
                    timeout=30,
                )
                self.assertNotEqual(cp_bad.returncode, 0, f"expected failure for {bad_args}")

    def test_whp_native_cr3_and_aperf_mperf_traps(self) -> None:
        """Verify RDMSR 0xE7/0xE8, MOV reg, CR3 (bit 1 preserved), and MOV CR3, reg (EPROCESS+0x28 mirror) run natively on WHP."""
        imports = ["PsGetCurrentProcess"]

        def code(a: Asm64, iat: dict[str, int]) -> int:
            a.push_reg(RBX)
            a.sub_rsp(0x28)

            # RDMSR 0xE7 (IA32_MPERF) != 0
            a.mov_reg_imm64(RCX, 0xE7)
            a.emit(b"\x0F\x32\x48\xC1\xE2\x20\x48\x09\xD0")
            a.fail_if_zero(1, "epilog")

            # RDMSR 0xE8 (IA32_APERF) != 0
            a.mov_reg_imm64(RCX, 0xE8)
            a.emit(b"\x0F\x32\x48\xC1\xE2\x20\x48\x09\xD0")
            a.fail_if_zero(2, "epilog")

            # MOV RAX, CR3 == 0x1AD002 (bit 1 preserved)
            a.emit(b"\x0F\x20\xD8")  # mov rax, cr3
            a.mov_reg_imm64(RCX, 0x1AD002)
            a.cmp_rax_reg(RCX)
            a.jz("cr3_read_ok")
            a.mov_reg_imm64(RAX, 0xC0009A03)
            a.jmp_label("epilog")
            a.label("cr3_read_ok")

            # Poison EPROCESS->Pcb.DirectoryTableBase (+0x28), run MOV CR3, RBX, verify restored to 0x1AD002
            a.call_iat(iat["PsGetCurrentProcess"])
            a.fail_if_zero(4, "epilog")
            a.emit(b"\x48\xC7\x40\x28\xAD\xDE\x00\x00")  # mov qword ptr [rax+0x28], 0xDEAD
            a.mov_reg_imm64(RBX, 0x1AD002)
            a.emit(b"\x0F\x22\xDB")  # mov cr3, rbx
            a.emit(b"\x48\x8B\x48\x28")  # mov rcx, [rax+0x28]
            a.cmp_rax_reg(RAX)
            a.emit(b"\x48\x39\xD9")  # cmp rcx, rbx
            a.jz("cr3_write_ok")
            a.mov_reg_imm64(RAX, 0xC0009A05)
            a.jmp_label("epilog")
            a.label("cr3_write_ok")

            a.xor_reg_reg(RAX)
            a.label("epilog")
            a.add_rsp(0x28)
            a.pop_reg(RBX)
            a.ret()
            return 0x1000

        sys_bytes = build_synthetic_sys(imports, code)
        with tempfile.TemporaryDirectory() as tmp:
            cp, summary = self.run_kevlar(Path(tmp), sys_bytes, ["--backend", "whp"])
            self.assertEqual(cp.returncode, 0, cp.stdout + cp.stderr)
            self.assertEqual(int(summary["driver_entry_status"], 16), 0, json.dumps(summary, indent=2))
            self.assertEqual(summary["backend"]["active"], "whp")
            self.assertEqual(summary["backend"]["switches"], 0)

    def test_whp_npt_split_page_coverage_stealth(self) -> None:
        """Under Nested SVM + 1 GiB NPT, coverage 0xCC lives only in shadow exec page (0xCC scan finds 0)."""
        assert self.kevlar_exe is not None
        cp_probe = subprocess.run([str(self.kevlar_exe), "--whp-check"], capture_output=True, text=True, timeout=15)
        if cp_probe.returncode != 0:
            self.skipTest("WHP unavailable")
        probe = json.loads(cp_probe.stdout)
        if not (probe.get("supports_nested_svm") and probe.get("nested_svm_smoke_ok") and probe.get("supports_npt_1gb")):
            self.skipTest("AMD Nested SVM with 1 GiB NPT unavailable on this host")

        def code(a: Asm64, _iat: dict[str, int]) -> int:
            ep = a.rva
            # Scan .data page 0x3000 (0x3000..0x3020) for 0xCC before calling it: MUST find zero!
            a.emit(b"\xB0\xCB\xFE\xC0")                      # mov al, 0xCB; inc al (0xCC without literal)
            a.lea_reg_rva(RCX, 0x3000)
            a.lea_reg_rva(RDX, 0x3020)
            a.label("scan")
            a.emit(b"\x48\x39\xD1")                          # cmp rcx, rdx
            a.emit(b"\x73\x10")                              # jae scan_ok (+16)
            a.emit(b"\x38\x01")                              # cmp [rcx], al
            a.jz("fail_spotted_cc")
            a.emit(b"\x48\xFF\xC1")                          # inc rcx
            a.jmp_label("scan")
            a.label("scan_ok")
            a.lea_reg_rva(RCX, 0x3000)
            a.emit(b"\xFF\xD1")                              # call target_fn on page 0x3000
            a.cmp_eax_imm32(0x1337BEEF)
            a.jnz("fail_ret")
            a.xor_reg_reg(RAX)
            a.ret()
            a.label("fail_spotted_cc")
            a.mov_reg_imm64(RAX, 0xC0002401)
            a.ret()
            a.label("fail_ret")
            a.mov_reg_imm64(RAX, 0xC0002402)
            a.ret()
            return ep

        # Put target_fn (`mov eax, 0x1337BEEF; ret`) on its own 4 KB page (.data @ RVA 0x3000)
        # and mark .data executable (0xE0000020) in the test PE header without touching shared helpers.
        target_page = b"\xB8" + struct.pack("<I", 0x1337BEEF) + b"\xC3" + bytes(0x3A)
        sys_buf = bytearray(build_synthetic_sys([], code, data_blob=target_page))
        # .data is section index 2 at pe_off(0x80) + 24 + 0xF0 + 2*40 = 0x1D8; Characteristics at +36 (0x1FC).
        assert struct.unpack_from("<I", sys_buf, 0x1FC)[0] == 0xC0000040
        struct.pack_into("<I", sys_buf, 0x1FC, 0xE0000020)
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            nodes = root / "nodes.txt"
            cov_out = root / "cov.json"
            nodes.write_text("0x3000\n", encoding="utf-8")
            cp, summary = self.run_kevlar(
                root,
                bytes(sys_buf),
                ["--backend", "whp", "--whp-nested", "on", "--whp-cov-nodes", str(nodes), "--whp-cov-out", str(cov_out)],
            )
            self.assertEqual(cp.returncode, 0, cp.stdout + cp.stderr)
            self.assertEqual(int(summary["driver_entry_status"], 16), 0, json.dumps(summary, indent=2))
            self.assertEqual(summary["backend"]["active"], "whp")
            self.assertEqual(summary["backend"]["switches"], 0)
            self.assertGreaterEqual(summary["backend"]["whp_exits"]["nested_npf"], 1)
            cov = json.loads(cov_out.read_text(encoding="utf-8"))
            self.assertEqual(cov["armed_nodes"], 1, cov)
            self.assertEqual(cov["hit_nodes"], 1, cov)
            self.assertEqual(cov["npt_split_pages"], 1, cov)


if __name__ == "__main__":
    unittest.main()
