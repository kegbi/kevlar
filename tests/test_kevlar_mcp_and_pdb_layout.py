#!/usr/bin/env python3
"""Tests for the zero-dependency Python stdio MCP server, pdb_layout generator, and CI workflow."""
from __future__ import annotations

import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from _synth_pe64 import Asm64, KEVLAR_ROOT, RAX, build_synthetic_sys, find_kevlar_exe


def _build_ret0_sys() -> bytes:
    def code(asm: Asm64, _iat: dict[str, int]) -> int:
        ep = asm.rva
        asm.xor_reg_reg(RAX)
        asm.ret()
        return ep

    return build_synthetic_sys(["RtlInitUnicodeString"], code)


def _find_pdb_layout_exe() -> Path | None:
    for cand in (
        KEVLAR_ROOT / "build" / "Release" / "pdb_layout.exe",
        KEVLAR_ROOT / "x64" / "Release" / "pdb_layout.exe",
    ):
        if cand.is_file():
            return cand
    return None


class TestKevlarMcpAndPdbLayout(unittest.TestCase):
    def test_mcp_stdio_protocol_and_tools(self) -> None:
        exe = find_kevlar_exe()
        self.assertIsNotNone(exe, "KEVLAR.exe must be built")
        assert exe is not None

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            drv = root / "sample.sys"
            drv.write_bytes(_build_ret0_sys())
            runs_dir = root / "runs"

            env = os.environ.copy()
            env["PYTHONPATH"] = str(KEVLAR_ROOT / "mcp")
            env["KEVLAR_EXE"] = str(exe)
            env["KEVLAR_MCP_RUNS_DIR"] = str(runs_dir)
            env["KEVLAR_MCP_ALLOWLIST"] = str(root)

            proc = subprocess.Popen(
                [sys.executable, "-m", "kevlar_mcp"],
                stdin=subprocess.PIPE,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                encoding="utf-8",
                env=env,
            )
            assert proc.stdin and proc.stdout

            def rpc(msg: dict) -> dict | None:
                proc.stdin.write(json.dumps(msg) + "\n")
                proc.stdin.flush()
                if str(msg.get("method", "")).startswith("notifications/"):
                    return None
                line = proc.stdout.readline()
                self.assertTrue(line, "MCP server closed stdout unexpectedly")
                return json.loads(line)

            try:
                init = rpc({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}})
                self.assertEqual(init["result"]["serverInfo"]["name"], "kevlar-mcp")
                rpc({"jsonrpc": "2.0", "method": "notifications/initialized"})

                tools_resp = rpc({"jsonrpc": "2.0", "id": 2, "method": "tools/list"})
                tools_by_name = {t["name"]: t for t in tools_resp["result"]["tools"]}
                names = set(tools_by_name)
                for expected in (
                    "inspect_driver",
                    "run_driver",
                    "wait_run",
                    "cancel_run",
                    "get_run",
                    "list_runs",
                    "read_run_log",
                    "search_run_log",
                    "diff_runs",
                    "get_coverage_summary",
                    "prune_runs",
                ):
                    self.assertIn(expected, names)
                rd_props = tools_by_name["run_driver"]["inputSchema"]["properties"]
                for prop in ("backend", "whp_nested", "whp_insn_traps", "host_cpuid", "whp_cov_out"):
                    self.assertIn(prop, rd_props)

                def call_tool(req_id: int, name: str, args: dict) -> dict:
                    resp = rpc({
                        "jsonrpc": "2.0",
                        "id": req_id,
                        "method": "tools/call",
                        "params": {"name": name, "arguments": args},
                    })
                    self.assertFalse(resp["result"]["isError"], resp["result"])
                    return json.loads(resp["result"]["content"][0]["text"])

                insp = call_tool(3, "inspect_driver", {"driver_path": str(drv)})
                self.assertTrue(insp["ok"])
                self.assertTrue(insp["is_amd64"])
                self.assertIn("ntoskrnl.exe", insp["imports"])

                cov_file = root / "cov.tsv"
                r1 = call_tool(4, "run_driver", {
                    "driver_path": str(drv),
                    "coverage_out": str(cov_file),
                })
                self.assertEqual(r1["exit_code"], 0)
                rid1 = r1["run_id"]

                r2 = call_tool(5, "run_driver", {
                    "driver_path": str(drv),
                    "backend": "unicorn",
                    "whp_insn_traps": "auto",
                })
                self.assertEqual(r2["exit_code"], 0)
                rid2 = r2["run_id"]
                got2 = call_tool(13, "get_run", {"run_id": rid2})
                self.assertEqual(got2["summary"]["backend"]["active"], "unicorn")

                listed = call_tool(6, "list_runs", {})
                self.assertEqual(listed["count"], 2)

                got = call_tool(7, "get_run", {"run_id": rid1})
                self.assertEqual(got["stop_reason"], "completed")

                log_slice = call_tool(8, "read_run_log", {"run_id": rid1, "max_lines": 50})
                self.assertTrue(log_slice["exists"])
                self.assertGreater(log_slice["total_lines"], 0)

                hits = call_tool(9, "search_run_log", {"run_id": rid1, "pattern": "DriverEntry"})
                self.assertGreater(len(hits["hits"]), 0)

                diff = call_tool(10, "diff_runs", {"run_id_a": rid1, "run_id_b": rid2})
                self.assertEqual(diff["stop_reason_a"], "completed")

                cov = call_tool(11, "get_coverage_summary", {"run_id": rid1})
                self.assertTrue(cov["available"])
                self.assertGreater(cov["coverage"]["unique_edges"], 0)

                pruned = call_tool(12, "prune_runs", {"keep_last": 1})
                self.assertEqual(pruned["removed_count"], 1)
                self.assertEqual(pruned["remaining"], 1)
            finally:
                if proc.stdin:
                    proc.stdin.close()
                proc.terminate()
                proc.wait(timeout=5)
                if proc.stdout:
                    proc.stdout.close()
                if proc.stderr:
                    proc.stderr.close()

    def test_ci_workflow_present(self) -> None:
        wf = KEVLAR_ROOT / ".github" / "workflows" / "build.yml"
        self.assertTrue(wf.is_file(), "Missing GitHub Actions workflow")
        txt = wf.read_text(encoding="utf-8")
        self.assertIn("windows-2022", txt)
        self.assertIn("ctest", txt)
        self.assertIn("vcpkg", txt)

    def test_pdb_layout_help_and_missing_pdb(self) -> None:
        tool = _find_pdb_layout_exe()
        if tool is None:
            self.skipTest("pdb_layout.exe not built (DIA SDK optional)")
        cp_help = subprocess.run([str(tool), "--help"], capture_output=True, text=True)
        self.assertEqual(cp_help.returncode, 0, cp_help.stdout + cp_help.stderr)
        self.assertIn("Usage:", cp_help.stdout)

        with tempfile.TemporaryDirectory() as tmp:
            missing = Path(tmp) / "nonexistent.pdb"
            cp_err = subprocess.run([str(tool), str(missing)], capture_output=True, text=True)
            self.assertNotEqual(cp_err.returncode, 0)


if __name__ == "__main__":
    unittest.main()
