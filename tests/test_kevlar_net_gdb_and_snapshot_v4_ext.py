#!/usr/bin/env python3
"""Extension tests for Iteration 9: Snapshot v4 integrity/sidecars & DiagCenter summary."""
from __future__ import annotations

import json
import struct
import sys
import tempfile
import unittest
from pathlib import Path

try:
    from ._synth_pe64 import RAX, R10, Asm64, KevlarTestBase, build_synthetic_sys
except ImportError:
    sys.path.insert(0, str(Path(__file__).resolve().parent))
    from _synth_pe64 import RAX, R10, Asm64, KevlarTestBase, build_synthetic_sys  # type: ignore[no-redef]


def _prolog(a: Asm64, stack: int = 0x20) -> None:
    a.sub_rsp(stack)


def _epilog(a: Asm64, stack: int = 0x20) -> None:
    a.add_rsp(stack)
    a.ret()


@unittest.skipUnless(sys.platform == "win32", "KEVLAR x64 driver emulator runs on Windows")
class TestKevlarSnapshotV4AndDiag(KevlarTestBase):
    def test_snapshot_v4_round_trip_and_rejections(self) -> None:
        def build(a: Asm64, _iat: dict[str, int]) -> None:
            _prolog(a, 0x20)
            a.lea_reg_rva(R10, 0x3000)
            a.emit(b"\x41\xC7\x02\xEF\xBE\xAD\xDE")  # mov dword [r10], 0xDEADBEEF
            a.xor_reg_reg(RAX)
            _epilog(a, 0x20)

        sys_bytes = build_synthetic_sys([], build)
        sys_alt = build_synthetic_sys([], build)
        sys_alt = sys_alt[:-1] + bytes([sys_alt[-1] ^ 0xFF])

        with tempfile.TemporaryDirectory(prefix="kevlar_snap4_") as td:
            tdir = Path(td)
            snap = tdir / "snap"
            save_dir = tdir / "save"
            save_dir.mkdir()
            cp, summary = self.run_kevlar(save_dir, sys_bytes, extra_args=["--save-snapshot", str(snap)])
            self.assertEqual(int(summary["driver_entry_status"], 16), 0, cp.stdout[-1500:])
            self.assertEqual(summary.get("unimplemented_stubs", []), [], json.dumps(summary, indent=2))

            regs_data = (snap / "regs.bin").read_bytes()
            magic, version = struct.unpack_from("<II", regs_data, 0)
            self.assertEqual(magic, 0x4E53564B)
            self.assertEqual(version, 4)
            self.assertEqual(regs_data[-112:-108], b"KSV4")
            for sidecar in ("pool_meta.tsv", "handles.tsv", "objdir.tsv", "regions.tsv"):
                self.assertTrue((snap / sidecar).is_file(), f"Missing {sidecar}")

            load_ok = tdir / "load_ok"
            load_ok.mkdir()
            cp_ok, sum_ok = self.run_kevlar(load_ok, sys_bytes, extra_args=["--load-snapshot", str(snap)])
            self.assertEqual(cp_ok.returncode, 0, cp_ok.stdout[-1500:])
            self.assertEqual(sum_ok.get("stop_reason"), "snapshot_loaded")

            load_bad_sha = tdir / "load_bad_sha"
            load_bad_sha.mkdir()
            cp_sha, _ = self.run_kevlar(load_bad_sha, sys_alt, extra_args=["--load-snapshot", str(snap)])
            self.assertNotEqual(cp_sha.returncode, 0, "Modified driver should be rejected by SHA-256")
            self.assertIn("SHA-256 mismatch", cp_sha.stdout)

            snap_trav = tdir / "snap_trav"
            snap_trav.mkdir()
            for p in snap.iterdir():
                if p.is_file():
                    (snap_trav / p.name).write_bytes(p.read_bytes())
            orig_tsv = (snap_trav / "regions.tsv").read_text(encoding="utf-8")
            (snap_trav / "regions.tsv").write_text("0xffffb00000000000\t0x1000\t7\t../../evil.bin\n" + orig_tsv, encoding="utf-8")
            load_trav = tdir / "load_trav"
            load_trav.mkdir()
            cp_trav, _ = self.run_kevlar(load_trav, sys_bytes, extra_args=["--load-snapshot", str(snap_trav)])
            self.assertNotEqual(cp_trav.returncode, 0, "Traversal path in regions.tsv must be rejected")
            self.assertIn("Unsafe region filename", cp_trav.stdout)

            snap_trunc = tdir / "snap_trunc"
            snap_trunc.mkdir()
            for p in snap.iterdir():
                if p.is_file():
                    (snap_trunc / p.name).write_bytes(p.read_bytes())
            (snap_trunc / "mem_0.bin").write_bytes(b"short")
            load_trunc = tdir / "load_trunc"
            load_trunc.mkdir()
            cp_trunc, _ = self.run_kevlar(load_trunc, sys_bytes, extra_args=["--load-snapshot", str(snap_trunc)])
            self.assertNotEqual(cp_trunc.returncode, 0, "Truncated mem_0.bin must be rejected")
            self.assertIn("truncated region file", cp_trunc.stdout)

    def test_diag_center_shutdown_summary(self) -> None:
        def build(a: Asm64, _iat: dict[str, int]) -> None:
            _prolog(a, 0x20)
            a.xor_reg_reg(RAX)
            _epilog(a, 0x20)

        sys_bytes = build_synthetic_sys([], build)
        with tempfile.TemporaryDirectory(prefix="kevlar_diag_") as td:
            cp, summary = self.run_kevlar(Path(td), sys_bytes, extra_args=["--diag"])
            self.assertEqual(int(summary["driver_entry_status"], 16), 0, cp.stdout[-1500:])
            self.assertEqual(summary.get("unimplemented_stubs", []), [], json.dumps(summary, indent=2))
            self.assertIn("[DIAG SUMMARY]", cp.stdout)
            self.assertIn("seq=", cp.stdout)
            self.assertIn("seh=", cp.stdout)
            self.assertIn("memprobe=", cp.stdout)


if __name__ == "__main__":
    unittest.main()
