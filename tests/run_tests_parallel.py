#!/usr/bin/env python3
"""Run KEVLAR unittest modules in parallel (serializing GDB-port test files)."""
from __future__ import annotations

import argparse
import concurrent.futures
import os
import subprocess
import sys
import time
from pathlib import Path

TESTS_DIR = Path(__file__).resolve().parent
KEVLAR_ROOT = TESTS_DIR.parent


def _find_default_exe() -> Path:
    for rel in ("build/Release/KEVLAR.exe", "x64/Release/KEVLAR.exe", "build/Debug/KEVLAR.exe"):
        cand = KEVLAR_ROOT / rel
        if cand.is_file():
            return cand
    return KEVLAR_ROOT / "x64/Release/KEVLAR.exe"


def _run_module(mod_name: str, env: dict[str, str]) -> tuple[str, int, float, int, str]:
    t0 = time.perf_counter()
    cp = subprocess.run(
        [sys.executable, "-m", "unittest", mod_name],
        cwd=str(KEVLAR_ROOT),
        env=env,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
    )
    dt = time.perf_counter() - t0
    out = (cp.stdout + "\n" + cp.stderr).strip()
    count = 0
    for line in out.splitlines():
        if line.startswith("Ran ") and " test" in line:
            parts = line.split()
            if len(parts) >= 2 and parts[1].isdigit():
                count = int(parts[1])
    return mod_name, cp.returncode, dt, count, out


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--workers", type=int, default=max(1, min(8, (os.cpu_count() or 4))))
    parser.add_argument("--exe", default=os.environ.get("KEVLAR_EXE", ""))
    parser.add_argument("--pattern", default="test_kevlar_*.py")
    args = parser.parse_args(argv)

    exe = Path(args.exe) if args.exe else _find_default_exe()
    env = dict(os.environ)
    env["KEVLAR_EXE"] = str(exe.resolve())
    env["PYTHONPATH"] = str(TESTS_DIR)

    files = sorted(TESTS_DIR.glob(args.pattern))
    mods = [f.stem for f in files]
    gdb_mods = [m for m in mods if "gdb" in m.lower()]
    par_mods = [m for m in mods if "gdb" not in m.lower()]

    t_start = time.perf_counter()
    results: list[tuple[str, int, float, int, str]] = []
    if par_mods:
        with concurrent.futures.ProcessPoolExecutor(max_workers=max(1, args.workers)) as pool:
            futs = [pool.submit(_run_module, m, env) for m in par_mods]
            for fut in concurrent.futures.as_completed(futs):
                results.append(fut.result())
    for m in gdb_mods:
        results.append(_run_module(m, env))

    elapsed = time.perf_counter() - t_start
    total_tests = sum(r[3] for r in results)
    failed = [r for r in results if r[1] != 0]
    for mod_name, rc, dt, cnt, out in sorted(failed):
        print(f"=== FAIL {mod_name} (rc={rc}, {dt:.2f}s, {cnt} tests) ===")
        print(out)

    print(
        f"KEVLAR parallel run: {len(results)} modules, {total_tests} tests, "
        f"{len(failed)} failed, workers={args.workers}, elapsed={elapsed:.2f}s"
    )
    return 1 if failed else 0


if __name__ == "__main__":
    raise SystemExit(main())
