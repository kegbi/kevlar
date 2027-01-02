"""Subprocess run manager, path allowlist, log search, diff, and coverage helpers."""
from __future__ import annotations

import atexit
import json
import os
import re
import shutil
import subprocess
import threading
import time
import uuid
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from .pe_inspect import inspect_pe64

REPO_ROOT = Path(__file__).resolve().parents[2]


def find_kevlar_exe() -> Path:
    env = os.environ.get("KEVLAR_EXE", "").strip()
    if env and Path(env).is_file():
        return Path(env)
    for rel in (
        "build/Release/KEVLAR.exe",
        "x64/Release/KEVLAR.exe",
        "build/Debug/KEVLAR.exe",
        "x64/Debug/KEVLAR.exe",
    ):
        cand = REPO_ROOT / rel
        if cand.is_file():
            return cand
    raise FileNotFoundError("KEVLAR.exe not found; build KEVLAR or set KEVLAR_EXE.")


def _parse_allowlist() -> list[Path]:
    raw = os.environ.get("KEVLAR_MCP_ALLOWLIST", "").strip()
    if not raw:
        return []
    parts = [p.strip() for p in raw.split(os.pathsep) if p.strip()]
    return [Path(p).resolve() for p in parts]


def _ensure_allowed(path: Path, extra_allowed: list[Path] | None = None) -> Path:
    resolved = path.resolve()
    allowlist = _parse_allowlist()
    if not allowlist:
        return resolved
    roots = list(allowlist)
    if extra_allowed:
        roots.extend(p.resolve() for p in extra_allowed)
    for root in roots:
        try:
            resolved.relative_to(root)
            return resolved
        except ValueError:
            continue
    raise PermissionError(f"Path outside KEVLAR_MCP_ALLOWLIST: {resolved}")


@dataclass
class ManagedRun:
    run_id: str
    driver_path: str
    run_dir: Path
    out_dir: Path
    summary_path: Path
    log_path: Path
    cmd: list[str]
    started_at: float
    finished_at: float | None = None
    exit_code: int | None = None
    proc: subprocess.Popen[str] | None = None
    stdout_path: Path | None = None
    stderr_path: Path | None = None
    cancelled: bool = False
    meta: dict[str, Any] = field(default_factory=dict)
    _cached_summary: dict[str, Any] | None = field(default=None, repr=False, compare=False)
    _summary_stat: tuple[int, int] | None = field(default=None, repr=False, compare=False)
    _log_line_count: int = field(default=0, repr=False, compare=False)
    _log_stat: tuple[int, int] | None = field(default=None, repr=False, compare=False)

    def poll_status(self) -> str:
        if self.proc is not None and self.exit_code is None:
            rc = self.proc.poll()
            if rc is not None:
                self.exit_code = rc
                self.finished_at = time.time()
        if self.cancelled:
            return "cancelled"
        if self.exit_code is None:
            return "running"
        return "completed" if self.exit_code == 0 else "failed"

    def load_summary(self) -> dict[str, Any] | None:
        try:
            st = self.summary_path.stat()
        except OSError:
            return None
        key = (st.st_mtime_ns, st.st_size)
        if self._cached_summary is not None and self._summary_stat == key:
            return self._cached_summary
        try:
            parsed = json.loads(self.summary_path.read_text(encoding="utf-8", errors="replace"))
        except (OSError, json.JSONDecodeError):
            return None
        self._cached_summary = parsed
        self._summary_stat = key
        return parsed

    def to_dict(self, include_summary: bool = False) -> dict[str, Any]:
        status = self.poll_status()
        summary = self.load_summary() if include_summary or status != "running" else None
        out: dict[str, Any] = {
            "run_id": self.run_id,
            "status": status,
            "driver_path": self.driver_path,
            "run_dir": str(self.run_dir),
            "log_path": str(self.log_path),
            "summary_path": str(self.summary_path),
            "exit_code": self.exit_code,
            "started_at": self.started_at,
            "finished_at": self.finished_at,
            "stop_reason": summary.get("stop_reason") if isinstance(summary, dict) else None,
            "cmd": self.cmd,
        }
        if include_summary:
            out["summary"] = summary
        return out


class RunManager:
    """Manages isolated KEVLAR runs under a configurable root directory."""

    def __init__(self, runs_root: Path | None = None) -> None:
        env_root = os.environ.get("KEVLAR_MCP_RUNS_DIR", "").strip()
        self.runs_root = Path(env_root) if env_root else (runs_root or (REPO_ROOT / ".mcp_runs"))
        self.runs_root.mkdir(parents=True, exist_ok=True)
        self._lock = threading.Lock()
        self._runs: dict[str, ManagedRun] = {}
        atexit.register(self._cleanup_active_runs)

    def _cleanup_active_runs(self) -> None:
        with self._lock:
            active = [r for r in self._runs.values() if r.proc is not None and r.exit_code is None]
        for run in active:
            try:
                run.proc.terminate()  # type: ignore[union-attr]
                run.proc.wait(timeout=2.0)  # type: ignore[union-attr]
            except Exception:
                try:
                    run.proc.kill()  # type: ignore[union-attr]
                except Exception:
                    pass

    def _check_path(self, raw_path: str | Path) -> Path:
        return _ensure_allowed(Path(raw_path), extra_allowed=[self.runs_root])

    def inspect_driver(self, driver_path: str) -> dict[str, Any]:
        path = self._check_path(driver_path)
        if not path.is_file():
            raise FileNotFoundError(f"Driver not found: {path}")
        return inspect_pe64(path)

    def _build_args(self, exe: Path, driver: Path, run: ManagedRun, opts: dict[str, Any]) -> list[str]:
        cmd = [
            str(exe),
            str(driver),
            "--offline",
            "--batch",
            "--out-dir",
            str(run.out_dir),
            "--summary-json",
            str(run.summary_path),
        ]
        if opts.get("no_tpm"):
            cmd.append("--no-tpm")
        if opts.get("test_unload"):
            cmd.append("--test-unload")
        if opts.get("fast_tcg"):
            cmd.append("--fast-tcg")
        if opts.get("no_fast_tcg"):
            cmd.append("--no-fast-tcg")
        if opts.get("host_cpuid"):
            cmd.append("--host-cpuid")
        if opts.get("host_step_simd"):
            cmd.append("--host-step-simd")
        if opts.get("backend") is not None:
            backend = str(opts["backend"])
            if backend not in {"auto", "unicorn", "whp"}:
                raise ValueError(f"Invalid backend: {backend!r} (expected auto, unicorn, or whp)")
            cmd.extend(["--backend", backend])
        if opts.get("whp_nested") is not None:
            nested = str(opts["whp_nested"])
            if nested not in {"auto", "on", "off"}:
                raise ValueError(f"Invalid whp_nested: {nested!r} (expected auto, on, or off)")
            cmd.extend(["--whp-nested", nested])
        if opts.get("whp_insn_traps") is not None:
            traps = str(opts["whp_insn_traps"])
            if traps not in {"auto", "on", "off"}:
                raise ValueError(f"Invalid whp_insn_traps: {traps!r} (expected auto, on, or off)")
            cmd.extend(["--whp-insn-traps", traps])
        if opts.get("whp_cov_range"):
            cmd.extend(["--whp-cov-range", str(opts["whp_cov_range"])])
        if opts.get("stop_rva") is not None:
            cmd.extend(["--stop-rva", str(opts["stop_rva"])])
        if opts.get("max_seconds") is not None:
            cmd.extend(["--max-seconds", str(int(opts["max_seconds"]))])
        if opts.get("max_insns") is not None:
            cmd.extend(["--max-insns", str(int(opts["max_insns"]))])
        if opts.get("cpus") is not None:
            cmd.extend(["--cpus", str(int(opts["cpus"]))])
        for flag, key in (
            ("--profile", "profile"),
            ("--timing-model", "timing_model"),
            ("--ci-config", "ci_config"),
            ("--replay-ioctl", "replay_ioctl"),
            ("--pdb-cache", "pdb_cache"),
            ("--save-snapshot", "save_snapshot"),
            ("--load-snapshot", "load_snapshot"),
            ("--afl-bitmap", "afl_bitmap"),
            ("--coverage-out", "coverage_out"),
            ("--coverage-base", "coverage_base"),
            ("--trace", "trace"),
            ("--check", "check"),
            ("--whp-cov-nodes", "whp_cov_nodes"),
            ("--whp-cov-out", "whp_cov_out"),
        ):
            val = opts.get(key)
            if val:
                checked = self._check_path(str(val))
                cmd.extend([flag, str(checked)])
        if opts.get("resume_snapshot"):
            cmd.append("--resume-snapshot")
        for poke in opts.get("pokes") or []:
            cmd.extend(["--poke", str(poke)])
        for wrva in opts.get("watch_rvas") or []:
            cmd.extend(["--watch-rva", str(wrva)])
        return cmd

    def run_driver(self, driver_path: str, wait: bool = True, timeout_sec: float = 120.0, **opts: Any) -> dict[str, Any]:
        exe = find_kevlar_exe()
        driver = self._check_path(driver_path)
        if not driver.is_file():
            raise FileNotFoundError(f"Driver not found: {driver}")

        run_id = uuid.uuid4().hex[:12]
        run_dir = self.runs_root / run_id
        out_dir = run_dir / "out"
        run = ManagedRun(
            run_id=run_id,
            driver_path=str(driver),
            run_dir=run_dir,
            out_dir=out_dir,
            summary_path=run_dir / "summary.json",
            log_path=out_dir / "kevlar.log",
            cmd=[],
            started_at=time.time(),
            stdout_path=run_dir / "stdout.txt",
            stderr_path=run_dir / "stderr.txt",
        )
        run.cmd = self._build_args(exe, driver, run, opts)
        out_dir.mkdir(parents=True, exist_ok=True)
        with (
            run.stdout_path.open("w", encoding="utf-8", errors="replace") as stdout_f,
            run.stderr_path.open("w", encoding="utf-8", errors="replace") as stderr_f,
        ):
            proc = subprocess.Popen(
                run.cmd,
                cwd=str(run_dir),
                stdout=stdout_f,
                stderr=stderr_f,
                text=True,
            )
        run.proc = proc

        with self._lock:
            self._runs[run_id] = run

        if wait:
            return self.wait_run(run_id, timeout_sec=timeout_sec)
        return run.to_dict(include_summary=False)

    def _get(self, run_id: str) -> ManagedRun:
        with self._lock:
            if run_id not in self._runs:
                raise KeyError(f"Unknown run_id: {run_id}")
            return self._runs[run_id]

    def wait_run(self, run_id: str, timeout_sec: float = 120.0) -> dict[str, Any]:
        run = self._get(run_id)
        if run.proc is not None and run.exit_code is None:
            try:
                run.exit_code = run.proc.wait(timeout=max(0.1, float(timeout_sec)))
                run.finished_at = time.time()
            except subprocess.TimeoutExpired:
                pass
        return run.to_dict(include_summary=True)

    def cancel_run(self, run_id: str) -> dict[str, Any]:
        run = self._get(run_id)
        if run.proc is not None and run.exit_code is None:
            run.cancelled = True
            run.proc.terminate()
            try:
                run.exit_code = run.proc.wait(timeout=3.0)
            except subprocess.TimeoutExpired:
                run.proc.kill()
                run.exit_code = run.proc.wait(timeout=3.0)
            run.finished_at = time.time()
        return run.to_dict(include_summary=True)

    def get_run(self, run_id: str, include_summary: bool = True) -> dict[str, Any]:
        return self._get(run_id).to_dict(include_summary=include_summary)

    def list_runs(self) -> dict[str, Any]:
        with self._lock:
            runs = list(self._runs.values())
        items = [r.to_dict(include_summary=False) for r in runs]
        items.sort(key=lambda x: x["started_at"], reverse=True)
        return {"runs": items, "count": len(items)}

    def read_run_log(self, run_id: str, offset_lines: int = 0, max_lines: int = 200) -> dict[str, Any]:
        run = self._get(run_id)
        try:
            st = run.log_path.stat()
        except OSError:
            return {"run_id": run_id, "lines": [], "total_lines": 0, "exists": False}
        stat_key = (st.st_mtime_ns, st.st_size)
        have_cached_total = (run._log_stat == stat_key)
        start = max(0, int(offset_lines))
        limit = max(1, min(2000, int(max_lines)))
        end = start + limit
        out_lines: list[str] = []
        total_lines = 0
        last_ended_with_nl = True
        with run.log_path.open("rb") as f:
            while total_lines < end:
                raw_line = f.readline()
                if not raw_line:
                    break
                if total_lines >= start:
                    out_lines.append(raw_line.rstrip(b"\r\n").decode("utf-8", errors="replace"))
                total_lines += 1
                last_ended_with_nl = raw_line.endswith(b"\n")
            if total_lines == end:
                if have_cached_total:
                    total_lines = run._log_line_count
                else:
                    last_byte = b"\n" if last_ended_with_nl else b""
                    while True:
                        chunk = f.read(1024 * 1024)
                        if not chunk:
                            break
                        total_lines += chunk.count(b"\n")
                        last_byte = chunk[-1:]
                    if last_byte and last_byte != b"\n":
                        total_lines += 1
                    run._log_stat = stat_key
                    run._log_line_count = total_lines
            elif not have_cached_total:
                run._log_stat = stat_key
                run._log_line_count = total_lines
        return {
            "run_id": run_id,
            "exists": True,
            "total_lines": total_lines,
            "offset_lines": start,
            "lines": out_lines,
        }

    def search_run_log(self, run_id: str, pattern: str, max_hits: int = 100) -> dict[str, Any]:
        run = self._get(run_id)
        if not run.log_path.is_file():
            return {"run_id": run_id, "hits": [], "exists": False}
        try:
            rx = re.compile(pattern, re.IGNORECASE)
        except re.error as exc:
            raise ValueError(f"Invalid regex pattern: {exc}") from exc
        hits: list[dict[str, Any]] = []
        limit = max(1, min(500, int(max_hits)))
        with run.log_path.open("r", encoding="utf-8", errors="replace") as f:
            for idx, line in enumerate(f, start=1):
                if rx.search(line):
                    hits.append({"line": idx, "text": line.rstrip("\r\n")})
                    if len(hits) >= limit:
                        break
        return {"run_id": run_id, "exists": True, "pattern": pattern, "hits": hits}

    def diff_runs(self, run_id_a: str, run_id_b: str) -> dict[str, Any]:
        a = self._get(run_id_a).load_summary() or {}
        b = self._get(run_id_b).load_summary() or {}
        apis_a = {x["name"] for x in a.get("resolved_apis", []) if isinstance(x, dict) and "name" in x}
        apis_b = {x["name"] for x in b.get("resolved_apis", []) if isinstance(x, dict) and "name" in x}
        stubs_a = {x["name"] for x in a.get("unimplemented_stubs", []) if isinstance(x, dict) and "name" in x}
        stubs_b = {x["name"] for x in b.get("unimplemented_stubs", []) if isinstance(x, dict) and "name" in x}
        return {
            "run_a": run_id_a,
            "run_b": run_id_b,
            "stop_reason_a": a.get("stop_reason"),
            "stop_reason_b": b.get("stop_reason"),
            "blocks_delta": int(b.get("total_blocks", 0)) - int(a.get("total_blocks", 0)),
            "insns_delta": int(b.get("total_insns", 0)) - int(a.get("total_insns", 0)),
            "apis_added": sorted(apis_b - apis_a),
            "apis_removed": sorted(apis_a - apis_b),
            "stubs_added": sorted(stubs_b - stubs_a),
            "stubs_removed": sorted(stubs_a - stubs_b),
            "coverage_a": a.get("coverage"),
            "coverage_b": b.get("coverage"),
        }

    def get_coverage_summary(self, run_id: str) -> dict[str, Any]:
        summary = self._get(run_id).load_summary()
        if summary is None:
            return {"run_id": run_id, "available": False, "coverage": None}
        cov = summary.get("coverage")
        return {"run_id": run_id, "available": cov is not None, "coverage": cov}

    def prune_runs(self, keep_last: int = 10) -> dict[str, Any]:
        keep = max(0, int(keep_last))
        with self._lock:
            ordered = sorted(self._runs.values(), key=lambda r: r.started_at, reverse=True)
            removed: list[str] = []
            active_dirs: set[Path] = set()
            kept_dirs: set[Path] = set()
            for idx, run in enumerate(ordered):
                resolved_dir = run.run_dir.resolve()
                if run.poll_status() == "running":
                    active_dirs.add(resolved_dir)
                    kept_dirs.add(resolved_dir)
                    continue
                if idx < keep:
                    kept_dirs.add(resolved_dir)
                    continue
                shutil.rmtree(run.run_dir, ignore_errors=True)
                self._runs.pop(run.run_id, None)
                removed.append(run.run_id)
            if self.runs_root.is_dir():
                disk_candidates: list[tuple[float, Path]] = []
                for child in self.runs_root.iterdir():
                    if not child.is_dir():
                        continue
                    c_res = child.resolve()
                    if c_res in active_dirs or c_res in kept_dirs:
                        continue
                    try:
                        mtime = child.stat().st_mtime
                    except OSError:
                        mtime = 0.0
                    disk_candidates.append((mtime, child))
                disk_candidates.sort(key=lambda item: item[0], reverse=True)
                allow_orphans = max(0, keep - len(kept_dirs))
                for _, orphan in disk_candidates[allow_orphans:]:
                    shutil.rmtree(orphan, ignore_errors=True)
                    removed.append(orphan.name)
        return {"removed": removed, "removed_count": len(removed), "remaining": len(self._runs)}
