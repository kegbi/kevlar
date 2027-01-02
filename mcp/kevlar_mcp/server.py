"""Stdio JSON-RPC 2.0 MCP server exposing KEVLAR driver emulation tools."""
from __future__ import annotations

import json
import sys
from typing import Any

from . import __version__
from .runner import RunManager

PROTOCOL_VERSION = "2024-11-05"

TOOL_DEFS: list[dict[str, Any]] = [
    {
        "name": "inspect_driver",
        "description": "Inspect a PE64 driver file (headers, sections, RWX flags, imports, exports) without executing it.",
        "inputSchema": {
            "type": "object",
            "properties": {"driver_path": {"type": "string"}},
            "required": ["driver_path"],
        },
    },
    {
        "name": "run_driver",
        "description": "Run KEVLAR offline in batch mode on a driver with optional replay, coverage, trace/check, poke, and watch-rva flags.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "driver_path": {"type": "string"},
                "wait": {"type": "boolean", "default": True},
                "timeout_sec": {"type": "number", "default": 120.0},
                "no_tpm": {"type": "boolean"},
                "test_unload": {"type": "boolean"},
                "fast_tcg": {"type": "boolean"},
                "no_fast_tcg": {"type": "boolean"},
                "backend": {"type": "string", "enum": ["auto", "unicorn", "whp"]},
                "whp_nested": {"type": "string", "enum": ["auto", "on", "off"]},
                "whp_insn_traps": {"type": "string", "enum": ["auto", "on", "off"]},
                "host_cpuid": {"type": "boolean"},
                "host_step_simd": {"type": "boolean"},
                "whp_cov_nodes": {"type": "string"},
                "whp_cov_range": {"type": "string"},
                "whp_cov_out": {"type": "string"},
                "stop_rva": {"type": "string"},
                "max_seconds": {"type": "integer"},
                "max_insns": {"type": "integer"},
                "cpus": {"type": "integer"},
                "profile": {"type": "string"},
                "timing_model": {"type": "string"},
                "ci_config": {"type": "string"},
                "replay_ioctl": {"type": "string"},
                "pdb_cache": {"type": "string"},
                "save_snapshot": {"type": "string"},
                "load_snapshot": {"type": "string"},
                "resume_snapshot": {"type": "boolean"},
                "afl_bitmap": {"type": "string"},
                "coverage_out": {"type": "string"},
                "coverage_base": {"type": "string"},
                "trace": {"type": "string"},
                "check": {"type": "string"},
                "pokes": {"type": "array", "items": {"type": "string"}},
                "watch_rvas": {"type": "array", "items": {"type": "string"}},
            },
            "required": ["driver_path"],
        },
    },
    {
        "name": "wait_run",
        "description": "Wait for a managed KEVLAR run to complete up to timeout_sec.",
        "inputSchema": {
            "type": "object",
            "properties": {"run_id": {"type": "string"}, "timeout_sec": {"type": "number", "default": 120.0}},
            "required": ["run_id"],
        },
    },
    {
        "name": "cancel_run",
        "description": "Terminate a running managed KEVLAR process.",
        "inputSchema": {
            "type": "object",
            "properties": {"run_id": {"type": "string"}},
            "required": ["run_id"],
        },
    },
    {
        "name": "get_run",
        "description": "Fetch status and optional summary JSON for a managed KEVLAR run.",
        "inputSchema": {
            "type": "object",
            "properties": {"run_id": {"type": "string"}, "include_summary": {"type": "boolean", "default": True}},
            "required": ["run_id"],
        },
    },
    {
        "name": "list_runs",
        "description": "List all managed KEVLAR runs tracked in this session.",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "read_run_log",
        "description": "Read a slice of kevlar.log for a managed run.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "run_id": {"type": "string"},
                "offset_lines": {"type": "integer", "default": 0},
                "max_lines": {"type": "integer", "default": 200},
            },
            "required": ["run_id"],
        },
    },
    {
        "name": "search_run_log",
        "description": "Search kevlar.log using a case-insensitive regular expression.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "run_id": {"type": "string"},
                "pattern": {"type": "string"},
                "max_hits": {"type": "integer", "default": 100},
            },
            "required": ["run_id", "pattern"],
        },
    },
    {
        "name": "diff_runs",
        "description": "Diff APIs, stubs, block/instruction counts, and coverage between two runs.",
        "inputSchema": {
            "type": "object",
            "properties": {"run_id_a": {"type": "string"}, "run_id_b": {"type": "string"}},
            "required": ["run_id_a", "run_id_b"],
        },
    },
    {
        "name": "get_coverage_summary",
        "description": "Return edge coverage and AFL++ bitmap statistics from a run summary.",
        "inputSchema": {
            "type": "object",
            "properties": {"run_id": {"type": "string"}},
            "required": ["run_id"],
        },
    },
    {
        "name": "prune_runs",
        "description": "Delete oldest completed run directories, keeping keep_last most recent.",
        "inputSchema": {
            "type": "object",
            "properties": {"keep_last": {"type": "integer", "default": 10}},
        },
    },
]


class McpServer:
    def __init__(self, manager: RunManager | None = None) -> None:
        self.manager = manager or RunManager()

    def _call_tool(self, name: str, args: dict[str, Any]) -> dict[str, Any]:
        m = self.manager
        if name == "inspect_driver":
            return m.inspect_driver(args["driver_path"])
        if name == "run_driver":
            opts = {k: v for k, v in args.items() if k not in {"driver_path", "wait", "timeout_sec"}}
            return m.run_driver(
                args["driver_path"],
                wait=bool(args.get("wait", True)),
                timeout_sec=float(args.get("timeout_sec", 120.0)),
                **opts,
            )
        if name == "wait_run":
            return m.wait_run(args["run_id"], timeout_sec=float(args.get("timeout_sec", 120.0)))
        if name == "cancel_run":
            return m.cancel_run(args["run_id"])
        if name == "get_run":
            return m.get_run(args["run_id"], include_summary=bool(args.get("include_summary", True)))
        if name == "list_runs":
            return m.list_runs()
        if name == "read_run_log":
            return m.read_run_log(
                args["run_id"],
                offset_lines=int(args.get("offset_lines", 0)),
                max_lines=int(args.get("max_lines", 200)),
            )
        if name == "search_run_log":
            return m.search_run_log(
                args["run_id"],
                args["pattern"],
                max_hits=int(args.get("max_hits", 100)),
            )
        if name == "diff_runs":
            return m.diff_runs(args["run_id_a"], args["run_id_b"])
        if name == "get_coverage_summary":
            return m.get_coverage_summary(args["run_id"])
        if name == "prune_runs":
            return m.prune_runs(keep_last=int(args.get("keep_last", 10)))
        raise ValueError(f"Unknown tool: {name}")

    def handle_request(self, req: dict[str, Any]) -> dict[str, Any] | None:
        method = req.get("method", "")
        req_id = req.get("id")
        params = req.get("params") or {}

        if method.startswith("notifications/"):
            return None

        if method == "initialize":
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {
                    "protocolVersion": PROTOCOL_VERSION,
                    "capabilities": {"tools": {}},
                    "serverInfo": {"name": "kevlar-mcp", "version": __version__},
                },
            }
        if method == "ping":
            return {"jsonrpc": "2.0", "id": req_id, "result": {}}
        if method == "tools/list":
            return {"jsonrpc": "2.0", "id": req_id, "result": {"tools": TOOL_DEFS}}
        if method == "tools/call":
            tool_name = params.get("name", "")
            tool_args = params.get("arguments") or {}
            try:
                payload = self._call_tool(tool_name, tool_args)
                return {
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "result": {
                        "content": [{"type": "text", "text": json.dumps(payload, indent=2)}],
                        "isError": False,
                    },
                }
            except Exception as exc:  # noqa: BLE001
                return {
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "result": {
                        "content": [{"type": "text", "text": json.dumps({"error": str(exc)})}],
                        "isError": True,
                    },
                }

        return {
            "jsonrpc": "2.0",
            "id": req_id,
            "error": {"code": -32601, "message": f"Method not found: {method}"},
        }


def _read_message() -> tuple[dict[str, Any] | None, str]:
    buf = sys.stdin.buffer
    while True:
        line = buf.readline()
        if not line:
            return None, "ndjson"
        stripped = line.strip()
        if stripped:
            break
    if stripped.lower().startswith(b"content-length:"):
        length = int(stripped.split(b":", 1)[1].strip())
        while True:
            hdr = buf.readline()
            if not hdr or hdr in (b"\r\n", b"\n"):
                break
        body = buf.read(length)
        return json.loads(body.decode("utf-8")), "lsp"
    return json.loads(stripped.decode("utf-8")), "ndjson"


def _write_message(msg: dict[str, Any], framing: str) -> None:
    raw = json.dumps(msg).encode("utf-8")
    out = sys.stdout.buffer
    if framing == "lsp":
        out.write(f"Content-Length: {len(raw)}\r\n\r\n".encode("ascii"))
        out.write(raw)
    else:
        out.write(raw + b"\n")
    out.flush()


def serve_stdio() -> None:
    server = McpServer()
    while True:
        try:
            req, framing = _read_message()
        except (ValueError, json.JSONDecodeError) as exc:
            _write_message(
                {"jsonrpc": "2.0", "id": None, "error": {"code": -32700, "message": str(exc)}},
                "ndjson",
            )
            continue
        if req is None:
            break
        resp = server.handle_request(req)
        if resp is not None:
            _write_message(resp, framing)
