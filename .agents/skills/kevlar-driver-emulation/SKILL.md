---
name: kevlar-driver-emulation
description: Emulate x64 Windows kernel drivers (.sys) offline in user-mode with KEVLAR (Unicorn + Zydis) for API, IRP/IOCTL, WDF, FltMgr, NDIS/WFP, CPUID/MSR, and SEH analysis.
---

# KEVLAR Kernel Driver Emulation

## When to Use KEVLAR

Use KEVLAR alongside static reverse-engineering tools (IDA, Ghidra) and live debuggers or VMs when you need fast, deterministic, offline user-mode execution of a Windows x64 `.sys` kernel driver:

- **Static RE tools (IDA / Ghidra)**: Best for `.text` structure, cross-references, and decompilation of unpacked code.
- **Live debuggers (x64dbg / WinDbg)**: Best when you need real host/VM kernel or user-mode runtime behavior.
- **KEVLAR (`KEVLAR.exe`)**: Best for safe user-mode tracing of `DriverEntry`, worker threads, dynamically resolved imports, IRP/IOCTL handling, KMDF/WDF queues, FltMgr callbacks and communication ports, `Cm*` registry callbacks, NDIS/WFP/WSK, CPUID/RDMSR/RDTSC/firmware probes, and multi-frame x64 SEH dispatch. It operates directly via CLI, JSON summaries, GDB RSP, or the bundled zero-dependency stdio MCP server (`mcp/kevlar_mcp`).

## Build & Test

Run commands from the KEVLAR repository root:

- **MSBuild Release (`x64`)**: `build_kevlar_x64_release.bat` (outputs `x64\Release\KEVLAR.exe` and `zydis_vm_classifier.exe` with `unicorn.dll`, `Zydis.dll`, and `Zycore.dll` alongside).
- **MSBuild Debug (`x64`)**: `msbuild KEVLAR.sln /p:Configuration=Debug /p:Platform=x64 /m`
- **CMake + `CMakePresets.json`**:
  ```powershell
  vcpkg install --x-manifest-root=. --x-install-root=vcpkg_installed --triplet=x64-windows
  cmake --preset vs2022-x64
  cmake --build --preset vs2022-release
  ```
- **Regression tests**:
  ```powershell
  ctest --preset vs2022-release --output-on-failure
  # or directly via unittest:
  $env:PYTHONPATH = "tests"
  python -m unittest discover -s tests -p "test_kevlar_*.py"
  ```

## CLI Flags & Replay Operations

```powershell
KEVLAR.exe <path-to-driver.sys> [options]
```

**Execution, Environment & Telemetry:**
- `--offline` — Offline symbol mode (default; also implies `--batch` and a short IOCTL wait timeout).
- `--download-symbols` — Opt in to downloading missing allowlisted OS PDBs from symbol servers.
- `--pdb-cache <dir>` — Custom local PDB cache directory.
- `--batch` — Non-interactive exit without pausing.
- `--out-dir <dir>` — Redirect `kevlar.log`, `threads/`, `vfs/`, `vreg/`, and `modreads.tsv` into an isolated directory.
- `--summary-json <path>` (`--json-report <path>`) — Emit structured JSON telemetry (APIs, stubs, CPUID/RDMSR probes, devices, callbacks, replay outputs, instruction/block counts, SEH count, stop reason).
- `--max-seconds <N>` / `--max-insns <N>` — Bound emulation wall time or instruction count.
- `--profile <path>` — Apply RFC-8259 JSON hardware/CPUID/SMBIOS/OS version profile (defaults hermetically to `10.0.26100`).
- `--timing-model <path>` — Apply calibrated CPUID/RDTSC timing model JSON.
- `--no-tpm` — Emulate a non-TPM host (`TBS_E_TPM_NOT_FOUND`, clears TPM VReg keys).
- `--cpus <N>` — Override virtual logical CPU count (`1..64`).
- `--host-proc-name <name>` / `--host-proc-path <nt_path>` — Customize synthetic calling process metadata.

**Debugging, Snapshots & Replay:**
- `--gdb <port>` — Start x86-64 GDB Remote Serial Protocol server on `127.0.0.1:<port>` (`vCont`, watchpoints, `monitor help`, `monitor info modules`, `monitor cr3`, `monitor irql`, `monitor threads`, `monitor devices`, `monitor va2pa <va>`).
- `--pause` — Wait before starting emulation (pair with `--gdb`).
- `--save-snapshot <dir>` / `--save-snapshot-on-symlink <dir>` — Save state snapshot (`KSV4`, SHA-256 driver binding, CPU/MSR/descriptor regs, VFS/VReg, and pool/handle/object-directory sidecar TSVs).
- `--load-snapshot <dir>` / `--resume-snapshot` — Restore state instead of re-running `DriverEntry`, or continue execution from the saved RIP.
- `--replay-ioctl <json>` — Dispatch strict RFC-8259 JSON ops:
  - IRP: `create`, `close`, `cleanup`, `read`, `write`, `ioctl` (incl. Method-NEITHER XXTEA framing)
  - Lifecycle & callbacks: `shutdown`, `unload`, `fire_process_notify`, `fire_thread_notify`, `fire_image_notify`, `fire_wdf_device_add`, `fire_ex_callback`, `fire_power_state`, `fire_processor_add`, `fire_set_system_time`
  - Filter Manager: `fire_flt_op`, `flt_connect_port`, `flt_send_message`, `flt_disconnect_port`
  - Networking (WFP): `fire_wfp_classify`
  - Context & memory: `seed_process_context`, `patch_ctx`, `patch_drv`, `watch_drv_writes`, `snapshot_drv_data`, `diff_drv_data`, `trace_mem`, `alloc_usermode`, `dump_mem`, `set_debug_port`, `sleep_ms`
- `--test-unload` — Run shutdown notifications, filter unload, and `DriverObject->DriverUnload`.

**Diagnostics & Coverage:**
- `--diag` — Enable deep diagnostic memory/read/probe tracing and emit `[DIAG SUMMARY]` on shutdown.
- `--modreads` — Log driver reads into mapped system modules (`<out-dir>\modreads.tsv`).
- `--bb-ring <N>` — Capture trailing `N` basic blocks in `--summary-json`.
- `--afl-bitmap <file>` / `--coverage-out <file>` / `--coverage-base <file>` — Export 65,536-byte AFL++ edge bitmap, sorted edge TSV, and baseline diffing (`new_edges`).
- `--trace <file>` / `--check <file>` — Record deterministic block trace TSV and detect execution divergence (exits `1` with `stop_reason="trace_divergence"`).
- `--poke <rva>=<val>[:<1|2|4|8>]` / `--watch-rva <rva>` — Patch driver image bytes before execution and log GPR snapshots at targeted RVAs.
- `--profile-kstruct <path>` / `--dump-sysinfo <path>` / `--no-seh` / `--intel`.

## Safe Execution Workflow

1. Create an isolated temp directory (for example via `$env:TEMP`) and pass `--offline --batch --out-dir <tmp> --summary-json <tmp>\summary.json --max-seconds <N>` so logs and `vfs/`/`vreg/` overlays never pollute your workspace.
2. Run only against static copies of `.sys` binaries; never load emulated drivers into the host kernel or alter host registry/filesystem state.
3. Inspect `summary.json`, `kevlar.log`, and `threads/` for `driver_entry_status`, `unimplemented_stubs`, `seh_count`, `cpuid_probes`, `rdmsr_probes`, registrations, and replay outputs.
4. Remove the temporary scratch directory once you finish analyzing the output.

## Extending KEVLAR

- **Subsystem layout (`KEVLAR/api/`)**: `nt/`, `ke/`, `ex/`, `mm/`, `io/`, `ob/`, `ps/`, `rtl/`, `cng/`, `etw/`, `wdf/`, `net/`, `tbs/`.
- **Registering exports**:
  - Small single exports can be added to `KEVLAR/host/providers/ntoskrnl_exports_table.cpp`.
  - Larger API families should define `RegisterExports()` / `ResetAll()` in their own module and wire them into `KEVLAR/host/providers/ntoskrnl_provider.cpp` (`RegisterExtraStubs()` / `ResetProviderSubsystems()`).
- **Core subsystems**: `KEVLAR/core/exec/` (Unicorn engine, ISA/VEX workarounds, paging hooks, timing), `KEVLAR/core/memory/` (pool, guest page tables), `KEVLAR/core/exception/` (multi-frame x64 SEH), `KEVLAR/core/io/` (IRP dispatch), `KEVLAR/core/debug/` (GDB RSP, bugcheck), `KEVLAR/core/diagnostics/` (`DiagCenter`), `KEVLAR/host/snapshot/` (state snapshots, replay).
- **Build & hygiene rules**: Register every new `.cpp`/`.h` in `CMakeLists.txt`, `KEVLAR/KEVLAR.vcxproj`, and `KEVLAR/KEVLAR.vcxproj.filters`; keep every first-party file under `1,000` lines; add synthetic PE64 regression tests under `tests/`; rebuild and verify with `unittest` / `ctest`.
