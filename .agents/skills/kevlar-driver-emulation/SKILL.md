---
name: kevlar-driver-emulation
description: Emulate x64 Windows kernel drivers (.sys) offline in user-mode with KEVLAR (WHP + default-on AMD Nested SVM, Unicorn 2 fallback + Zydis) for API, IRP/IOCTL, WDF, FltMgr, NDIS/WFP, CPUID/MSR, and SEH analysis.
---

# KEVLAR Kernel Driver Emulation

## When to Use KEVLAR

Use KEVLAR alongside static reverse-engineering tools (IDA, Ghidra) and live debuggers or VMs when you need fast, deterministic, offline user-mode execution of a Windows x64 `.sys` kernel driver:

- **Static RE tools (IDA / Ghidra)**: Best for `.text` structure, cross-references, and decompilation of unpacked code.
- **Live debuggers (x64dbg / WinDbg)**: Best when you need real host/VM kernel or user-mode runtime behavior.
- **KEVLAR (`KEVLAR.exe`)**: Best for safe user-mode tracing of `DriverEntry`, worker threads, dynamically resolved imports, IRP/IOCTL handling, KMDF/WDF queues, FltMgr callbacks and communication ports, `Cm*` registry callbacks, NDIS/WFP/WSK, CPUID/RDMSR/RDTSC/firmware probes, and multi-frame x64 SEH dispatch. Uses a dual-backend architecture: dynamically loaded Windows Hypervisor Platform (**WHP**, default `--backend auto`, zero static link, multi-vCPU hardware execution & hardware-atomic `KeIpiGenericCall`) with **default-on AMD Nested SVM (`--whp-nested auto`)** when supported for zero-patch hardware MSR/CR3/INVLPG/CR8 interception, plus automatic flat WHP fallback (Intel/non-nested hosts) and **Unicorn 2** fallback + **Zydis**. Operates directly via CLI, JSON summaries, GDB RSP, or the bundled zero-dependency stdio MCP server (`mcp/kevlar_mcp`).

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
  build\Release\kevlar_cpp_unit_tests.exe
  python tests/run_tests_parallel.py
  ctest --preset vs2022-release --output-on-failure
  # or directly via unittest:
  $env:PYTHONPATH = "tests"
  python -m unittest discover -s tests -p "test_kevlar_*.py"
  ```

## CLI Flags & Replay Operations

```powershell
KEVLAR.exe <path-to-driver.sys> [options]
```

**Execution, Backend & Telemetry:**
- `--backend <auto|unicorn|whp>` — Select CPU backend (`auto` default: WHP when available with automatic Unicorn 2 handoff; `unicorn` forces Unicorn 2; `whp` requires WHP and fails fast if unavailable).
- `--whp-check` — Probe Windows Hypervisor Platform (`WinHvPlatform.dll`) capabilities and exit (`0` available, `2` unavailable); reports `supports_local_apic_emulation`, `supports_nested_virt`, `supports_nested_svm`, `nested_svm_smoke_ok`, and `nested_svm_smoke_hr`.
- `--whp-nested <auto|on|off>` — AMD Nested SVM L1 trampoline mode on WHP (`auto` default: enabled automatically whenever supported for full hardware MSR/CR3/INVLPG/CR8 interception with zero `0xCC` patching on packed or dynamic code, APC `CR8` staying on WHP with `switches == 0`, hidden `EFER.SVME`, and SVM `#UD`; falls back cleanly to flat WHP on Intel/non-nested hosts; `on` fails fast if unsupported; `off` forces flat WHP).
- `--whp-insn-traps <auto|on|off>` — WHP `0xCC` instruction-trap policy (`auto` default: skipped automatically under Nested SVM; on flat WHP skips high-entropy/packed/RWX executable sections).
- `--fast-tcg` / `--no-fast-tcg` — Enable or disable QEMU TCG block chaining on Unicorn.
- `--host-step-simd` — Opt in to native host CPU stepping for unhandled SIMD/BMI/FMA opcodes on Unicorn.
- `--host-cpuid` — Opt in to raw host CPUID passthrough (default is a hermetic synthetic CPUID baseline with zero host brand/stepping leakage).
- `--offline` — Offline symbol mode (default; also implies `--batch` and a short IOCTL wait timeout).
- `--download-symbols` — Opt in to downloading missing allowlisted OS PDBs from symbol servers.
- `--pdb-cache <dir>` — Custom local PDB cache directory.
- `--batch` — Non-interactive exit without pausing.
- `--out-dir <dir>` — Redirect `kevlar.log`, `threads/`, `vfs/`, `vreg/`, and `modreads.tsv` into an isolated directory.
- `--summary-json <path>` (`--json-report <path>`) — Emit structured JSON telemetry (APIs, stubs, CPUID/RDMSR probes, devices, callbacks, replay outputs, instruction/block counts, SEH count, stop reason, `driver_entry_elapsed_seconds`, and `backend.{requested,active,whp_available,whp_nested_svm,switches,whp_init_seconds,whp_exits}` incl. `nested_cr3`/`nested_invlpg`/`nested_cr8`/`nested_vmexit_other`).
- `--max-seconds <N>` / `--max-insns <N>` — Bound emulation wall time or instruction count.
- `--profile <path>` — Apply RFC-8259 JSON hardware/CPUID/SMBIOS/OS version profile (defaults hermetically to `10.0.26100`).
- `--timing-model <path>` — Apply calibrated CPUID/RDTSC timing model JSON.
- `--no-tpm` — Emulate a non-TPM host (`TBS_E_TPM_NOT_FOUND`, clears TPM VReg keys).
- `--cpus <N>` — Override virtual logical CPU count (`1..64`).
- `--host-proc-name <name>` / `--host-proc-path <nt_path>` — Customize synthetic calling process metadata.

> **Backend selection note:** Fine-grained Unicorn-only hooks (`--diag`, `--modreads`, `--bb-ring`, `--trace`, `--check`, `--afl-bitmap`, `--coverage-out`, `--profile-kstruct`, `--watch-rva`, `--stop-rva`, `--gdb`, `--max-insns`) automatically fall back to Unicorn under `--backend auto`. Use `--whp-cov-*` for native-speed one-shot coverage on WHP.
>
> **Nested SVM note:** Default `--backend auto` + `--whp-nested auto` turns on AMD Nested SVM automatically on supported hosts (zero `0xCC` patching on packed/high-entropy/RWX images and dynamic `NonPagedPool` code, `~60–75 ms` one-time partition init delta with `0%` pure compute overhead vs flat WHP, `~4.8 µs` per CR8-changing fast-path API via `VMCB.VTpr` reload, inline `MOV CR8` native unless an APC is pending). Intel VT-x/VMX hosts are not implemented and transparently fall back to flat WHP.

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
  - Context, memory & dirty-page reset: `seed_process_context`, `patch_ctx`, `patch_drv`, `watch_drv_writes`, `snapshot_drv_data`, `diff_drv_data`, `trace_mem`, `alloc_usermode`, `dump_mem`, `set_debug_port`, `sleep_ms`, `checkpoint_state`, `restore_state`, `dirty_page_stats`
- `--test-unload` — Run shutdown notifications, filter unload, and `DriverObject->DriverUnload`.

**Diagnostics & Coverage:**
- `--whp-cov-nodes <file>` / `--whp-cov-range <lo:hi>` / `--whp-cov-out <file>` — Opt-in native-speed WHP one-shot `0xCC` basic-block/node coverage backed by `DirtyPageTracker` pristine 4 KB page snapshots (preserves genuine guest `INT3` SEH).
- `--diag` — Enable deep diagnostic memory/read/probe tracing and emit `[DIAG SUMMARY]` on shutdown.
- `--modreads` — Log driver reads into mapped system modules (`<out-dir>\modreads.tsv`).
- `--bb-ring <N>` — Capture trailing `N` basic blocks in `--summary-json`.
- `--afl-bitmap <file>` / `--coverage-out <file>` / `--coverage-base <file>` — Export 65,536-byte AFL++ edge bitmap, sorted edge TSV, and baseline diffing (`new_edges`).
- `--trace <file>` / `--check <file>` — Record deterministic block trace TSV and detect execution divergence (exits `1` with `stop_reason="trace_divergence"`).
- `--poke <rva>=<val>[:<1|2|4|8>]` / `--watch-rva <rva>` / `--stop-rva <rva>` — Patch driver image bytes before execution, log GPR snapshots at targeted RVAs, or stop cleanly when an RVA is hit.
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
- **Core subsystems**: `KEVLAR/core/exec/` (WHP backend `whp_*`, Unicorn engine, ISA/VEX workarounds, paging hooks, timing), `KEVLAR/core/memory/` (pool, guest page tables), `KEVLAR/core/exception/` (multi-frame x64 SEH), `KEVLAR/core/io/` (IRP dispatch), `KEVLAR/core/debug/` (GDB RSP, bugcheck), `KEVLAR/core/diagnostics/` (`DiagCenter`), `KEVLAR/host/snapshot/` (state snapshots, replay).
- **Build & hygiene rules**: Register every new `.cpp`/`.h` in `CMakeLists.txt`, `KEVLAR/KEVLAR.vcxproj`, and `KEVLAR/KEVLAR.vcxproj.filters`; keep every first-party file under `1,000` lines; add synthetic PE64 regression tests under `tests/`; rebuild and verify with `unittest` / `ctest`.
