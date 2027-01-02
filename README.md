# KEVLAR — Kernel Export Virtualization Layer And Runtime

KEVLAR is a standalone offline x64 Windows kernel driver emulator powered by a dual-backend engine: dynamically loaded Windows Hypervisor Platform (**WHP**, default `--backend auto`, zero static `WinHvPlatform.lib` link) with **AMD Nested SVM (`--whp-nested auto`) enabled by default whenever supported** for full hardware MSR/CR3/INVLPG/CR8 interception with zero driver byte-patching, automatic flat WHP fallback on Intel/non-nested hosts, and automatic **Unicorn 2** fallback with **Zydis** decoding. It maps a `.sys` PE64 driver into a synthetic x64 kernel address space, resolves `ntoskrnl.exe` / `hal.dll` / `fltmgr.sys` / `cng.sys` / `tbs.sys` / `ndis.sys` / `netio.sys` / `fwpkclnt.sys` / `wdfldr.sys` / `clipsp.sys` / `tcpip.sys` imports against configurable host/stub providers, emulates `DriverEntry` and worker threads (including hardware-atomic multi-vCPU `KeIpiGenericCall` on WHP), and supports hermetic OS profiling, snapshots, GDB debugging, and scripted IRP/IOCTL replay.

## Origin & Credits

This codebase is a heavy modification and expansion of the initial KEVLAR release posted by **lolz5465az** on UnknownCheats: [KEVLAR - x64 Kernel Driver Emulator Source](https://www.unknowncheats.me/forum/anti-cheat-research/765226-kevlar-x64-kernel-driver-emulator-source-eac-vgk.html).

Additional credits:
- **[TheRealWaryas](https://www.unknowncheats.me/forum/members/7116428.html)** for his KACE source code, which inspired and served as the base for the original KEVLAR project.
- **Unicorn Engine** for CPU emulation.
- **Zydis / Zycore** for x86-64 instruction decoding.

## Comparison: KEVLAR vs Speakeasy vs Qiling vs Real Windows VM

| Dimension | **KEVLAR** (C++23 + WHP + Unicorn 2 + Zydis) | **Speakeasy** (Python + Unicorn) | **Qiling** (Python + Unicorn) | **Real Windows VM** (QEMU/KVM/Hyper-V + WinDbg) |
|---|---|---|---|---|
| **Primary target** | Windows **x64 kernel drivers (`.sys`)**, incl. heavily protected drivers | Windows **user-mode** PE/DLL/shellcode (basic WDM mode) | Multi-OS/multi-arch user-mode & IoT/UEFI firmware (experimental Win x64 kernel) | Full Windows OS (kernel + user-mode + hardware) |
| **Execution speed** | **Near-native on WHP** (`15×–105×+` faster than Unicorn on compute-heavy drivers; native C++ Unicorn fallback) | Slow (Python hooks per API/insn/mem on hot loops) | Slow (Python hook overhead on tight/obfuscated loops) | Real-time (with KVM/Hyper-V) |
| **Windows x64 kernel depth** | **Deep**: WDM, MDL, `DO_DIRECT_IO`, `SEC_IMAGE`, `ProcVmMap`, KMDF 1.15 (`444`-slot table), FltMgr (ports/contexts/ECPs), `Cm*` Pre+Post, NDIS/WFP/WSK, ETW/WPP/WMI/WNF, Silos, CNG, TBS/TPM2 | Shallow WDM/NDIS stubs; largely stagnant since ~2022 | Minimal/experimental Windows x64 `.sys` support | **100%** real `ntoskrnl.exe` and Windows subsystems |
| **Protected driver / CPU fidelity** | Default-on **AMD Nested SVM L1 trampoline** on WHP (full hardware MSR/CR3/INVLPG/CR8 interception incl. `IA32_DEBUGCTL`/`MPERF`/`APERF`, packed & dynamic shellcode, zero `0xCC` patching, hidden `EFER.SVME`/SVM `#UD`, APC `CR8` staying on WHP with `switches == 0`), plus flat WHP fallback (`LbrSupport`, native CFG stubs, HW dirty-page replay, hardware-atomic `KeIpiGenericCall`), self-ref guest paging/soft-TLB, multi-thread DPC/timer virtual clock, hermetic default CPUID/SMBIOS/`KUSER_SHARED_DATA` (`BootId >= 1`) + RDTSC timing models, large `SCOPE_TABLE` SEH (`65,536`), AVX2/VAES/VEX-128 TCG fixes | Basic SEH/TEB/PEB; no self-ref paging, timing spoofing, or TCG bug workarounds | Basic memory/hook layer; limited kernel SEH, paging, and timing modeling | Real CPU/paging/timing (unless hypervisor itself is detected) |
| **Agent integration & traceability** | **Native**: `--offline --batch`, `--summary-json`, declarative `--replay-ioctl`, State Snapshots (`KSV4` + SHA-256), GDB RSP, `DiagCenter`, `zydis_vm_classifier` | Good Python JSON report for user-mode malware; no driver replay scripts, snapshots, or GDB server | Python scriptable + GDB stub + basic snapshot; no WDK replay model or driver telemetry | Powerful with WinDbg/GDB, but slow to reset, hard to keep deterministic, requires VM setup |

*(Wine is strictly user-mode Win32/NT syscall translation for Linux and does not load or emulate Windows x64 kernel drivers.)*

**When to use what:**
- **KEVLAR**: Fast, offline, deterministic, scriptable, agent-driven x64 Windows kernel driver analysis (WDM, KMDF, minifilters, WFP/NDIS, protected drivers).
- **Speakeasy**: Quick triage of user-mode Windows malware, shellcode, or DLLs (Win32, COM, WinHTTP/WinINet).
- **Qiling**: Non-Windows or non-x64 targets (ARM/MIPS/RISC-V Linux, routers, UEFI, embedded firmware).
- **Real Windows VM**: Full-system fidelity when a task genuinely requires real `ntoskrnl.exe` internals, NTFS/TCP/IP/PnP/hardware stacks, or live user-mode ↔ kernel-mode interaction.

## AI Agent Skill

A standalone skill definition is bundled at [`.agents/skills/kevlar-driver-emulation/SKILL.md`](.agents/skills/kevlar-driver-emulation/SKILL.md). Copy the `.agents/skills/kevlar-driver-emulation/` folder into your own project's `.agents/skills/` (or your agent's global skills directory such as `~/.agents/skills/`, `~/.claude/skills/`, or `~/.codex/skills/`) to teach coding agents how to build, run, debug, and extend KEVLAR safely.

## Features & Subsystems

- **Dual-Backend Execution (WHP + Unicorn 2)**: Default `--backend auto` dynamically loads `WinHvPlatform.dll` (zero static link) for near-native multi-vCPU execution (hardware-atomic `KeIpiGenericCall`, native worker/DPC VPs, native executable `CFG_STUB_PAGE_UC`, HW dirty-page replay tracking). On supported AMD hosts, **`--whp-nested auto` is enabled by default**, providing full hardware MSR/CR3/INVLPG/CR8 interception with zero `0xCC` patching (covers packed/high-entropy/RWX images, dynamically allocated `NonPagedPool` code, and dynamic APC `CR8` trapping with `switches == 0`). On Intel/non-nested hosts it falls back transparently to flat WHP (`LbrSupport`, integrity-safe `--whp-insn-traps auto`), and to Unicorn 2 + `--fast-tcg` when WHP is unavailable or when fine-grained Unicorn hooks are requested.
- **Hermetic x64 Kernel Environment**: `KPCR`, `KPRCB`, `ETHREAD`, `EPROCESS`, `DRIVER_OBJECT`, hermetic `KUSER_SHARED_DATA` (`BootId >= 1`, zero host `0x7FFE0000` copy), hermetic default CPUID baseline (zero host brand/stepping leakage; opt-in `--host-cpuid`), `IDT`/`GDT`, 4-level guest page tables (4 KiB / 2 MiB / 1 GiB + TLB shootdown), virtual filesystem (`vfs/`), and virtual registry (`vreg/`).
- **Executive, Kernel, Memory & Synchronization**: Events, timers (`KeSetTimerEx`, `ExSetTimer`), DPCs, APCs & alertable waits, spinlocks, queued spinlocks, mutants, semaphores, guarded mutexes, `ERESOURCE`, push locks (`Ex*`/`Flt*`), standard and cache-aware rundown protection, `_KQUEUE`, `RtlRunOnce*`, interlocked lists, lookaside lists, MDLs, scatter/gather DMA & `_DMA_OPERATIONS` vtable, PoFx, PCW counters, sections, virtual memory, and huge/large pages.
- **RTL Data Structures & CRT Helpers**: Balanced RB-trees (`Encoded=0/1`), 1- and 2-level dynamic hash tables, `VerSetConditionMask`/`RtlVerifyVersionInfo`, `RtlComputeCrc32`, `RtlInvokeStartRoutines`, and kernel CRT helpers (`qsort`, `bsearch`, `wcsnlen`, `strnlen`, `RtlAnsiCharToUnicodeChar`).
- **I/O, Filter Manager, WDF/KMDF & Registry**: Device stacks, driver extensions, `IoSynchronousCallDriver`, `IoCreateFile*`, device interface properties, async/pending IRPs, cancel-safe queues (`IoCsq*`), remove locks, PnP/Power callbacks, `FltMgr` minifilter callbacks, push locks, file name information, UNC/MUP registration, communication ports, WDF/KMDF loader/class libraries/FileObject config, and hermetic `ZwNotifyChangeKey`/`NtNotifyChangeKey`.
- **Security, Crypto, TPM, Networking & Diagnostics**: `_SE_EXPORTS`, kernel SDDL parsing, ACLs/mandatory labels, token handles, logon session notifications, `CmRegisterCallbackEx`, `ObRegisterCallbacks`, process/thread/image notify routines, CNG (`BCrypt*`), soft-TPM2/TBS (`--no-tpm` or provisioned), NDIS buffers/config, NMR provider/client binding, WFP/WSK, ETW/WPP/WNF/WMI, and bugcheck/SEH dispatch.
- **Multi-Frame x64 SEH Dispatch**: Exception directory lookup, chained `RUNTIME_FUNCTION` unwinding with non-volatile GPR/XMM restoration, `ver=2` `UWOP_EPILOG` multi-epilog handling, statically linked `__GSHandlerCheck_SEH` classification, and `__except` filter trampoline execution.
- **Configurable OS/CPU/Timing Emulation**: RFC-8259 JSON profiles (`--profile`) with CPUID leaves/subleaves, SMBIOS/BIOS metadata, and hermetic OS version overrides (`os_major`, `os_minor`, `os_build`, `os_ubr`, `product_type`, `suite_mask`, or nested `"os": { ... }`); calibrated CPUID/RDTSC timing models (`--timing-model`); `--no-tpm`.
- **State Snapshots & Scripted Replay**: Save/restore Unicorn memory, system/GPR/XMM/DR/MSR registers, VFS/VReg, pool/handle/object-directory sidecar metadata, and SHA-256 driver binding (`--save-snapshot`, `--load-snapshot`, `--resume-snapshot`). Dispatch scripted IRP, minifilter, WFP, WDF, notify, and context operations (`--replay-ioctl`), including configurable Method-NEITHER XXTEA framing.
- **Debugging, Telemetry & Classification**: x86-64 GDB Remote Serial Protocol stub (`--gdb`), structured JSON summaries (`--summary-json` / `--json-report`), basic-block ring capture (`--bb-ring`), kernel-struct access profiling (`--profile-kstruct`), system-info dump (`--dump-sysinfo`), and companion `zydis_vm_classifier` static section analyzer.

## Building

### Prerequisites

- Visual Studio 2022 (MSVC v143 toolset, Windows 10/11 SDK)
- [vcpkg](https://github.com/microsoft/vcpkg) with `unicorn` and `zydis` (`vcpkg.json` manifest)
- CMake 3.20+ (optional, for CMake / `CMakePresets.json` builds)
- Python 3 (optional, for regression tests / `ctest`)

### Option 1: MSBuild (`KEVLAR.sln`)

Run from this directory (resolves `vcpkg.exe` from `%VCPKG_ROOT%`, `PATH`, `%SystemDrive%\vcpkg\vcpkg.exe`, or the VS2022 bundled `VC\vcpkg\vcpkg.exe`):

```bat
build_kevlar_x64_release.bat
```

Output: `x64\Release\KEVLAR.exe` and `x64\Release\zydis_vm_classifier.exe` (with runtime DLLs copied from `vcpkg_installed\x64-windows\bin\`).

Both `Release|x64` (`/MD`, `/GS`) and `Debug|x64` (`/MDd`, linked against `vcpkg_installed\x64-windows\debug\lib\`) can also be built directly via MSBuild:

```powershell
msbuild KEVLAR.sln /p:Configuration=Release /p:Platform=x64 /m
msbuild KEVLAR.sln /p:Configuration=Debug /p:Platform=x64 /m
```

### Option 2: CMake & `CMakePresets.json`

```powershell
vcpkg install --x-manifest-root=. --x-install-root=vcpkg_installed --triplet=x64-windows
cmake --preset vs2022-x64
cmake --build --preset vs2022-release
```

Available configure presets: `vs2022-x64`, `ninja-release`, `ninja-debug`.
Available build presets: `vs2022-release`, `vs2022-debug`, `ninja-release`, `ninja-debug`.

This builds `Logger`, `PEMapper`, `SymParser`, `KEVLAR`, and `zydis_vm_classifier`.

## Running Tests

Via CTest (runs the C++ unit tests and Python suite against the CMake-built `KEVLAR.exe`):

```powershell
ctest --preset vs2022-release --output-on-failure --parallel 8
```

To run the same build + CTest checks automatically before `git push`:

```powershell
pwsh -NoProfile -File scripts/install-hooks.ps1
```

Or directly via the parallel runner or `unittest`:

```powershell
python tests/run_tests_parallel.py
$env:PYTHONPATH = "tests"
python -m unittest discover -s tests -p "test_kevlar_*.py"
```

## CLI Reference

```text
KEVLAR.exe <driver.sys> [options]
```

| Option | Description |
|---|---|
| `--help`, `-h` | Print usage and exit `0` without creating directories or log files |
| `--version` | Print `KEVLAR 1.0.0` and exit `0` without creating directories or log files |
| `--batch` | Run non-interactively without pausing on exit |
| `--out-dir <dir>` | Output directory for `kevlar.log`, `threads/`, `vfs/`, `vreg/`, and `modreads.tsv` (defaults to executable directory) |
| `--summary-json <path>` | Write JSON telemetry summary (`--json-report <path>` accepted as alias) |
| `--offline` | Offline symbol mode (default; also implies `--batch` and a 2.5s IOCTL wait timeout) |
| `--download-symbols` | Opt in to downloading missing PDBs from symbol servers (offline is the default) |
| `--pdb-cache <dir>` | Custom local PDB cache directory |
| `--cpus <N>` | Override virtual logical CPU count (`1..64`) |
| `--no-tpm` | Emulate a non-TPM host (`TBS_E_TPM_NOT_FOUND`, clears TPM VReg keys) |
| `--max-seconds <N>` | Bound emulation wall-clock time in seconds (`0..86400`) |
| `--max-insns <N>` | Bound executed instruction count (`uint64`) |
| `--profile <path>` | Apply RFC-8259 JSON hardware/CPUID/SMBIOS/OS version profile |
| `--ci-config <path>` | Apply Code Integrity (`CiValidateFileObject`) policy/cert JSON config |
| `--timing-model <path>` | Apply calibrated CPUID/RDTSC timing model JSON |
| `--profile-kstruct <path>` | Record `KPCR`/`ETHREAD`/`EPROCESS`/`IDT`/`KUSD` accesses to JSON |
| `--dump-sysinfo <path>` | Dump mapped system module bases and loaded module list to JSON |
| `--bb-ring <N>` | Record trailing `N` basic blocks in summary JSON (`0..1000000`) |
| `--save-snapshot <dir>` | Save state snapshot (`KSV4`: memory, registers, MSRs, VFS, VReg, metadata sidecars, SHA-256) |
| `--save-snapshot-on-symlink <dir>` | Save live snapshot when `IoCreateSymbolicLink` is invoked |
| `--load-snapshot <dir>` | Restore snapshot instead of running `DriverEntry` |
| `--resume-snapshot` | Continue execution from restored snapshot RIP |
| `--replay-ioctl <json>` | Dispatch scripted IRP, minifilter, WFP, WDF, notify, context, and dirty-page reset ops (`checkpoint_state`, `restore_state`, `dirty_page_stats`) |
| `--watch-drv-writes <lo>:<hi>` | Watch driver state writes within explicit hex/dec RVA range (`hi > lo`) |
| `--test-unload` | Invoke `DriverObject->DriverUnload` after `DriverEntry` / replay |
| `--fast-tcg` | Skip global `UC_HOOK_BLOCK` to enable TCG block chaining |
| `--no-fast-tcg` | Disable TCG block chaining (even under `--backend auto`) |
| `--backend <unicorn\|auto\|whp>` | Select CPU backend (`auto` default: runs on WHP when available with automatic Unicorn handoff, or falls back to Unicorn + auto-`--fast-tcg`; `unicorn` forces Unicorn 2; `whp` requires WHP and fails fast if unavailable or incompatible) |
| `--whp-check` | Dynamically probe Windows Hypervisor Platform (`WinHvPlatform.dll`) capabilities and exit (`0` available, `2` unavailable); JSON includes `supports_local_apic_emulation`, `supports_nested_virt`, `supports_nested_svm`, `nested_svm_smoke_ok`, and `nested_svm_smoke_hr` |
| `--whp-nested <auto\|on\|off>` | AMD Nested SVM L1 trampoline mode on WHP (`auto` default: enabled automatically whenever supported for full hardware MSR/CR3/INVLPG/CR8 interception with zero `0xCC` patching, falling back cleanly to flat WHP on Intel/non-nested hosts; `on` fails fast if unsupported; `off` forces flat WHP) |
| `--whp-insn-traps <auto\|on\|off>` | WHP `0xCC` instruction-trap policy (`auto` default: skipped automatically under Nested SVM; on flat WHP skips high-entropy/packed/RWX exec sections) |
| `--whp-cov-nodes <file>` | Opt-in WHP one-shot `0xCC` coverage node RVAs file (one per line) backed by `DirtyPageTracker` pristine 4 KB page snapshots |
| `--whp-cov-range <lo:hi>` | Opt-in WHP one-shot `0xCC` Zydis BB-head scan RVA range |
| `--whp-cov-out <file>` | Write WHP one-shot node coverage JSON report (`hit_rvas`, `missed_rvas`, `pristine_forked_pages`) |
| `--host-cpuid` | Pass raw host CPUID leaves through instead of the hermetic synthetic CPU baseline |
| `--afl-bitmap <file>` | Write 65,536-byte AFL++ edge coverage bitmap |
| `--coverage-out <file>` | Write sorted edge coverage TSV (`from`, `to`, `hits`) |
| `--coverage-base <file>` | Load baseline coverage TSV and report `new_edges` |
| `--trace <file>` | Record deterministic block execution trace TSV |
| `--check <file>` | Verify execution against baseline trace TSV (exits `1` on divergence) |
| `--poke <rva>=<val>[:<1\|2\|4\|8>]` | Patch driver image bytes before execution (repeatable) |
| `--watch-rva <rva>` | Log hits and GPRs at driver RVA (repeatable) |
| `--stop-rva <rva>` | Stop emulation cleanly when driver RVA is reached |
| `--precreate-event <nt-path>` | Pre-create a signaled named kernel event (repeatable) |
| `--precreate-section <path>[:<sz>]` | Pre-create a named kernel section (repeatable) |
| `--gdb <port>` | Start x86-64 GDB Remote Serial Protocol server on `127.0.0.1:<port>` (`1..65535`) |
| `--host-proc-name <name>` | Override synthetic host process `ImageFileName` used by `fire_process_notify` (default: `client_app.exe`) |
| `--host-proc-path <nt_path>` | Override synthetic host process NT image path (default: `\??\C:\Program Files\App\client_app.exe`) |
| `--diag` | Enable verbose diagnostic memory/read hooks |
| `--no-seh` | Disable SEH dispatch |
| `--modreads` | Log driver reads into system modules (`<out-dir>\modreads.tsv`) |
| `--intel` | Apply generic Intel CPUID spoof |
| `--host-step-simd` | Opt-in native host CPU stepping for unhandled non-privileged SIMD/BMI/FMA opcodes (memory proxied via `InsnMemRead`/`InsnMemWrite`) |
| `--pause` | Pause before starting emulation |

### WHP & Nested SVM Notes

- **Default activation:** Running with default flags (`--backend auto`, `--whp-nested auto`) requires no extra switches on supported AMD hosts — Nested SVM activates automatically whenever `KEVLAR.exe --whp-check` reports `supports_nested_svm: true` and `nested_svm_smoke_ok: true`.
- **Telemetry (`--summary-json`):** `backend.whp_nested_svm` reports whether Nested SVM ran, and `backend.whp_exits` includes `nested_cr3`, `nested_invlpg`, `nested_cr8`, and `nested_vmexit_other` alongside flat WHP exit counters.
- **Performance & trade-offs:** Nested SVM has `0%` pure compute and L0 sentinel/exit overhead vs flat WHP (`~60–75 ms` one-time partition init delta for `LocalApicEmulationMode=XApic` + L1 cold init; `~4.8 µs` per CR8-changing fast-path API via `VMCB.VTpr` reload; inline `MOV CR8` stays native with `0` exits unless a kernel APC is pending).
- **Stealth & platform scope:** `RDMSR 0xC0000080` masks `EFER.SVME` to `0` and SVM instructions (`VMRUN`..`INVLPGA`) inject `#UD` (`0xC000001D`). Intel VT-x/VMX nested virtualization is not implemented; under `--whp-nested auto`, Intel/non-nested hosts transparently fall back to flat WHP (while `--whp-nested on` fails fast).

## Profiles (`--profile`)

Sample profile and timing-model configs are bundled under `profiles/`:
- [`profiles/physical_workstation.json`](profiles/physical_workstation.json) — bare-metal Windows 11 24H2 (`10.0.26100`) workstation baseline (`hypervisor_present: false`).
- [`profiles/vm_guest.json`](profiles/vm_guest.json) — KVM/QEMU Windows 10 22H2 (`10.0.19045`) VM guest (`hypervisor_present: true`, `hypervisor_vendor: "KVMKVMKVM"`).
- [`profiles/timing_models.json`](profiles/timing_models.json) — paired CPUID/RDTSC timing models (`physical_workstation` vs `vm_guest`) for `--timing-model`.

```text
KEVLAR.exe driver.sys --profile profiles/physical_workstation.json --timing-model profiles/timing_models.json
```

Profiles are strictly parsed as RFC-8259 JSON (`MiniJson`) and customize OS version, CPUID leaves/subleaves, CPU vendor/brand strings, hypervisor visibility, and SMBIOS/firmware metadata:

```json
{
  "name": "physical_workstation",
  "os": {
    "major": 10,
    "minor": 0,
    "build": 26100,
    "ubr": 0,
    "product_type": 1,
    "suite_mask": 256
  },
  "cpu_vendor": "AuthenticAMD",
  "cpu_brand": "Generic x64 8-Core Processor",
  "hypervisor_present": false,
  "smbios_manufacturer": "Example Vendor",
  "smbios_product": "Example Workstation",
  "bios_vendor": "Example UEFI BIOS",
  "bios_version": "1.00",
  "bios_date": "01/01/2025",
  "smbios_version": "1.0",
  "smbios_serial": "SN-000001",
  "baseboard_product": "Example Baseboard",
  "baseboard_serial": "BB-000001",
  "cpuid_leaves": {
    "0x1": [10744336, 526336, 1207575043, 395049983]
  }
}
```

Flat OS keys (`os_major`, `os_minor`, `os_build`, `os_ubr`, `product_type`, `suite_mask`) are also accepted and default hermetically to Windows 10/11 `10.0.26100` (workstation, `VER_SUITE_SINGLEUSERTS`).

## Scripted Replay (`--replay-ioctl`)

Pass a strict RFC-8259 JSON file containing an `"ops"` array (or a top-level array of op objects) executed after `DriverEntry` or `--load-snapshot`:

- IRP dispatch: `create`, `close`, `cleanup`, `read`, `write`, `ioctl` (supports `in_hex`, `in_file`, `out_len`, `in_place`, `offset`, `timeout_ms`, `handle_access`, `dump_full_output`, `dump_output_file`, and full explicit Method-NEITHER XXTEA framing via `xxtea_bytes`, `xxtea_rounds`, `xxtea_buf_xor`, `xxtea_pid_xor`, `xxtea_key_word3`).
- Lifecycle & callbacks: `shutdown`, `unload`, `fire_process_notify`, `fire_thread_notify`, `fire_image_notify`, `fire_wdf_device_add`, `fire_ex_callback`, `fire_power_state`, `fire_processor_add`, `fire_set_system_time`.
- Filter Manager: `fire_flt_op`, `flt_connect_port`, `flt_send_message`, `flt_disconnect_port`.
- Networking (WFP): `fire_wfp_classify`.
- Context, memory & diagnostics: `seed_process_context`, `patch_ctx`, `patch_drv`, `watch_drv_writes`, `snapshot_drv_data`, `diff_drv_data`, `trace_mem`, `alloc_usermode`, `dump_mem`, `set_debug_port`, `sleep_ms`.
- Opt-in WHP one-shot node coverage: `--whp-cov-nodes <file>`, `--whp-cov-range <lo:hi>`, `--whp-cov-out <file>` (patches one-shot `0xCC` breakpoints backed by `DirtyPageTracker` pristine 4 KB page snapshots; genuine guest `INT3` instructions still dispatch to SEH).

## Companion Tools: MCP Server, `pdb_layout` & CI

- **Local Python stdio MCP Server (`mcp/`)**: Zero-dependency Python 3.10+ JSON-RPC 2.0 server (`python -m kevlar_mcp` with `PYTHONPATH=mcp`; sample config in [`.mcp.json`](.mcp.json)). Exposes `inspect_driver`, `run_driver` (incl. `backend`, `whp_nested` defaulting to `auto`, `whp_insn_traps`, `host_cpuid`, `no_fast_tcg`, and `whp_cov_{nodes,range,out}`), `wait_run`, `cancel_run`, `get_run`, `list_runs`, `read_run_log`, `search_run_log`, `diff_runs`, `get_coverage_summary`, and `prune_runs`. Set `KEVLAR_MCP_ALLOWLIST` to restrict accessible paths.
- **DIA `pdb_layout` Generator (`tools/pdb_layout/`)**: Uses the Visual Studio DIA SDK to emit `#define GEN_<STRUCT>_SIZE` / `GEN_<STRUCT>_<FIELD>_OFFSET` headers from a local `ntoskrnl.pdb` (built automatically by CMake when DIA SDK is present, or via `tools\pdb_layout\build_pdb_layout.bat`).
- **GitHub Actions CI (`.github/workflows/build.yml`)**: Builds Release x64 on `windows-2022` with cached vcpkg dependencies, runs `ctest --preset vs2022-release --output-on-failure`, and uploads Release artifacts.

## Adding NT Kernel Stubs

1. Implement the handler (`h_MyApi(...)`) in the appropriate subsystem under `KEVLAR/api/<subsystem>/` (or `KEVLAR/host/providers/ntoskrnl_provider.cpp` for small self-contained stubs).
2. Declare the handler in the subsystem header (for `api/*/`).
3. Register the export name via `Provider::AddFuncImpl("MyApi", h_MyApi);` in `KEVLAR/host/providers/ntoskrnl_exports_table.cpp` (or expose `RegisterExports()` / `ResetAll()` from your module and wire them into `KEVLAR/host/providers/ntoskrnl_provider.cpp` for larger API families).
4. Add any new `.cpp`/`.h` files to `KEVLAR/KEVLAR.vcxproj`, `KEVLAR/KEVLAR.vcxproj.filters`, and `CMakeLists.txt`.

## License

MIT — see [LICENSE](LICENSE).
