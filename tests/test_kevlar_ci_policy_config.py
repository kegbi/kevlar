#!/usr/bin/env python3
"""Integration tests for 9-arg CiValidateFileObject, configurable CI policies, set_ci_policy, and PE cert extraction."""
from __future__ import annotations

import hashlib
import json
import struct
import sys
import tempfile
import unittest
from pathlib import Path

try:
    from ._synth_pe64 import RAX, RBX, RCX, RDX, R8, R9, R12, R13, Asm64, KevlarTestBase
    from .test_kevlar_cpu_ci_rtl_and_msr_perf import _build_multi_dll_sys, _epilog, _prolog
except ImportError:
    sys.path.insert(0, str(Path(__file__).resolve().parent))
    from _synth_pe64 import RAX, RBX, RCX, RDX, R8, R9, R12, R13, Asm64, KevlarTestBase  # type: ignore[no-redef]
    from test_kevlar_cpu_ci_rtl_and_msr_perf import _build_multi_dll_sys, _epilog, _prolog  # type: ignore[no-redef]


def _der_tlv(buf: bytes, pos: int) -> tuple[int, int, int, bytes]:
    tag = buf[pos]
    length = buf[pos + 1]
    if length & 0x80:
        n = length & 0x7F
        val_len = int.from_bytes(buf[pos + 2 : pos + 2 + n], "big")
        hdr = 2 + n
    else:
        val_len = length
        hdr = 2
    return tag, hdr, val_len, buf[pos : pos + hdr + val_len]


def _host_pe_leaf_tbs_sha256(path: Path) -> str | None:
    """Extract the outer PKCS#7 SignedData leaf certificate TBS SHA-256 directly from PE WIN_CERTIFICATE."""
    raw_pe = path.read_bytes()
    if len(raw_pe) < 0x40 or raw_pe[:2] != b"MZ":
        return None
    pe_off = struct.unpack_from("<I", raw_pe, 0x3C)[0]
    opt = pe_off + 24
    if opt + 2 > len(raw_pe):
        return None
    magic = struct.unpack_from("<H", raw_pe, opt)[0]
    dd = opt + (96 if magic == 0x10B else 112)
    if dd + 5 * 8 > len(raw_pe):
        return None
    sec_off, sec_sz = struct.unpack_from("<II", raw_pe, dd + 4 * 8)
    if not sec_off or sec_sz < 8 or sec_off + 8 > len(raw_pe):
        return None
    dw_len = struct.unpack_from("<I", raw_pe, sec_off)[0]
    if dw_len < 8:
        return None
    pk = raw_pe[sec_off + 8 : min(len(raw_pe), sec_off + dw_len)]
    if not pk:
        return None
    _, cihdr, _, _ = _der_tlv(pk, 0)
    _, ohdr, oval, _ = _der_tlv(pk, cihdr)
    wrap_pos = cihdr + ohdr + oval
    _, whdr, _, _ = _der_tlv(pk, wrap_pos)
    sd_pos = wrap_pos + whdr
    _, sdhdr, _, _ = _der_tlv(pk, sd_pos)
    q = sd_pos + sdhdr
    for _ in range(3):
        _, h, vl, _ = _der_tlv(pk, q)
        q += h + vl
    tag, cshdr, csvl, _ = _der_tlv(pk, q)
    if tag != 0xA0:
        return None
    cp = q + cshdr
    csend = q + cshdr + csvl
    certs: list[tuple[str, bytes, bytes]] = []
    while cp < csend:
        t, chdr, cvl, _ = _der_tlv(pk, cp)
        if t != 0x30:
            break
        _, thdr, _, tbs = _der_tlv(pk, cp + chdr)
        tbs_digest = hashlib.sha256(tbs).hexdigest()
        fp = cp + chdr + thdr
        ftag, fhdr, fvl, _ = _der_tlv(pk, fp)
        if ftag == 0xA0:
            fp += fhdr + fvl
        iss = subj = b""
        for k in range(5):
            _, kh, kvl, rawf = _der_tlv(pk, fp)
            if k == 2:
                iss = rawf
            elif k == 4:
                subj = rawf
            fp += kh + kvl
        certs.append((tbs_digest, iss, subj))
        cp += chdr + cvl
    if not certs:
        return None
    all_issuers = {iss for _, iss, _ in certs if iss}
    return next((d for d, _, subj in certs if subj and subj not in all_issuers), certs[0][0])


def _emit_ci_notify_driver(
    expected_leaf_digest: bytes | None = None,
    expected_root_digest: bytes | None = None,
    expected_status: int | None = None,
    expect_member_count: int | None = None,
) -> bytes:
    """Build a synthetic PE64 driver registering a ProcessNotify callback that invokes 9-arg CiValidateFileObject."""
    dll_imports = {
        "ci.dll": ["CiValidateFileObject", "CiFreePolicyInfo"],
        "ntoskrnl.exe": ["PsSetCreateProcessNotifyRoutineEx", "IoCreateDevice", "IofCompleteRequest"],
    }
    data = bytearray(0x1000)
    dev_name = "\\Device\\CiNotifyTest".encode("utf-16le")
    data[0x200 : 0x200 + len(dev_name)] = dev_name
    # +0x000: PolicyInfo (0x30), +0x030: TimeStampPolicyInfo (0x30)
    # +0x060: SigningTime (8B), +0x070: FileHash (32B), +0x090: HashSize (4B), +0x098: HashAlgId (4B)
    # +0x0A0: LastStatus (4B), +0x0A4: LastMemberCount (4B)
    # +0x100: ExpectedLeafDigest (32B), +0x120: ExpectedRootDigest (32B)
    # +0x140: CallCount (4B), +0x144: MismatchCode (4B; 0xFF if callback never ran)
    struct.pack_into("<I", data, 0x090, 0x40)
    struct.pack_into("<I", data, 0x144, 0xFF)
    if expected_leaf_digest:
        data[0x100 : 0x100 + len(expected_leaf_digest)] = expected_leaf_digest
    if expected_root_digest:
        data[0x120 : 0x120 + len(expected_root_digest)] = expected_root_digest

    def code(a: Asm64, iat: dict[str, int]) -> int:
        # DriverEntry: create device + register proc_cb
        _prolog(a, 0x50)
        a.mov_reg_reg(RBX, RCX)
        a.mov_reg_imm64(RAX, len(dev_name) | ((len(dev_name) + 2) << 16))
        a.mov_rva64_rax(0x31E0)
        a.lea_reg_rva(RAX, 0x3200)
        a.mov_rva64_rax(0x31E8)
        a.mov_reg_reg(RCX, RBX)
        a.xor_reg_reg(RDX)
        a.lea_reg_rva(R8, 0x31E0)
        a.mov_reg_imm64(R9, 0x22)
        a.xor_reg_reg(RAX)
        a.mov_rsp_off_reg(0x20, RAX)
        a.mov_rsp_off_reg(0x28, RAX)
        a.lea_reg_rva(RAX, 0x31F0)
        a.mov_rsp_off_reg(0x30, RAX)
        a.call_iat(iat["IoCreateDevice"])
        a.lea_reg_label(RAX, "mj_dispatch")
        a.emit(b"\x48\x89\x43\x70")
        a.emit(b"\x48\x89\x83\x80\x00\x00\x00")
        a.emit(b"\x48\x89\x83\xE0\x00\x00\x00")

        a.lea_reg_label(RCX, "proc_cb")
        a.xor_reg_reg(RDX)
        a.call_iat(iat["PsSetCreateProcessNotifyRoutineEx"])
        a.xor_reg_reg(RAX)
        _epilog(a, "epilog", 0x50)

        a.label("mj_dispatch")
        _prolog(a, 0x30)
        a.mov_reg_reg(RBX, RDX)
        a.lea_reg_rva(RDX, 0x3144)
        a.emit(b"\x8B\x02")      # eax = MismatchCode (0 = all checks passed)
        a.emit(b"\x89\x43\x30")  # Irp->IoStatus.Status = MismatchCode
        a.emit(b"\x48\xC7\x43\x38\x00\x00\x00\x00")
        a.mov_reg_reg(RCX, RBX)
        a.xor_reg_reg(RDX)
        a.call_iat(iat["IofCompleteRequest"])
        a.lea_reg_rva(RDX, 0x3144)
        a.emit(b"\x8B\x02")
        _epilog(a, "mj_epilog", 0x30)

        # proc_cb(PEPROCESS Process, HANDLE ProcessId, PPS_CREATE_NOTIFY_INFO CreateInfo)
        a.label("proc_cb")
        _prolog(a, 0x60)
        a.emit(b"\x4D\x85\xC0")  # test r8, r8
        a.jz("cb_done")
        a.emit(b"\x49\x8B\x58\x28")  # mov rbx, [r8 + 0x28] (FileObject)
        a.emit(b"\x48\x85\xDB")      # test rbx, rbx
        a.jz("cb_done")
        # Mark callback entered by clearing MismatchCode from 0xFF -> 0
        a.lea_reg_rva(RDX, 0x3144)
        a.emit(b"\xC7\x02\x00\x00\x00\x00")

        # Reset HashSize = 0x40
        a.mov_reg_imm64(RAX, 0x40)
        a.lea_reg_rva(RDX, 0x3090)
        a.emit(b"\x89\x02")  # mov [rdx], eax

        # Call 9-arg CiValidateFileObject
        a.mov_reg_reg(RCX, RBX)
        a.xor_reg_reg(RDX)
        a.xor_reg_reg(R8)
        a.lea_reg_rva(R9, 0x3000)
        a.lea_reg_rva(RAX, 0x3030)
        a.mov_rsp_off_reg(0x20, RAX)
        a.lea_reg_rva(RAX, 0x3060)
        a.mov_rsp_off_reg(0x28, RAX)
        a.lea_reg_rva(RAX, 0x3070)
        a.mov_rsp_off_reg(0x30, RAX)
        a.lea_reg_rva(RAX, 0x3090)
        a.mov_rsp_off_reg(0x38, RAX)
        a.lea_reg_rva(RAX, 0x3098)
        a.mov_rsp_off_reg(0x40, RAX)
        a.call_iat(iat["ci.dll!CiValidateFileObject"])

        # Record LastStatus at +0x0A0 and increment CallCount at +0x140
        a.mov_reg_reg(R12, RAX)
        a.lea_reg_rva(RDX, 0x30A0)
        a.emit(b"\x44\x89\x22")  # mov [rdx], r12d
        a.lea_reg_rva(RDX, 0x3140)
        a.emit(b"\xFF\x02")      # inc dword ptr [rdx]

        # Track mismatches in [0x3144] (fail code)
        if expected_status is not None:
            a.emit(b"\x41\x81\xFC" + struct.pack("<I", expected_status & 0xFFFFFFFF))
            a.jz("_st_ok")
            a.lea_reg_rva(RDX, 0x3144)
            a.emit(b"\xC7\x02\x01\x00\x00\x00")
            a.jmp_label("cb_free")
            a.label("_st_ok")

        # If negative status, skip chain deref
        a.emit(b"\x45\x85\xE4")  # test r12d, r12d
        a.emit(b"\x0F\x88")      # js cb_free (rel32 patched below)
        js_patch = len(a.buf)
        a.emit(b"\x00\x00\x00\x00")

        # Verify PolicyInfo.pCertChainInfo != 0
        a.lea_reg_rva(RDX, 0x3010)
        a.emit(b"\x4C\x8B\x2A")  # mov r13, [rdx] (pCertChainInfo)
        a.emit(b"\x4D\x85\xED")  # test r13, r13
        a.jnz("_hdr_ok")
        a.lea_reg_rva(RDX, 0x3144)
        a.emit(b"\xC7\x02\x05\x00\x00\x00")
        a.jmp_label("cb_free")
        a.label("_hdr_ok")

        # Record NumberOfCertChainMembers at 0x30A4
        a.emit(b"\x41\x8B\x45\x30")  # mov eax, [r13 + 0x30]
        a.lea_reg_rva(RDX, 0x30A4)
        a.emit(b"\x89\x02")
        if expect_member_count is not None:
            a.cmp_eax_imm32(expect_member_count)
            a.jz("_cnt_ok")
            a.lea_reg_rva(RDX, 0x3144)
            a.emit(b"\xC7\x02\x02\x00\x00\x00")
            a.label("_cnt_ok")

        # R12 = PtrToCertChainMembers
        a.emit(b"\x4D\x8B\x65\x28")  # mov r12, [r13 + 0x28]
        a.emit(b"\x4D\x85\xE4")      # test r12, r12
        a.jnz("_mem_ok")
        a.lea_reg_rva(RDX, 0x3144)
        a.emit(b"\xC7\x02\x06\x00\x00\x00")
        a.jmp_label("cb_free")
        a.label("_mem_ok")

        # Compare leaf DigestBuffer (member[0] + 0x08, 32B) with 0x3100 if configured
        if expected_leaf_digest:
            a.lea_reg_rva(RDX, 0x3100)
            for off in range(0, 32, 8):
                a.emit(b"\x49\x8B\x44\x24" + bytes([0x08 + off]))  # mov rax, [r12 + 8 + off]
                a.emit(b"\x48\x3B\x42" + bytes([off]))             # cmp rax, [rdx + off]
                a.jz(f"_leaf_ok_{off}")
                a.lea_reg_rva(R9, 0x3144)
                a.emit(b"\x41\xC7\x01\x03\x00\x00\x00")
                a.label(f"_leaf_ok_{off}")

        # Compare root DigestBuffer (member[1] + 0x08 = +0x80, 32B) with 0x3120 if configured
        if expected_root_digest:
            a.lea_reg_rva(RDX, 0x3120)
            for off in range(0, 32, 8):
                a.emit(b"\x49\x8B\x84\x24" + struct.pack("<I", 0x78 + 0x08 + off))
                a.emit(b"\x48\x3B\x42" + bytes([off]))
                a.jz(f"_root_ok_{off}")
                a.lea_reg_rva(R9, 0x3144)
                a.emit(b"\x41\xC7\x01\x04\x00\x00\x00")
                a.label(f"_root_ok_{off}")

        # Check PolicyInfo.Size == 0x30 and fail if any mismatch code written to [0x3144]
        a.label("cb_free")
        cb_free_pos = len(a.buf)
        struct.pack_into("<i", a.buf, js_patch, cb_free_pos - (js_patch + 4))
        a.lea_reg_rva(RCX, 0x3000)
        a.call_iat(iat["ci.dll!CiFreePolicyInfo"])
        a.lea_reg_rva(RCX, 0x3030)
        a.call_iat(iat["ci.dll!CiFreePolicyInfo"])

        a.label("cb_done")
        a.xor_reg_reg(RAX)
        _epilog(a, "cb_epilog", 0x60)
        return 0x1000

    return _build_multi_dll_sys(dll_imports, code, bytes(data))


def _emit_ci_toggle_driver() -> bytes:
    """Driver recording status of each ProcessNotify CiValidateFileObject call into summary-visible SEH/return."""
    dll_imports = {
        "ci.dll": ["CiValidateFileObject", "CiFreePolicyInfo"],
        "ntoskrnl.exe": ["PsSetCreateProcessNotifyRoutineEx", "IoCreateDevice", "IofCompleteRequest"],
    }
    data = bytearray(0x1000)
    dev_name = "\\Device\\CiToggleTest".encode("utf-16le")
    data[0x200 : 0x200 + len(dev_name)] = dev_name
    struct.pack_into("<I", data, 0x090, 0x40)

    def code(a: Asm64, iat: dict[str, int]) -> int:
        _prolog(a, 0x50)
        a.mov_reg_reg(RBX, RCX)
        # Create device for IOCTL query of last CI status
        a.mov_reg_imm64(RAX, len(dev_name) | ((len(dev_name) + 2) << 16))
        a.mov_rva64_rax(0x31E0)
        a.lea_reg_rva(RAX, 0x3200)
        a.mov_rva64_rax(0x31E8)
        a.mov_reg_reg(RCX, RBX)
        a.xor_reg_reg(RDX)
        a.lea_reg_rva(R8, 0x31E0)
        a.mov_reg_imm64(R9, 0x22)
        a.xor_reg_reg(RAX)
        a.mov_rsp_off_reg(0x20, RAX)
        a.mov_rsp_off_reg(0x28, RAX)
        a.lea_reg_rva(RAX, 0x31F0)
        a.mov_rsp_off_reg(0x30, RAX)
        a.call_iat(iat["IoCreateDevice"])
        a.lea_reg_label(RAX, "mj_dispatch")
        a.emit(b"\x48\x89\x43\x70")                  # IRP_MJ_CREATE
        a.emit(b"\x48\x89\x83\x80\x00\x00\x00")      # IRP_MJ_CLOSE
        a.emit(b"\x48\x89\x83\xE0\x00\x00\x00")      # IRP_MJ_DEVICE_CONTROL

        a.lea_reg_label(RCX, "proc_cb")
        a.xor_reg_reg(RDX)
        a.call_iat(iat["PsSetCreateProcessNotifyRoutineEx"])
        a.xor_reg_reg(RAX)
        _epilog(a, "epilog", 0x50)

        a.label("mj_dispatch")
        _prolog(a, 0x30)
        a.mov_reg_reg(RBX, RDX)  # IRP
        a.lea_reg_rva(RDX, 0x30A0)
        a.emit(b"\x8B\x02")          # eax = LastStatus
        a.emit(b"\x89\x43\x30")      # Irp->IoStatus.Status = LastStatus
        a.emit(b"\x48\xC7\x43\x38\x00\x00\x00\x00")
        a.mov_reg_reg(RCX, RBX)
        a.xor_reg_reg(RDX)
        a.call_iat(iat["IofCompleteRequest"])
        a.lea_reg_rva(RDX, 0x30A0)
        a.emit(b"\x8B\x02")
        _epilog(a, "mj_epilog", 0x30)

        a.label("proc_cb")
        _prolog(a, 0x60)
        a.emit(b"\x4D\x85\xC0")
        a.jz("cb_done")
        a.emit(b"\x49\x8B\x58\x28")  # FileObject
        a.mov_reg_imm64(RAX, 0x40)
        a.lea_reg_rva(RDX, 0x3090)
        a.emit(b"\x89\x02")
        a.mov_reg_reg(RCX, RBX)
        a.xor_reg_reg(RDX)
        a.xor_reg_reg(R8)
        a.lea_reg_rva(R9, 0x3000)
        a.lea_reg_rva(RAX, 0x3030)
        a.mov_rsp_off_reg(0x20, RAX)
        a.lea_reg_rva(RAX, 0x3060)
        a.mov_rsp_off_reg(0x28, RAX)
        a.lea_reg_rva(RAX, 0x3070)
        a.mov_rsp_off_reg(0x30, RAX)
        a.lea_reg_rva(RAX, 0x3090)
        a.mov_rsp_off_reg(0x38, RAX)
        a.lea_reg_rva(RAX, 0x3098)
        a.mov_rsp_off_reg(0x40, RAX)
        a.call_iat(iat["ci.dll!CiValidateFileObject"])
        a.lea_reg_rva(RDX, 0x30A0)
        a.emit(b"\x89\x02")  # LastStatus = eax
        a.lea_reg_rva(RCX, 0x3000)
        a.call_iat(iat["ci.dll!CiFreePolicyInfo"])
        a.lea_reg_rva(RCX, 0x3030)
        a.call_iat(iat["ci.dll!CiFreePolicyInfo"])
        a.label("cb_done")
        a.xor_reg_reg(RAX)
        _epilog(a, "cb_epilog", 0x60)
        return 0x1000

    return _build_multi_dll_sys(dll_imports, code, bytes(data))


@unittest.skipUnless(sys.platform == "win32", "KEVLAR x64 driver emulator runs on Windows")
class TestKevlarCiPolicyConfig(KevlarTestBase):
    def test_ci_config_multi_member_chain_and_watch(self) -> None:
        leaf_hex = "11" * 32
        root_hex = "22" * 32
        sys_bytes = _emit_ci_notify_driver(
            expected_leaf_digest=bytes.fromhex(leaf_hex),
            expected_root_digest=bytes.fromhex(root_hex),
            expected_status=0,
            expect_member_count=2,
        )
        with tempfile.TemporaryDirectory(prefix="kevlar_ci_cfg_") as tmp:
            td = Path(tmp)
            ci_cfg = td / "ci_cfg.json"
            ci_cfg.write_text(json.dumps({
                "extract_host_pe_certs": False,
                "default": {"status": "0xC0000428", "signed": False},
                "rules": [{
                    "match": "client_app.exe",
                    "status": 0,
                    "hash_alg_id": "0x800C",
                    "cert_chain": [
                        {"digest_alg_id": "0x800C", "tbs_sha256": leaf_hex, "subject": "CN=Example Publisher"},
                        {"digest_alg_id": "0x800C", "tbs_sha256": root_hex, "subject": "CN=Example Root"},
                    ],
                }],
            }), encoding="utf-8")
            replay = td / "replay.json"
            replay.write_text(json.dumps({"ops": [
                {"op": "fire_process_notify", "pid": 5100, "image_name": "\\??\\C:\\App\\client_app.exe"},
                {"op": "ioctl", "code": "0x222000"},
            ]}), encoding="utf-8")
            cp, summary = self.run_kevlar(
                td,
                sys_bytes,
                extra_args=["--ci-config", str(ci_cfg), "--replay-ioctl", str(replay)],
            )
            self.assertEqual(cp.returncode, 0, cp.stdout + "\n" + cp.stderr)
            self.assertEqual(summary.get("driver_entry_status"), "0x0")
            self.assertEqual(summary.get("seh_count", 0), 0)
            ioctls = [r for r in summary.get("ioctl_replay_results", []) if r.get("op") == "ioctl"]
            self.assertEqual(len(ioctls), 1)
            self.assertEqual(ioctls[0]["status"], "0x0", f"mismatch code={ioctls[0]}")

    def test_set_ci_policy_replay_op_toggles_status(self) -> None:
        sys_bytes = _emit_ci_toggle_driver()
        with tempfile.TemporaryDirectory(prefix="kevlar_ci_toggle_") as tmp:
            td = Path(tmp)
            replay = td / "replay.json"
            replay.write_text(json.dumps({"ops": [
                {"op": "set_ci_policy", "match": "client_app.exe", "status": 0, "tbs_sha256": "aa" * 32},
                {"op": "fire_process_notify", "pid": 5200, "image_name": "\\??\\C:\\App\\client_app.exe"},
                {"op": "ioctl", "code": "0x222000"},
                {"op": "set_ci_policy", "match": "client_app.exe", "status": "0xC0000428", "signed": False},
                {"op": "fire_process_notify", "pid": 5201, "image_name": "\\??\\C:\\App\\client_app.exe"},
                {"op": "ioctl", "code": "0x222000"},
            ]}), encoding="utf-8")
            cp, summary = self.run_kevlar(td, sys_bytes, extra_args=["--replay-ioctl", str(replay)])
            self.assertEqual(cp.returncode, 0, cp.stdout + "\n" + cp.stderr)
            replays = summary.get("ioctl_replay_results", [])
            ioctls = [r for r in replays if r.get("op") == "ioctl"]
            self.assertEqual(len(ioctls), 2, f"replays={replays}")
            self.assertEqual(ioctls[0]["status"], "0x0")
            self.assertEqual(ioctls[1]["status"], "0xc0000428")

    def test_profile_ci_section_and_host_pe_cert_extraction(self) -> None:
        # Pick a standard embedded-signed Windows PE whose primary PKCS#7 matches Get-AuthenticodeSignature
        # (some system DLLs carry a separate catalog/nested signature that overrides the outer WIN_CERTIFICATE).
        candidate = next(
            (Path(p) for p in (r"C:\Windows\System32\ci.dll", r"C:\Windows\System32\drivers\fltmgr.sys") if Path(p).is_file()),
            None,
        )
        if candidate is None:
            self.skipTest("No signed Windows system PE found")
        expected_tbs = _host_pe_leaf_tbs_sha256(candidate)
        if not expected_tbs:
            self.skipTest(f"{candidate} has no Authenticode signature")

        sys_bytes = _emit_ci_toggle_driver()
        with tempfile.TemporaryDirectory(prefix="kevlar_ci_prof_") as tmp:
            td = Path(tmp)
            profile = td / "profile.json"
            profile.write_text(json.dumps({
                "name": "ci_test_profile",
                "ci": {
                    "rules": [{"match": "signed_probe.exe", "cert_file": str(candidate), "status": 0}],
                },
            }), encoding="utf-8")
            replay = td / "replay.json"
            replay.write_text(json.dumps({"ops": [
                {"op": "fire_process_notify", "pid": 5300, "image_name": "\\??\\C:\\App\\signed_probe.exe"},
                {"op": "ioctl", "code": "0x222000"},
            ]}), encoding="utf-8")
            cp, summary = self.run_kevlar(
                td,
                sys_bytes,
                extra_args=["--profile", str(profile), "--replay-ioctl", str(replay)],
            )
            self.assertEqual(cp.returncode, 0, cp.stdout + "\n" + cp.stderr)
            ioctls = [r for r in summary.get("ioctl_replay_results", []) if r.get("op") == "ioctl"]
            self.assertEqual(len(ioctls), 1)
            self.assertEqual(ioctls[0]["status"], "0x0")

        # Also validate exact TBS SHA-256 byte equality inside guest memory via _emit_ci_notify_driver
        sys_bytes_exact = _emit_ci_notify_driver(expected_leaf_digest=bytes.fromhex(expected_tbs), expected_status=0)
        with tempfile.TemporaryDirectory(prefix="kevlar_ci_exact_") as tmp:
            td = Path(tmp)
            ci_cfg = td / "ci.json"
            ci_cfg.write_text(json.dumps({
                "rules": [{"match": "signed_probe.exe", "cert_file": str(candidate)}],
            }), encoding="utf-8")
            replay = td / "replay.json"
            replay.write_text(json.dumps({"ops": [
                {"op": "fire_process_notify", "pid": 5301, "image_name": "\\??\\C:\\App\\signed_probe.exe"},
                {"op": "ioctl", "code": "0x222000"},
            ]}), encoding="utf-8")
            cp, summary = self.run_kevlar(
                td,
                sys_bytes_exact,
                extra_args=["--ci-config", str(ci_cfg), "--replay-ioctl", str(replay)],
            )
            self.assertEqual(cp.returncode, 0, cp.stdout + "\n" + cp.stderr)
            self.assertEqual(summary.get("seh_count", 0), 0)
            ioctls = [r for r in summary.get("ioctl_replay_results", []) if r.get("op") == "ioctl"]
            self.assertEqual(len(ioctls), 1)
            self.assertEqual(ioctls[0]["status"], "0x0", f"exact TBS mismatch={ioctls[0]}")

    def test_prefer_nested_signature_extracts_nested_leaf(self) -> None:
        candidate = Path(r"C:\Windows\System32\ci.dll")
        if not candidate.is_file():
            self.skipTest("ci.dll not present")
        raw_pe = candidate.read_bytes()
        pe_off = struct.unpack_from("<I", raw_pe, 0x3C)[0]
        opt = pe_off + 24
        magic = struct.unpack_from("<H", raw_pe, opt)[0]
        dd = opt + (96 if magic == 0x10B else 112)
        sec_off, sec_sz = struct.unpack_from("<II", raw_pe, dd + 4 * 8)
        if not sec_off or sec_sz < 8:
            self.skipTest("ci.dll has no embedded security directory")
        dw_len = struct.unpack_from("<I", raw_pe, sec_off)[0]
        pk = raw_pe[sec_off + 8 : sec_off + dw_len]
        nested_oid = bytes.fromhex("060a2b060104018237020401")
        oid_pos = pk.find(nested_oid)
        if oid_pos == -1:
            self.skipTest("ci.dll has no nested signature")

        def _tlv(buf: bytes, pos: int) -> tuple[int, int, int, int]:
            tag, hdr, vl, _ = _der_tlv(buf, pos)
            return tag, pos, hdr, pos + hdr + vl

        _, _, shdr, _ = _tlv(pk, oid_pos + len(nested_oid))
        ci_pos = oid_pos + len(nested_oid) + shdr
        _, _, cihdr, ciend = _tlv(pk, ci_pos)
        _, _, _, oend = _tlv(pk, ci_pos + cihdr)
        _, _, whdr, _ = _tlv(pk, oend)
        _, _, sdhdr, _ = _tlv(pk, oend + whdr)
        q = oend + whdr + sdhdr
        for _ in range(3):
            _, _, _, q = _tlv(pk, q)
        _, _, cshdr, csend = _tlv(pk, q)
        cp = q + cshdr
        certs: list[tuple[bytes, bytes, bytes]] = []
        while cp < csend:
            tag, cpos, chdr, cend = _tlv(pk, cp)
            if tag != 0x30:
                break
            _, tpos, thdr, tend = _tlv(pk, cpos + chdr)
            tbs_digest = hashlib.sha256(pk[tpos:tend]).digest()
            fp = tpos + thdr
            ftag, _, _, fend = _tlv(pk, fp)
            if ftag == 0xA0:
                fp = fend
            iss = subj = b""
            for k in range(5):
                _, fpos, _, fend = _tlv(pk, fp)
                if k == 2:
                    iss = pk[fpos:fend]
                elif k == 4:
                    subj = pk[fpos:fend]
                fp = fend
            certs.append((tbs_digest, iss, subj))
            cp = cend
        if not certs:
            self.skipTest("no certs parsed from nested SignedData")
        all_issuers = {iss for _, iss, _ in certs if iss}
        leaf_digest = next((d for d, _, subj in certs if subj and subj not in all_issuers), certs[0][0])

        outer_tbs = _host_pe_leaf_tbs_sha256(candidate)
        if outer_tbs:
            self.assertNotEqual(leaf_digest.hex(), outer_tbs)

        sys_bytes = _emit_ci_notify_driver(expected_leaf_digest=leaf_digest, expected_status=0)
        with tempfile.TemporaryDirectory(prefix="kevlar_ci_nested_") as tmp:
            td = Path(tmp)
            ci_cfg = td / "ci.json"
            ci_cfg.write_text(json.dumps({
                "rules": [{"match": "nested_probe.exe", "cert_file": str(candidate), "prefer_nested_signature": True}],
            }), encoding="utf-8")
            replay = td / "replay.json"
            replay.write_text(json.dumps({"ops": [
                {"op": "fire_process_notify", "pid": 5302, "image_name": "\\??\\C:\\App\\nested_probe.exe"},
                {"op": "ioctl", "code": "0x222000"},
            ]}), encoding="utf-8")
            cp, summary = self.run_kevlar(
                td,
                sys_bytes,
                extra_args=["--ci-config", str(ci_cfg), "--replay-ioctl", str(replay)],
            )
            self.assertEqual(cp.returncode, 0, cp.stdout + "\n" + cp.stderr)
            self.assertEqual(summary.get("seh_count", 0), 0)
            ioctls = [r for r in summary.get("ioctl_replay_results", []) if r.get("op") == "ioctl"]
            self.assertEqual(len(ioctls), 1)
            self.assertEqual(ioctls[0]["status"], "0x0", f"nested leaf TBS mismatch={ioctls[0]}")


if __name__ == "__main__":
    unittest.main()
