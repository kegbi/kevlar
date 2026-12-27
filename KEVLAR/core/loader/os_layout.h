#pragma once

#include <cstdint>
#include <cstring>
#include "include/ntoskrnl_struct.h"

namespace OsLayout {

struct KernelOffsets {
    uint32_t MinBuild;
    const char* Label;

    // _EPROCESS offsets
    uint32_t EpUniqueProcessId;
    uint32_t EpActiveProcessLinks;
    uint32_t EpCreateTime;
    uint32_t EpToken;
    uint32_t EpSectionBaseAddress;
    uint32_t EpInheritedFromUniqueProcessId;
    uint32_t EpOwnerProcessId;
    uint32_t EpPeb;
    uint32_t EpDebugPort;
    uint32_t EpWoW64Process;
    uint32_t EpImageFileName;
    uint32_t EpThreadListHead;
    uint32_t EpActiveThreads;
    uint32_t EpProtection;

    // _ETHREAD offsets
    uint32_t EtStartAddress;
    uint32_t EtCid;
    uint32_t EtWin32StartAddress;
    uint32_t EtThreadListEntry;

    // _KPRCB offsets
    uint32_t KprcbLockQueue;

    // True when _EPROCESS matches the Win10/21H2 struct header layout.
    bool MatchesWin10Struct;
};

const KernelOffsets& GetKernelOffsetsForBuild(uint32_t Build);
const KernelOffsets& GetActiveKernelOffsets();

inline uint32_t GetProcessImageFileNameOffset() { return GetActiveKernelOffsets().EpImageFileName; }
inline uint32_t GetProcessActiveLinksOffset() { return GetActiveKernelOffsets().EpActiveProcessLinks; }
inline uint32_t GetProcessThreadListHeadOffset() { return GetActiveKernelOffsets().EpThreadListHead; }
inline uint32_t GetKprcbLockQueueOffset() { return GetActiveKernelOffsets().KprcbLockQueue; }
inline bool IsWin10EprocessLayout() { return GetActiveKernelOffsets().MatchesWin10Struct; }

template <typename T>
inline T ReadField(const void* Base, uint32_t Offset) {
    T Val{};
    if (Base) memcpy(&Val, (const uint8_t*)Base + Offset, sizeof(T));
    return Val;
}

template <typename T>
inline void WriteField(void* Base, uint32_t Offset, const T& Val) {
    if (Base) memcpy((uint8_t*)Base + Offset, &Val, sizeof(T));
}

// _EPROCESS accessors
inline HANDLE GetProcessId(const void* Eproc) {
    return (HANDLE)ReadField<uint64_t>(Eproc, GetActiveKernelOffsets().EpUniqueProcessId);
}
inline void SetProcessId(void* Eproc, uint64_t Pid) {
    WriteField<uint64_t>(Eproc, GetActiveKernelOffsets().EpUniqueProcessId, Pid);
}

inline HANDLE GetParentProcessId(const void* Eproc) {
    return (HANDLE)ReadField<uint64_t>(Eproc, GetActiveKernelOffsets().EpInheritedFromUniqueProcessId);
}
inline void SetParentProcessId(void* Eproc, uint64_t ParentPid) {
    WriteField<uint64_t>(Eproc, GetActiveKernelOffsets().EpInheritedFromUniqueProcessId, ParentPid);
}

inline void SetOwnerProcessId(void* Eproc, uint64_t OwnerPid) {
    WriteField<uint64_t>(Eproc, GetActiveKernelOffsets().EpOwnerProcessId, OwnerPid);
}

inline int64_t GetProcessCreateTime(const void* Eproc) {
    return ReadField<int64_t>(Eproc, GetActiveKernelOffsets().EpCreateTime);
}
inline void SetProcessCreateTime(void* Eproc, int64_t Time100Ns) {
    WriteField<int64_t>(Eproc, GetActiveKernelOffsets().EpCreateTime, Time100Ns);
}

inline _PEB* GetProcessPeb(const void* Eproc) {
    return (_PEB*)ReadField<uint64_t>(Eproc, GetActiveKernelOffsets().EpPeb);
}
inline void SetProcessPeb(void* Eproc, uint64_t PebUc) {
    WriteField<uint64_t>(Eproc, GetActiveKernelOffsets().EpPeb, PebUc);
}

inline _EWOW64PROCESS* GetProcessWoW64(const void* Eproc) {
    return (_EWOW64PROCESS*)ReadField<uint64_t>(Eproc, GetActiveKernelOffsets().EpWoW64Process);
}
inline void SetProcessWoW64(void* Eproc, uint64_t Wow64Uc) {
    WriteField<uint64_t>(Eproc, GetActiveKernelOffsets().EpWoW64Process, Wow64Uc);
}

inline PVOID GetProcessSectionBase(const void* Eproc) {
    return (PVOID)ReadField<uint64_t>(Eproc, GetActiveKernelOffsets().EpSectionBaseAddress);
}
inline void SetProcessSectionBase(void* Eproc, uint64_t BaseUc) {
    WriteField<uint64_t>(Eproc, GetActiveKernelOffsets().EpSectionBaseAddress, BaseUc);
}

inline PVOID GetProcessDebugPort(const void* Eproc) {
    return (PVOID)ReadField<uint64_t>(Eproc, GetActiveKernelOffsets().EpDebugPort);
}
inline void SetProcessDebugPort(void* Eproc, uint64_t PortVal) {
    WriteField<uint64_t>(Eproc, GetActiveKernelOffsets().EpDebugPort, PortVal);
}

inline uint8_t GetProcessProtectionLevel(const void* Eproc) {
    return ReadField<uint8_t>(Eproc, GetActiveKernelOffsets().EpProtection);
}
inline void SetProcessProtectionLevel(void* Eproc, uint8_t Level) {
    WriteField<uint8_t>(Eproc, GetActiveKernelOffsets().EpProtection, Level);
}

inline _EX_FAST_REF* GetProcessTokenRef(void* Eproc) {
    return Eproc ? (_EX_FAST_REF*)((uint8_t*)Eproc + GetActiveKernelOffsets().EpToken) : nullptr;
}

inline char* GetProcessImageFileName(void* Eproc) {
    return Eproc ? (char*)((uint8_t*)Eproc + GetActiveKernelOffsets().EpImageFileName) : nullptr;
}
inline const char* GetProcessImageFileName(const void* Eproc) {
    return Eproc ? (const char*)((const uint8_t*)Eproc + GetActiveKernelOffsets().EpImageFileName) : nullptr;
}
inline void SetProcessImageFileName(void* Eproc, const char* Name) {
    if (!Eproc) return;
    char* Dst = GetProcessImageFileName(Eproc);
    memset(Dst, 0, 15);
    if (!Name) return;
    size_t Len = strlen(Name);
    if (Len > 14) Len = 14;
    memcpy(Dst, Name, Len);
}

inline LIST_ENTRY* GetProcessActiveLinks(void* Eproc) {
    return Eproc ? (LIST_ENTRY*)((uint8_t*)Eproc + GetActiveKernelOffsets().EpActiveProcessLinks) : nullptr;
}
inline const LIST_ENTRY* GetProcessActiveLinks(const void* Eproc) {
    return Eproc ? (const LIST_ENTRY*)((const uint8_t*)Eproc + GetActiveKernelOffsets().EpActiveProcessLinks) : nullptr;
}

inline LIST_ENTRY* GetProcessThreadListHead(void* Eproc) {
    return Eproc ? (LIST_ENTRY*)((uint8_t*)Eproc + GetActiveKernelOffsets().EpThreadListHead) : nullptr;
}

inline void SetProcessActiveThreads(void* Eproc, uint32_t Count) {
    WriteField<uint32_t>(Eproc, GetActiveKernelOffsets().EpActiveThreads, Count);
}

// _ETHREAD accessors
inline HANDLE GetThreadCidProcess(const void* Ethread) {
    return (HANDLE)ReadField<uint64_t>(Ethread, GetActiveKernelOffsets().EtCid);
}
inline HANDLE GetThreadCidThread(const void* Ethread) {
    return (HANDLE)ReadField<uint64_t>(Ethread, GetActiveKernelOffsets().EtCid + 8u);
}
inline void SetThreadCid(void* Ethread, uint64_t Pid, uint64_t Tid) {
    if (!Ethread) return;
    const uint32_t Off = GetActiveKernelOffsets().EtCid;
    WriteField<uint64_t>(Ethread, Off, Pid);
    WriteField<uint64_t>(Ethread, Off + 8u, Tid);
}
inline void SetThreadStartAddress(void* Ethread, uint64_t StartVa) {
    if (!Ethread) return;
    const auto& O = GetActiveKernelOffsets();
    WriteField<uint64_t>(Ethread, O.EtStartAddress, StartVa);
    WriteField<uint64_t>(Ethread, O.EtWin32StartAddress, StartVa);
}

// _KPRCB.LockQueue initializer (17 queued spinlock slots at KPCR + 0x180 + KprcbLockQueue)
void InitKprcbLockQueue(void* KpcrHostBase, uint64_t LockQueueWordsBaseUc);

} // namespace OsLayout
