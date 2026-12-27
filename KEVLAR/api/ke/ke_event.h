#pragma once
#include "include/common.h"

void h_KeInitializeEvent(_KEVENT* Event, _EVENT_TYPE Type, BOOLEAN State);
LONG h_KeSetEvent(_KEVENT* Event, LONG Increment, BOOLEAN Wait);
LONG h_KeResetEvent(_KEVENT* Event);
void h_KeClearEvent(_KEVENT* Event);
LONG h_KeReadStateEvent(_KEVENT* Event);
NTSTATUS h_KeWaitForSingleObject(PVOID Object, void* WaitReason, void* WaitMode, BOOLEAN Alertable, PLARGE_INTEGER Timeout);
NTSTATUS h_KeWaitForMutextObject(PVOID Object, void* WaitReason, void* WaitMode, BOOLEAN Alertable, PLARGE_INTEGER Timeout);
NTSTATUS h_KeWaitForMultipleObjects(ULONG Count, PVOID Object[], uint32_t WaitType, _KWAIT_REASON WaitReason, uint32_t WaitMode, BOOLEAN Alertable, PLARGE_INTEGER Timeout, _KWAIT_BLOCK* WaitBlockArray);
NTSTATUS h_ZwCreateEvent(PHANDLE EventHandle, ACCESS_MASK DesiredAccess, OBJECT_ATTRIBUTES* ObjectAttributes, uint32_t EventType, BOOLEAN InitialState);
NTSTATUS h_ZwSetEvent(HANDLE EventHandle, PLONG PreviousState);
NTSTATUS h_ZwResetEvent(HANDLE EventHandle, PLONG PreviousState);
NTSTATUS h_ZwClearEvent(HANDLE EventHandle);
NTSTATUS h_ZwWaitForSingleObject(HANDLE Handle, BOOLEAN Alertable, PLARGE_INTEGER Timeout);
