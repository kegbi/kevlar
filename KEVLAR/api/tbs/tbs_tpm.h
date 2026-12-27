#pragma once

#include "include/common.h"
#include <cstdint>

uint32_t h_Tbsi_GetDeviceInfo(uint32_t Size, PVOID Info);
uint32_t h_Tbsi_Is_Tpm_Present();
uint32_t h_Tbsi_Context_Create(PVOID pContextParams, PVOID* phContext);
uint32_t h_Tbsip_Context_Close(PVOID hContext);
uint32_t h_Tbsip_Cancel_Commands(PVOID hContext);
uint32_t h_Tbsi_Get_TCG_Log(PVOID hContext, PUCHAR pOutputBuf, uint32_t* pOutputBufLen);
uint32_t h_Tbsip_Submit_Command(
    PVOID hContext,
    uint32_t Locality,
    uint32_t Priority,
    const uint8_t* pabCommand,
    uint32_t cbCommand,
    uint8_t* pabResult,
    uint32_t* pcbResult);

namespace TbsTpm {
    void EnsureProvisionedVreg();
    void EnsureNonTpmVreg();
}
