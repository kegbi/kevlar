#pragma once
#include <cstdint>

namespace FltEcpInfo {
    void RegisterExports();
    void ResetAll();
    void SetCallbackDataEcpList(uint64_t CbdUc, uint64_t EcpListUc);
}
