#pragma once

#include <cstdint>
#include <string>
#include <type_traits>
#include <unordered_map>
#include <shared_mutex>
#include <vector>

namespace Provider {

    namespace Detail {
        template <typename Ret>
        constexpr uint8_t ComputeRetWidth() {
            if constexpr (std::is_void_v<Ret>) {
                return 0;
            } else {
                return (uint8_t)(sizeof(Ret) >= 8 ? 8 : sizeof(Ret));
            }
        }

        template <typename T>
        struct FnReturnWidth {
            static constexpr uint8_t value = 8;
        };

        template <typename Ret, typename... Args>
        struct FnReturnWidth<Ret(*)(Args...)> {
            static constexpr uint8_t value = ComputeRetWidth<Ret>();
        };

        template <typename Ret, typename... Args>
        struct FnReturnWidth<Ret(*)(Args..., ...)> {
            static constexpr uint8_t value = ComputeRetWidth<Ret>();
        };

        template <typename Class, typename Ret, typename... Args>
        struct FnReturnWidth<Ret(Class::*)(Args...) const> {
            static constexpr uint8_t value = ComputeRetWidth<Ret>();
        };
    } // namespace Detail

    extern std::unordered_map<std::string, PVOID> function_providers;
    extern std::unordered_map<PVOID, uint8_t> hook_return_widths;
    extern std::unordered_map<std::string, PVOID> passthrough_provider_cache;
    extern std::unordered_map<std::string, PVOID> data_providers;
    extern std::unordered_map<std::string, size_t> data_export_sizes;
    extern std::vector<std::pair<uintptr_t, size_t>> export_data_range;
    extern std::shared_mutex ProviderLock;

    uintptr_t FindFuncImpl(uintptr_t ptr);
    uintptr_t FindDataImpl(uintptr_t ptr);

    uintptr_t AddFuncImplRaw(const char* nameFunc, PVOID hookFunc, uint8_t retWidth = 8);
    uint8_t GetHookReturnWidth(PVOID hookFunc);

    inline uintptr_t AddFuncImpl(const char* nameFunc, PVOID hookFunc) {
        return AddFuncImplRaw(nameFunc, hookFunc, 8);
    }

    template <typename F>
        requires (!std::is_same_v<std::decay_t<F>, PVOID>)
    inline uintptr_t AddFuncImpl(const char* nameFunc, F hookFunc) {
        using D = std::decay_t<F>;
        if constexpr (std::is_pointer_v<D> && std::is_function_v<std::remove_pointer_t<D>>) {
            return AddFuncImplRaw(nameFunc, (PVOID)hookFunc, Detail::FnReturnWidth<D>::value);
        } else {
            auto FnPtr = +hookFunc;
            return AddFuncImplRaw(
                nameFunc, (PVOID)FnPtr, Detail::FnReturnWidth<decltype(&D::operator())>::value);
        }
    }

    uintptr_t AddDataImpl(const char* nameExport, PVOID hookExport, size_t exportSize);

    uint64_t unimplemented_stub();
    bool IsSafeNtdllPassthrough(const char* nameFunc);
}; // namespace Provider