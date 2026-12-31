#pragma once

#include <cstddef>
#include <cstdint>
#include <cstring>
#include <type_traits>

namespace KevlarMem {

template <typename T>
inline T ReadLe(const void* Ptr) noexcept {
    static_assert(std::is_trivially_copyable_v<T>, "ReadLe requires trivially copyable T");
    T Val{};
    std::memcpy(&Val, Ptr, sizeof(T));
    return Val;
}

template <typename T>
inline void WriteLe(void* Ptr, T Val) noexcept {
    static_assert(std::is_trivially_copyable_v<T>, "WriteLe requires trivially copyable T");
    std::memcpy(Ptr, &Val, sizeof(T));
}

template <typename T>
inline T ReadLeAt(const void* Base, size_t Offset) noexcept {
    return ReadLe<T>(static_cast<const uint8_t*>(Base) + Offset);
}

template <typename T>
inline void WriteLeAt(void* Base, size_t Offset, T Val) noexcept {
    WriteLe<T>(static_cast<uint8_t*>(Base) + Offset, Val);
}

} // namespace KevlarMem

using KevlarMem::ReadLe;
using KevlarMem::WriteLe;
using KevlarMem::ReadLeAt;
using KevlarMem::WriteLeAt;
