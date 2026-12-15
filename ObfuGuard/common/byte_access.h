// SPDX-License-Identifier: MIT
// Copyright (c) 2025 Thai Son Dinh (sondt)

#pragma once

#include <cstdint>
#include <cstring>
#include <type_traits>

namespace ObfuGuard {

// Reading or writing a multi-byte value through a cast pointer into an
// instruction buffer is undefined behaviour: x86 machine code packs
// displacements and immediates at whatever offset the encoding puts them, so
// the address is almost never suitably aligned for the type. UBSan reports it
// as "load of misaligned address ... which requires 4 byte alignment", and a
// compiler is entitled to assume the alignment it was promised and optimise
// accordingly -- which is the kind of bug that appears when the optimiser
// changes, not when the code does.
//
// std::memcpy is the standard way to say "these bytes are that value". It is
// not a function call in the generated code: every compiler folds a
// fixed-size memcpy of a scalar into a single unaligned load or store.

template <typename T>
[[nodiscard]] inline T load_le(const void* src) noexcept {
    static_assert(std::is_trivially_copyable_v<T>, "load_le needs a trivially copyable type");
    T value;
    std::memcpy(&value, src, sizeof(T));
    return value;
}

template <typename T>
inline void store_le(void* dst, T value) noexcept {
    static_assert(std::is_trivially_copyable_v<T>, "store_le needs a trivially copyable type");
    std::memcpy(dst, &value, sizeof(T));
}

// A relative displacement is signed; the address it adjusts is not. Adding a
// negative displacement has to walk backwards, which is modular arithmetic on
// the unsigned value -- well defined, intended, and invisible unless it is
// written down. Sign-extend first, then reinterpret: narrowing the address or
// widening the displacement the other way round would both lose the sign.
template <typename T>
[[nodiscard]] constexpr uint64_t as_offset(T displacement) noexcept {
    static_assert(std::is_integral_v<T>, "as_offset needs an integral displacement");
    return static_cast<uint64_t>(static_cast<int64_t>(displacement));
}

}  // namespace ObfuGuard
