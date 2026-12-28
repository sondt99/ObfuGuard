// SPDX-License-Identifier: MIT Copyright (c) 2025 Thai Son Dinh (sondt)

#pragma once
#include <cstdint>

#include <capstone/capstone.h>

namespace ObfuGuard {

class ElfWriter;

// Whether the four bytes at `target` are the thunk an i386 compiler calls to learn its own address, and if so which register it leaves it in.
//
// Four bytes: `mov (%esp), reg` then `ret`. The ModRM byte names the destination register and a SIB-escaped [esp], so the shape is the opcode, the addressing mode and the return. Which register it writes is in that same ModRM byte, and is returned, because the add that follows has to be adding to that one and not to some other.
//
// X86_REG_INVALID means the bytes are something else, and then nothing about the call needs repairing.
[[nodiscard]] unsigned i386_pc_thunk_register(const ElfWriter& w, uint64_t target);

} // namespace ObfuGuard
