// SPDX-License-Identifier: MIT Copyright (c) 2025 Thai Son Dinh (sondt)

#include "elf_i386.h"

#include "elf_writer.h"

#include <vector>

namespace ObfuGuard {

unsigned i386_pc_thunk_register(const ElfWriter& w, uint64_t target) {
    // i386 encodes its registers 0..7 in this order. Capstone numbers them differently, so the ModRM field is mapped rather than cast.
    static constexpr unsigned kByNumber[8] = {
        X86_REG_EAX, X86_REG_ECX, X86_REG_EDX, X86_REG_EBX,
        X86_REG_ESP, X86_REG_EBP, X86_REG_ESI, X86_REG_EDI,
    };
    const std::vector<uint8_t> t = w.read(target, 4);
    if (t.size() != 4 || t[0] != 0x8B || (t[1] & 0xC7) != 0x04 || t[2] != 0x24 || t[3] != 0xC3)
        return X86_REG_INVALID;
    return kByNumber[(t[1] >> 3) & 7];
}

} // namespace ObfuGuard
