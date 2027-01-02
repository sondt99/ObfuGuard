// SPDX-License-Identifier: MIT Copyright (c) 2025 Thai Son Dinh (sondt)

#pragma once
#include <cstddef>
#include <cstdint>
#include <vector>

#include "elf_arm32.h"
#include "elf_arm32_flow.h"

namespace ObfuGuard {

class ElfWriter;

namespace arm32 {

// Where a function is, which set it is written in, and the index entry that says how to unwind it.
struct Function {
    const ExidxEntry* entry = nullptr;
    uint64_t start = 0, size = 0;       // to the next function, or to the end of what the entry covers
    Mode mode = Mode::Unknown;
};

// The functions of an image.
//
// The index has one entry for a run of neighbours that unwind alike, because the linker folds entries that say the same, so it names the first of them and not the rest: a thousand functions of libconscrypt_jni and four thousand of libjingle_peerconnection are inside an entry that starts with another. And it does not say which set any of them is in.
//
// Three things in the image say both, and none of them is a guess. A symbol has the set in its low bit, and so does a pointer the loader fills in. And a call names where it goes and changes the set or not, so following the code from every function already found finds the ones it calls. What is still without a set after that is read both ways, and one reading has to fail.
struct Functions {
    std::vector<Function> all;          // in address order
    Landmarks known;
};

[[nodiscard]] Functions find_functions(const Decoders& d, const ElfWriter& w, const ArmExidxIndex& idx);

} // namespace arm32
} // namespace ObfuGuard
