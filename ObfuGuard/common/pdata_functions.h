// SPDX-License-Identifier: MIT
// Copyright (c) 2025 Thai Son Dinh (sondt)

#pragma once
#include "function_info.h"
#include "../pe/pe.h"

#include <cstdint>
#include <vector>

namespace ObfuGuard {

// Function discovery from the exception directory instead of a PDB.
//
// On x64 every non-leaf function must have a RUNTIME_FUNCTION, and that entry
// carries exactly what the engines need: Begin and End, i.e. address and size.
// The PDB is still the better source -- it names functions, which is what the
// blacklist matches on, and it covers leaves that carry no unwind data -- but it
// is not the only one, and requiring it has two costs:
//
//   * a stripped binary, or one whose PDB was not shipped, cannot be processed
//     at all, even though the information is sitting in the file; and
//   * reading a PDB means DbgHelp, which is the single genuinely Windows-only
//     dependency in this tool.
//
// Names are synthesised as "sub_<rva>", so name-based blacklisting degrades to
// nothing. Callers that rely on the blacklist must say so to the user.
[[nodiscard]] std::vector<FunctionInfo> functions_from_pdata(pe64& pe);

} // namespace ObfuGuard
