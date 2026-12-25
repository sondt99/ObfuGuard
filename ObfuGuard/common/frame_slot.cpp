// SPDX-License-Identifier: MIT Copyright (c) 2025 Thai Son Dinh (sondt)

#include "frame_slot.h"
#include "byte_access.h"
#include "unwind_codes.h"

#include "Zydis/Zydis.h"

#include <cstdlib>
#include <cstring>
#include <string>

namespace ObfuGuard {
namespace {

constexpr uint8_t UNWIND_FLAG_EHANDLER = 0x1;
constexpr uint8_t UNWIND_FLAG_UHANDLER = 0x2;
constexpr uint8_t UNWIND_FLAG_CHAININFO = 0x4;
constexpr uint8_t UNWIND_INFO_HEADER_SIZE = 4;
constexpr uint8_t UNWIND_INFO_VERSION_MASK = 0x07;
constexpr uint8_t UNWIND_INFO_FLAGS_SHIFT = 3;

// The slot the dispatcher gets, and the amount every allocation grows by. 16 keeps the 16-byte stack alignment the ABI requires at every call.
constexpr uint32_t kSlotBytes = 16;

// `sub rsp, imm8` must stay `sub rsp, imm8`: a widened immediate lengthens the prologue, and every unwind-code offset after it would then be wrong.
constexpr uint32_t kMaxImm8 = 127;

FrameSlotPlan refuse(const char* why) {
    FrameSlotPlan plan;
    plan.reason = why;
    return plan;
}

} // namespace

std::vector<uint8_t> widen_unwind_alloc(pe64& pe, uint32_t unwind_rva, uint32_t frame,
                                        uint32_t extra) {
    std::vector<uint8_t>* buffer = pe.get_buffer();
    if (!buffer || unwind_rva == 0)
        return {};
    const uint8_t* image = buffer->data();
    const std::size_t image_size = buffer->size();
    if (static_cast<std::size_t>(unwind_rva) + UNWIND_INFO_HEADER_SIZE > image_size)
        return {};

    const uint8_t code_count = image[unwind_rva + 2];
    // The block is header + codes, and the codes array is padded to an even count so the whole thing stays 4-byte aligned.
    const std::size_t padded = (static_cast<std::size_t>(code_count) + 1u) & ~std::size_t{1};
    const std::size_t total = UNWIND_INFO_HEADER_SIZE + padded * UNWIND_CODE_BYTES;
    if (static_cast<std::size_t>(unwind_rva) + total > image_size)
        return {};

    std::vector<uint8_t> block(image + unwind_rva, image + unwind_rva + total);
    uint8_t* codes = block.data() + UNWIND_INFO_HEADER_SIZE;

    // Two things change. The allocation is bigger. And a register saved at or above the old frame -- MSVC keeps up to four of them in the 32 bytes the caller leaves for the function called -- is as far from the caller as it ever was, so it is now that much further from rsp. The operand of the `mov` that saves it moves by the same rule in the flattener. Changing the first and not the second gave an unwinder that found the frame, found the return address, and then restored rbx from sixteen bytes below where it had been put.
    int widened = 0;
    bool fits = true;
    const uint8_t version = static_cast<uint8_t>(block[0] & UNWIND_INFO_VERSION_MASK);
    const auto move_save = [&](const UnwindCode& code, uint32_t unit) {
        uint8_t* payload = codes + (code.slot + 1) * UNWIND_CODE_BYTES;
        const uint32_t at = unit == 1 ? load_le<uint32_t>(payload) : load_le<uint16_t>(payload) * unit;
        if (at < frame)
            return;
        const uint64_t moved = (static_cast<uint64_t>(at) + extra) / unit;
        if (unit == 1) {
            fits = fits && moved <= UINT32_MAX;
            store_le<uint32_t>(payload, static_cast<uint32_t>(moved));
        } else {
            fits = fits && moved <= UINT16_MAX;
            store_le<uint16_t>(payload, static_cast<uint16_t>(moved));
        }
    };
    const bool readable = for_each_unwind_code(codes, code_count, version, [&](const UnwindCode& code) {
        switch (code.op) {
        case UWOP_SAVE_NONVOL:     move_save(code, 8); return;
        case UWOP_SAVE_XMM128:     move_save(code, 16); return;
        case UWOP_SAVE_NONVOL_FAR:
        case UWOP_SAVE_XMM128_FAR: move_save(code, 1); return;
        case UWOP_ALLOC_SMALL:     break;
        default:                   return;
        }
        const uint32_t bytes = (static_cast<uint32_t>(code.info) + 1u) * 8u + extra;
        if (bytes % 8u != 0u || bytes < 8u || bytes > 128u) {
            fits = false;
            return;
        }
        codes[code.slot * UNWIND_CODE_BYTES + 1] = static_cast<uint8_t>(
            (((bytes / 8u) - 1u) << 4) | UWOP_ALLOC_SMALL);
        ++widened;
    });
    if (!readable || !fits || widened != 1)
        return {};
    return block;
}

bool frame_slot_enabled() {
#if defined(_MSC_VER)
    char* raw = nullptr;
    size_t len = 0;
    const bool present = _dupenv_s(&raw, &len, "OBFUGUARD_CFF_FRAME") == 0 && raw != nullptr;
    const std::string text = present ? std::string(raw) : std::string();
    std::free(raw);
#else
    const char* raw = std::getenv("OBFUGUARD_CFF_FRAME");
    const std::string text = raw ? std::string(raw) : std::string();
#endif
    // On by default. Off with OBFUGUARD_CFF_FRAME=0.
    //
    // It was opt-in while it was unproven, which was the right way round: a frame described wrongly does not fail in a test run, it fails the first time a customer's binary throws. What changed is the evidence -- see the table in frame_slot.h -- and leaving it off by default now would mean shipping an engine that flattens 4 functions out of 416 when it can safely flatten 250.
    return !(text == "0" || text == "false" || text == "no" || text == "off");
}

FrameSlotPlan plan_frame_slot(pe64& pe, const UnwindIndex& idx,
                              uint32_t func_rva, uint32_t func_size) {
    if (idx.malformed())
        return refuse("the exception directory is present but unreadable");
    const UnwindIndex::Entry* entry = idx.find(func_rva);
    if (!entry)
        return refuse("no RUNTIME_FUNCTION starts here");

    // The rules that apply to any engine moving this function, checked here too rather than trusted to the caller. The admission path in eligibility.cpp reached this function only because the unwind gate had already said no, and it is far too easy -- it happened -- to let that path skip the gates that run after it.
    //
    // has_inner_entry is the one that bit: on Windows, function bounds come from the PDB, which reports a function and its chained continuations as ONE range, while .pdata keeps them separate. Flattening the whole range then rewrites bytes that a separate chained RUNTIME_FUNCTION still describes. 64 of 75 programs, and invisible on Linux, where discovery falls back to .pdata and never offers the merged range.
    if (idx.has_inner_entry(func_rva, func_size))
        return refuse("another RUNTIME_FUNCTION starts inside this function");
    if (idx.is_inside_other_entry(func_rva))
        return refuse("this address lies inside another function's range");
    if (idx.classify(func_rva) == UnwindClass::Malformed)
        return refuse("malformed unwind info");

    std::vector<uint8_t>* buffer = pe.get_buffer();
    if (!buffer)
        return refuse("image buffer unavailable");
    const uint8_t* image = buffer->data();
    const std::size_t image_size = buffer->size();

    if (static_cast<std::size_t>(entry->unwind_rva) + UNWIND_INFO_HEADER_SIZE > image_size)
        return refuse("UNWIND_INFO header outside the image");

    const uint8_t* ui = image + entry->unwind_rva;
    const uint8_t flags = static_cast<uint8_t>(ui[0] >> UNWIND_INFO_FLAGS_SHIFT);
    const uint8_t prolog_size = ui[1];
    const uint8_t code_count = ui[2];
    const uint8_t frame_reg = static_cast<uint8_t>(ui[3] & 0x0F);

    if (flags & UNWIND_FLAG_CHAININFO)
        return refuse("chained unwind info");
    if (flags & (UNWIND_FLAG_EHANDLER | UNWIND_FLAG_UHANDLER))
        return refuse("exception or termination handler");
    if (code_count == 0)
        return refuse("no prolog codes: already flattenable without a frame slot");
    if (frame_reg != 0)
        return refuse("frame pointer (UWOP_SET_FPREG)");

    if (static_cast<std::size_t>(entry->unwind_rva) + UNWIND_INFO_HEADER_SIZE +
            static_cast<std::size_t>(code_count) * UNWIND_CODE_BYTES > image_size)
        return refuse("unwind codes outside the image");

    const uint8_t version = static_cast<uint8_t>(ui[0] & UNWIND_INFO_VERSION_MASK);
    uint32_t alloc_size = 0;
    int allocs = 0;
    const char* unsupported = nullptr;
    const bool readable = for_each_unwind_code(
        ui + UNWIND_INFO_HEADER_SIZE, code_count, version, [&](const UnwindCode& code) {
            switch (code.op) {
            case UWOP_ALLOC_SMALL:
                ++allocs;
                alloc_size = (static_cast<uint32_t>(code.info) + 1u) * 8u;
                break;
            case UWOP_SET_FPREG:
                unsupported = "frame pointer (UWOP_SET_FPREG)";
                break;
            case UWOP_ALLOC_LARGE:
                unsupported = "alloc large (sub rsp, imm32)";
                break;
            case UWOP_SAVE_XMM_OR_EPILOG:
            case UWOP_SAVE_XMM_FAR_OR_SPARE:
                // In version 2 these say how long the epilogue is and how far each one ends from the end of the function, and the unwinder takes their word for it instead of reading the code. Flattening puts blocks and jumps between the epilogues and the end, so in the copy they would name bytes that are something else.
                unsupported = version == 1 ? "an unwind code no released compiler writes"
                                           : "epilogues described by their distance from the end";
                break;
            default:
                break;
            }
        });
    // Before anything the walk found, because a walk that failed may have been reading payload as operations.
    if (!readable)
        return refuse("unwind codes that cannot be read to their end");
    if (unsupported)
        return refuse(unsupported);
    if (allocs != 1)
        return refuse("not exactly one UWOP_ALLOC_SMALL");
    if (alloc_size + kSlotBytes > kMaxImm8)
        return refuse("the widened allocation no longer fits sub rsp, imm8");

    if (func_size == 0 ||
        static_cast<std::size_t>(func_rva) + func_size > image_size)
        return refuse("function body outside the image");

    FrameSlotPlan plan;
    plan.prolog_size = prolog_size;
    plan.alloc_size = alloc_size;

    bool prolog_boundary = (prolog_size == 0);
    bool saw_sub = false;
    uint32_t offset = 0;
    while (offset < func_size) {
        ZydisDisassembledInstruction insn{};
        if (!ZYAN_SUCCESS(ZydisDisassembleIntel(ZYDIS_MACHINE_MODE_LONG_64,
                                                func_rva + offset,
                                                image + func_rva + offset,
                                                func_size - offset, &insn)))
            return refuse("body did not decode");

        const ZydisDecodedInstruction& info = insn.info;
        // Explicit operands only. Zydis also reports the implicit RSP of push, pop, call and ret, and counting those would reject every function that makes a call.
        const uint8_t visible = info.operand_count_visible;

        bool is_frame_adjust = false;
        if ((info.mnemonic == ZYDIS_MNEMONIC_SUB || info.mnemonic == ZYDIS_MNEMONIC_ADD) &&
            visible == 2 &&
            insn.operands[0].type == ZYDIS_OPERAND_TYPE_REGISTER &&
            insn.operands[0].reg.value == ZYDIS_REGISTER_RSP &&
            insn.operands[1].type == ZYDIS_OPERAND_TYPE_IMMEDIATE) {
            const uint64_t imm = insn.operands[1].imm.is_signed
                ? static_cast<uint64_t>(insn.operands[1].imm.value.s < 0
                                        ? -insn.operands[1].imm.value.s
                                        : insn.operands[1].imm.value.s)
                : insn.operands[1].imm.value.u;
            if (imm != alloc_size)
                return refuse("rsp adjusted by an amount other than the frame size");
            is_frame_adjust = true;
            if (info.mnemonic == ZYDIS_MNEMONIC_SUB) {
                if (offset >= prolog_size)
                    return refuse("the sub rsp is not inside the prologue");
                saw_sub = true;
                plan.sub_offset = offset;
            } else {
                plan.dealloc_offsets.push_back(offset);
            }
        }

        // A direct call into this same function -- recursion -- is not rebased by the relocation, so the copy's call still lands on the ORIGINAL entry. That entry is a trampoline back to the copy, so it works, but it leaves the copy depending on bytes outside itself and the structural verifier is right to call it a copy that is not faithful. Refuse until the relocation rebases it. Found on `factorial`, the one self-recursive function among 74 programs' worth of candidates.
        if (info.meta.category == ZYDIS_CATEGORY_CALL && visible >= 1 &&
            insn.operands[0].type == ZYDIS_OPERAND_TYPE_IMMEDIATE &&
            insn.operands[0].imm.is_relative) {
            ZyanU64 target = 0;
            if (ZYAN_SUCCESS(ZydisCalcAbsoluteAddress(&info, &insn.operands[0],
                                                      func_rva + offset, &target)) &&
                target >= func_rva && target < static_cast<ZyanU64>(func_rva) + func_size)
                return refuse("contains a direct call into its own body, which the "
                              "relocation does not rebase");
        }

        if (!is_frame_adjust) {
            for (uint8_t i = 0; i < visible; ++i) {
                const ZydisDecodedOperand& op = insn.operands[i];
                if (op.type == ZYDIS_OPERAND_TYPE_REGISTER &&
                    op.reg.value == ZYDIS_REGISTER_RSP)
                    return refuse("rsp read as a value, which no displacement rewrite can follow");
                if (op.type == ZYDIS_OPERAND_TYPE_MEMORY &&
                    op.mem.base == ZYDIS_REGISTER_RSP && op.mem.disp.has_displacement) {
                    const int64_t disp = op.mem.disp.value;
                    if (disp >= static_cast<int64_t>(alloc_size)) {
                        // Reaches ABOVE the old frame -- a stack argument, or the return address -- so it moves with the frame and the displacement moves with it.
                        //
                        // Only a widening that would need a longer encoding is refused: that would change the instruction's length, and if it sat in the prologue every unwind-code offset after it would be wrong.
                        if (disp >= -128 && disp <= 127 &&
                            !(disp + kSlotBytes >= -128 && disp + kSlotBytes <= 127))
                            return refuse("a displacement would need a wider encoding");
                        if (info.raw.disp.size == 0)
                            return refuse("a displacement with no encoded field");
                        plan.fixup_offsets.push_back(offset);
                    }
                }
            }
        }

        offset += info.length;
        if (offset == prolog_size)
            prolog_boundary = true;
    }

    if (!prolog_boundary)
        return refuse("SizeOfProlog does not fall on an instruction boundary");
    if (!saw_sub)
        return refuse("no sub rsp in the prologue");

    plan.usable = true;
    return plan;
}

} // namespace ObfuGuard
