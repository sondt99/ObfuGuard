// SPDX-License-Identifier: MIT Copyright (c) 2025 Thai Son Dinh (sondt)

#include "frame_slot.h"
#include "byte_access.h"
#include "unwind_codes.h"

#include "Zydis/Zydis.h"

#include <algorithm>
#include <cstdlib>
#include <optional>
#include <string>
#include <utility>
#include <vector>

namespace ObfuGuard {
namespace {

constexpr uint8_t UNWIND_FLAG_EHANDLER = 0x1;
constexpr uint8_t UNWIND_FLAG_UHANDLER = 0x2;
constexpr uint8_t UNWIND_FLAG_CHAININFO = 0x4;
constexpr uint8_t UNWIND_INFO_HEADER_SIZE = 4;
constexpr uint8_t UNWIND_INFO_VERSION_MASK = 0x07;
constexpr uint8_t UNWIND_INFO_FLAGS_SHIFT = 3;

// `sub rsp, imm8` must stay `sub rsp, imm8`: a widened immediate lengthens the prologue, and every unwind-code offset after it would then be wrong.
constexpr uint32_t kMaxImm8 = 127;

FrameSlotPlan refuse(const char* why) {
    FrameSlotPlan plan;
    plan.reason = why;
    return plan;
}

// The two instructions the whole pass rests on, in the one encoding it can rewrite: `sub rsp, imm8` is 48 83 EC NN and `add rsp, imm8` is 48 83 C4 NN. The same instruction also comes with a four-byte immediate, and the unwind data cannot tell which was used, because it records the size of the frame and not how it was made.
enum class RspStep : uint8_t { None, Allocate, Release, PushOrPop, Other };

RspStep rsp_step(const ZydisDecodedInstruction& info, const ZydisDecodedOperand* operands,
                 const uint8_t* bytes, uint32_t frame) {
    if ((info.mnemonic != ZYDIS_MNEMONIC_SUB && info.mnemonic != ZYDIS_MNEMONIC_ADD) ||
        operands[0].type != ZYDIS_OPERAND_TYPE_REGISTER ||
        operands[0].reg.value != ZYDIS_REGISTER_RSP)
        return RspStep::None;
    if (info.length != 4 || bytes[0] != 0x48 || bytes[1] != 0x83 || bytes[3] != frame)
        return RspStep::Other;
    return bytes[2] == 0xEC ? RspStep::Allocate : bytes[2] == 0xC4 ? RspStep::Release : RspStep::Other;
}

// Does anything but a call or a return move rsp here? `push`, `pop`, `leave`, a write to rsp by name. Zydis lists the implicit operands after the visible ones.
bool moves_rsp(const ZydisDecodedInstruction& info, const ZydisDecodedOperand* operands) {
    if (info.meta.category == ZYDIS_CATEGORY_CALL || info.meta.category == ZYDIS_CATEGORY_RET)
        return false;
    for (uint8_t i = 0; i < info.operand_count; ++i) {
        if (operands[i].type == ZYDIS_OPERAND_TYPE_REGISTER &&
            operands[i].reg.value == ZYDIS_REGISTER_RSP &&
            (operands[i].actions & ZYDIS_OPERAND_ACTION_MASK_WRITE) != 0)
            return true;
    }
    return false;
}

// The UNWIND_INFO at `source` as it has to read for a frame FRAME_SLOT_BYTES bigger. Empty if it cannot be said.
//
// The allocation is bigger, for one. For another, a register saved at or above the old frame -- MSVC keeps up to four of them in the 32 bytes the caller leaves for the function called -- is as far from the caller as it ever was, so it is now that much further from rsp. The operand of the `mov` that saves it moves by the same rule in plan_frame_slot(). Changing the first and not the second gave an unwinder that found the frame, found the return address, and then restored rbx from sixteen bytes below where it had been put: 13 of the 15 saved registers in a launcher setuptools ships, in 6 of its functions.
//
// And every code says how far into the prologue the instruction it describes ends. `moved_to` turns such an offset into the one it has in the copy, where a short branch ahead of it may have become a long one.
template <class MovedTo>
std::vector<uint8_t> widened_unwind_info(const uint8_t* source, uint8_t code_count, uint32_t frame,
                                         const MovedTo& moved_to) {
    // The codes are padded to an even count, so the block stays four-byte aligned.
    const std::size_t padded = (static_cast<std::size_t>(code_count) + 1u) & ~std::size_t{1};
    std::vector<uint8_t> block(source, source + UNWIND_INFO_HEADER_SIZE +
                                           static_cast<std::size_t>(code_count) * UNWIND_CODE_BYTES);
    block.resize(UNWIND_INFO_HEADER_SIZE + padded * UNWIND_CODE_BYTES);
    uint8_t* codes = block.data() + UNWIND_INFO_HEADER_SIZE;
    const uint8_t version = static_cast<uint8_t>(block[0] & UNWIND_INFO_VERSION_MASK);

    bool fits = moved_to(block[1]) <= UINT8_MAX;
    block[1] = static_cast<uint8_t>(moved_to(block[1]));
    const bool readable = for_each_unwind_code(codes, code_count, version, [&](const UnwindCode& code) {
        uint8_t& ends_at = codes[code.slot * UNWIND_CODE_BYTES];
        fits = fits && moved_to(ends_at) <= UINT8_MAX;
        ends_at = static_cast<uint8_t>(moved_to(ends_at));
        uint8_t* payload = codes + (code.slot + 1) * UNWIND_CODE_BYTES;
        uint32_t unit = 1;
        switch (code.op) {
        case UWOP_ALLOC_SMALL: {
            const uint32_t info = (frame + FRAME_SLOT_BYTES) / 8u - 1u;
            fits = fits && info <= 0x0Fu;
            codes[code.slot * UNWIND_CODE_BYTES + 1] =
                static_cast<uint8_t>((info << 4) | UWOP_ALLOC_SMALL);
            return;
        }
        case UWOP_SAVE_NONVOL:
            unit = 8;
            break;
        case UWOP_SAVE_XMM128:
            unit = 16;
            break;
        case UWOP_SAVE_NONVOL_FAR:
        case UWOP_SAVE_XMM128_FAR:
            break;
        default:
            return;
        }
        if (unit == 1) {
            const uint32_t at = load_le<uint32_t>(payload);
            if (at < frame)
                return;
            fits = fits && at <= UINT32_MAX - FRAME_SLOT_BYTES;
            store_le<uint32_t>(payload, at + FRAME_SLOT_BYTES);
        } else {
            const uint32_t at = load_le<uint16_t>(payload) * unit;
            if (at < frame)
                return;
            const uint32_t moved = (at + FRAME_SLOT_BYTES) / unit;
            fits = fits && moved <= UINT16_MAX;
            store_le<uint16_t>(payload, static_cast<uint16_t>(moved));
        }
    });
    return readable && fits ? block : std::vector<uint8_t>{};
}

// Whether the frame is there when an instruction runs. A function can leave before it has one -- `test rcx, rcx; je out` ahead of the first push is common -- and every function gives it back before it returns.
enum class Frame : uint8_t { Unreached, Down, Up };

// What the planner needs to know about one instruction. A body is read once and kept as these, a few dozen bytes each, because a decoded instruction takes most of a kilobyte.
struct BodyInstruction {
    uint32_t offset = 0;
    std::optional<uint32_t> target;  // where it branches to, if that is in this body
    int64_t above = 0;               // the displacement of an operand at or above [rsp+frame], or 0
    uint8_t length = 0;
    uint8_t above_at = 0;            // where that displacement is in the instruction
    uint8_t above_bits = 0;          // and how wide
    bool above_divided = false;      // EVEX stores a one-byte displacement divided by the operand's size
    uint8_t longer = 0;              // bytes a short branch gains in its long form
    bool ends_path = false;
    RspStep step = RspStep::None;
    Frame frame = Frame::Unreached;

    [[nodiscard]] Frame frame_after() const {
        return step == RspStep::Allocate ? Frame::Up : step == RspStep::Release ? Frame::Down : frame;
    }
};

// Nothing runs after it: a return, a jump, or one of the ways of stopping that a compiler puts behind a call that does not return.
bool ends_the_path(const ZydisDecodedInstruction& info, const ZydisDecodedOperand* operands) {
    switch (info.mnemonic) {
    case ZYDIS_MNEMONIC_RET:
    case ZYDIS_MNEMONIC_JMP:
    case ZYDIS_MNEMONIC_INT3:
    case ZYDIS_MNEMONIC_UD2:
    case ZYDIS_MNEMONIC_HLT:
        return true;
    case ZYDIS_MNEMONIC_INT:   // int 0x29, __fastfail
        return operands[0].type == ZYDIS_OPERAND_TYPE_IMMEDIATE && operands[0].imm.value.u == 0x29;
    default:
        return false;
    }
}

// Reads the whole body and turns down what no amount of rewriting can follow. Null if it is all there and all of it is understood.
const char* read_body(const uint8_t* bytes, uint32_t size, uint32_t frame, std::vector<BodyInstruction>& body) {
    ZydisDecoder decoder;
    if (!ZYAN_SUCCESS(ZydisDecoderInit(&decoder, ZYDIS_MACHINE_MODE_LONG_64, ZYDIS_STACK_WIDTH_64)))
        return "no decoder";

    for (uint32_t offset = 0; offset < size;) {
        ZydisDecodedInstruction info;
        ZydisDecodedOperand operands[ZYDIS_MAX_OPERAND_COUNT];
        if (!ZYAN_SUCCESS(ZydisDecoderDecodeFull(&decoder, bytes + offset, size - offset, &info, operands)))
            return "body did not decode";

        BodyInstruction insn;
        insn.offset = offset;
        insn.length = info.length;
        insn.ends_path = ends_the_path(info, operands);
        insn.step = rsp_step(info, operands, bytes + offset, frame);
        if (insn.step == RspStep::Other)
            return "rsp adjusted by something other than an add or sub of the frame size with a one-byte immediate";

        if (insn.step == RspStep::None) {
            // The operands an instruction is written with. Zydis also reports the implicit RSP of push, pop, call and ret, and counting those would reject every function that makes a call.
            for (uint8_t i = 0; i < info.operand_count_visible; ++i) {
                const ZydisDecodedOperand& op = operands[i];
                if (op.type == ZYDIS_OPERAND_TYPE_REGISTER && op.reg.value == ZYDIS_REGISTER_RSP)
                    return "rsp read as a value, which no displacement rewrite can follow";
                if (op.type == ZYDIS_OPERAND_TYPE_MEMORY && op.mem.base == ZYDIS_REGISTER_RSP &&
                    op.mem.disp.has_displacement && op.mem.disp.value >= static_cast<int64_t>(frame)) {
                    insn.above = op.mem.disp.value;
                    insn.above_at = info.raw.disp.offset;
                    insn.above_bits = info.raw.disp.size;
                    insn.above_divided = info.raw.disp.value != op.mem.disp.value;
                }
            }
            if (moves_rsp(info, operands))
                insn.step = RspStep::PushOrPop;
        }

        const bool direct_branch = info.operand_count_visible >= 1 &&
                                   operands[0].type == ZYDIS_OPERAND_TYPE_IMMEDIATE && operands[0].imm.is_relative;
        ZyanU64 target = 0;
        if (direct_branch && ZYAN_SUCCESS(ZydisCalcAbsoluteAddress(&info, &operands[0], offset, &target)) &&
            target < size) {
            // A direct call into this same function -- recursion -- is not rebased by the relocation, so the copy's call still lands on the ORIGINAL entry. That entry is a trampoline back to the copy, so it works, but it leaves the copy depending on bytes outside itself and the structural verifier is right to call it a copy that is not faithful. Refuse until the relocation rebases it. Found on `factorial`, the one self-recursive function among 74 programs' worth of candidates.
            if (info.meta.category == ZYDIS_CATEGORY_CALL)
                return "contains a direct call into its own body, which the relocation does not rebase";
            insn.target = static_cast<uint32_t>(target);
        }
        if (direct_branch && info.raw.imm[0].size == 8)
            insn.longer = static_cast<uint8_t>((info.mnemonic == ZYDIS_MNEMONIC_JMP ? 5u : 6u) - info.length);

        offset += info.length;
        body.push_back(insn);
    }
    return nullptr;
}

// Follows every path from the entry and notes at each instruction whether the frame is there. Reading the body from top to bottom does not say: what comes after a `ret` may be the rest of the function, with its frame, or the way out of it for a caller that was turned away at the door. What no path reaches is not marked, and no one runs it.
const char* trace_frame(std::vector<BodyInstruction>& body, uint32_t prolog_size) {
    std::vector<std::size_t> pending;
    const auto arrive = [&](std::size_t at, Frame frame) {
        if (body[at].frame == Frame::Unreached) {
            body[at].frame = frame;
            pending.push_back(at);
        }
        return body[at].frame == frame;
    };
    const char* const both_ways = "an instruction that runs with the frame there and with it gone";

    (void)arrive(0, Frame::Down);
    while (!pending.empty()) {
        const std::size_t at = pending.back();
        pending.pop_back();
        const BodyInstruction& insn = body[at];
        if (insn.step == RspStep::Allocate && (insn.frame == Frame::Up || insn.offset >= prolog_size))
            return "a sub rsp that is not the prologue's";
        if (insn.step == RspStep::Release && insn.frame == Frame::Down)
            return "an add rsp where there is no frame to give back";
        // Before the allocation is where the pushes are, and after the release the pops. Anywhere between, the dispatcher finds its slot by its distance from rsp, and so does every operand.
        if (insn.step == RspStep::PushOrPop && insn.frame == Frame::Up)
            return "rsp moves inside the body";

        const Frame after = insn.frame_after();
        if (insn.target) {
            const auto to = std::lower_bound(body.begin(), body.end(), *insn.target,
                [](const BodyInstruction& i, uint32_t offset) { return i.offset < offset; });
            if (to == body.end() || to->offset != *insn.target)
                return "branches into the middle of one of its own instructions";
            if (!arrive(static_cast<std::size_t>(to - body.begin()), after))
                return both_ways;
        }
        if (!insn.ends_path && at + 1 < body.size() && !arrive(at + 1, after))
            return both_ways;
    }
    return nullptr;
}

} // namespace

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
    if (alloc_size + FRAME_SLOT_BYTES > kMaxImm8)
        return refuse("the widened allocation no longer fits sub rsp, imm8");

    if (func_size == 0 ||
        static_cast<std::size_t>(func_rva) + func_size > image_size)
        return refuse("function body outside the image");

    std::vector<BodyInstruction> body;
    if (const char* reason = read_body(image + func_rva, func_size, alloc_size, body))
        return refuse(reason);
    if (const char* reason = trace_frame(body, prolog_size))
        return refuse(reason);

    FrameSlotPlan plan;
    plan.prolog_size = prolog_size;
    plan.alloc_size = alloc_size;
    // Where a byte of the prologue is in the copy. Everything in it keeps its length but a short branch, which leaves the function's prologue for a body that is no longer next to it. It gets its long form here and not when the layout finds it does not reach, because the unwind codes have to be told.
    std::vector<std::pair<uint32_t, uint32_t>> grown;   // (end of the branch, bytes it gained)
    bool prolog_boundary = false;
    bool allocated = false;

    for (const BodyInstruction& insn : body) {
        const uint32_t end = insn.offset + insn.length;
        if (end == prolog_size)
            prolog_boundary = true;
        if (insn.offset == prolog_size && insn.frame != Frame::Up)
            return refuse("no frame where the prologue ends");
        if (insn.frame_after() == Frame::Down)
            plan.frameless.push_back(insn.offset);

        if (insn.offset < prolog_size) {
            allocated = allocated || insn.step == RspStep::Allocate;
            if (insn.longer != 0) {
                plan.lengthened.push_back(insn.offset);
                grown.emplace_back(end, insn.longer);
            }
        }

        if (insn.step == RspStep::Allocate || insn.step == RspStep::Release) {
            plan.edits.push_back(FrameEdit{ insn.offset, 3, 1, static_cast<int32_t>(alloc_size + FRAME_SLOT_BYTES) });
            continue;
        }
        // Everything the function addresses inside its own frame keeps the displacement it had: the new bytes go on at the TOP, at [rsp+N], which was below rsp before and belonged to nobody. What is above the frame -- stack arguments past the fourth, registers saved in the caller's home space -- is now that much further away.
        //
        // Only while the frame is there. Before the `sub rsp`, rsp still points where the caller left it, and MSVC spills its register parameters into the home space from there -- `mov [rsp+8], rcx` and friends, whose displacements are 8, 16, 24, 32 and therefore above a small frame's N. Adding 16 to those sends every spilled parameter 16 bytes wide. append_text hung for exactly this reason, on a Windows run where every structural check passed: 76 of 77 matched and one looped forever on a parameter it had written to the wrong slot.
        if (insn.frame == Frame::Down || insn.above == 0)
            continue;
        if (insn.above_bits != 8 && insn.above_bits != 32)
            return refuse("a displacement with no field to rewrite");
        if (insn.above_divided)
            return refuse("a displacement stored divided by the operand size");
        // A widening that would need a longer encoding is refused: that would change the instruction's length, and if it sat in the prologue every unwind-code offset after it would be wrong.
        const int64_t moved = insn.above + FRAME_SLOT_BYTES;
        if (moved > (insn.above_bits == 8 ? INT8_MAX : INT32_MAX))
            return refuse("a displacement would need a wider encoding");
        plan.edits.push_back(FrameEdit{ insn.offset, insn.above_at, static_cast<uint8_t>(insn.above_bits / 8),
                                        static_cast<int32_t>(moved) });
        ++plan.displacements;
    }

    if (!prolog_boundary)
        return refuse("SizeOfProlog does not fall on an instruction boundary");
    if (prolog_size == func_size)
        return refuse("nothing but a prologue");
    if (!allocated)
        return refuse("no sub rsp in the prologue");

    plan.unwind_info = widened_unwind_info(ui, code_count, alloc_size, [&grown](uint32_t offset) {
        uint32_t moved = offset;
        for (const auto& [end, gained] : grown) {
            if (end <= offset)
                moved += gained;
        }
        return moved;
    });
    if (plan.unwind_info.empty())
        return refuse("its unwind codes have no room for the wider frame");

    plan.usable = true;
    return plan;
}

} // namespace ObfuGuard
