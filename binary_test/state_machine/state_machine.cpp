// SPDX-License-Identifier: MIT
// Copyright (c) 2025 Thai Son Dinh (sondt)
//
// Dense switch statements compiled into jump tables -- the shape of every
// game's input handler, animation controller and network opcode dispatcher.
//
// This is the case the obfuscator must REFUSE, and refusing it correctly is
// the whole point of the program. MSVC compiles a dense switch into an indirect
// jump through a table of RVAs in .rdata:
//
//     mov   eax, [rsp+state]
//     lea   rcx, [__ImageBase]
//     mov   edx, [rcx + rax*4 + table]
//     add   rdx, rcx
//     jmp   rdx
//
// Every entry in that table is an absolute address inside the function. Move
// the body and the table still points at the original, which the obfuscator
// has filled with junk -- so the first dispatch jumps into filler. There is no
// relocation to follow and no instruction to patch, because the targets live in
// data the obfuscator never reads. The only safe answer is to leave such a
// function alone, and ObfuGuard's discovery reports `has_jumptables` for
// exactly this reason.
//
// Three switches below, each dense enough and wide enough that MSVC emits a
// table rather than a comparison chain.

#include <cstdint>
#include <cstdio>
#include <vector>

namespace {

enum class Opcode : uint8_t {
    Nop = 0, Move, Jump, Crouch, Sprint, Fire, Reload, Swap,
    Melee, Grenade, Interact, Crouch2, Prone, Lean, Peek, Vault,
    Climb, Slide, Dash, Block, Parry, Dodge, Heal, Revive,
    Build, Destroy, Ping, Emote, Chat, Menu, Pause, Quit,
};

struct Actor {
    int32_t x = 0, y = 0;
    int32_t stamina = 100;
    int32_t ammo = 30;
    int32_t health = 100;
    uint32_t flags = 0;
};

// A dense 32-way switch: MSVC emits a jump table for this.
uint32_t apply(Actor& a, Opcode op, uint32_t tick) {
    switch (op) {
    case Opcode::Nop:      return 0;
    case Opcode::Move:     a.x += 1; a.stamina -= 1; return 1;
    case Opcode::Jump:     a.y += 2; a.stamina -= 4; return 2;
    case Opcode::Crouch:   a.flags |= 1u; a.y -= 1; return 3;
    case Opcode::Sprint:   a.x += 3; a.stamina -= 6; return 4;
    case Opcode::Fire:     if (a.ammo > 0) { --a.ammo; return 5; } return 55;
    case Opcode::Reload:   a.ammo = 30; return 6;
    case Opcode::Swap:     a.flags ^= 2u; return 7;
    case Opcode::Melee:    a.stamina -= 8; return 8;
    case Opcode::Grenade:  a.ammo -= 2; return 9;
    case Opcode::Interact: a.flags |= 4u; return 10;
    case Opcode::Crouch2:  a.flags &= ~1u; return 11;
    case Opcode::Prone:    a.y -= 2; a.flags |= 8u; return 12;
    case Opcode::Lean:     a.x += (tick & 1u) ? 1 : -1; return 13;
    case Opcode::Peek:     a.flags |= 16u; return 14;
    case Opcode::Vault:    a.y += 3; a.stamina -= 10; return 15;
    case Opcode::Climb:    a.y += 4; a.stamina -= 12; return 16;
    case Opcode::Slide:    a.x += 5; a.stamina -= 9; return 17;
    case Opcode::Dash:     a.x += 7; a.stamina -= 14; return 18;
    case Opcode::Block:    a.flags |= 32u; return 19;
    case Opcode::Parry:    a.flags |= 64u; a.stamina -= 3; return 20;
    case Opcode::Dodge:    a.x -= 2; a.stamina -= 5; return 21;
    case Opcode::Heal:     a.health = a.health < 90 ? a.health + 10 : 100; return 22;
    case Opcode::Revive:   a.health = 50; return 23;
    case Opcode::Build:    a.flags |= 128u; return 24;
    case Opcode::Destroy:  a.flags &= ~128u; return 25;
    case Opcode::Ping:     return 26;
    case Opcode::Emote:    return 27;
    case Opcode::Chat:     return 28;
    case Opcode::Menu:     a.flags |= 256u; return 29;
    case Opcode::Pause:    a.flags |= 512u; return 30;
    case Opcode::Quit:     a.flags |= 1024u; return 31;
    }
    return 0xFFFFFFFFu;
}

// A second, differently shaped table: contiguous integer cases with fallthrough
// groups, which MSVC compiles into a table of a different width.
uint32_t animation_frame(int32_t state, int32_t phase) {
    switch (state) {
    case 0: case 1: case 2:       return static_cast<uint32_t>(phase % 4);
    case 3: case 4:               return static_cast<uint32_t>(phase % 6 + 4);
    case 5:                       return static_cast<uint32_t>(phase % 8 + 10);
    case 6: case 7: case 8:       return static_cast<uint32_t>(phase % 3 + 18);
    case 9:                       return static_cast<uint32_t>(phase % 12 + 21);
    case 10: case 11:             return static_cast<uint32_t>(phase % 5 + 33);
    case 12: case 13: case 14:    return static_cast<uint32_t>(phase % 7 + 38);
    case 15:                      return static_cast<uint32_t>(phase % 2 + 45);
    case 16: case 17: case 18:    return static_cast<uint32_t>(phase % 9 + 47);
    case 19:                      return static_cast<uint32_t>(phase % 11 + 56);
    case 20: case 21: case 22:    return static_cast<uint32_t>(phase % 13 + 67);
    case 23: case 24:             return static_cast<uint32_t>(phase % 10 + 80);
    default:                      return 0xFFu;
    }
}

} // namespace

int main() {
    Actor actor;
    uint64_t checksum = 1469598103934665603ull;
    uint32_t seed = 0xABCDEF01u;
    uint64_t frames = 0;

    for (uint32_t tick = 0; tick < 200000u; ++tick) {
        seed = seed * 1664525u + 1013904223u;
        const Opcode op = static_cast<Opcode>((seed >> 17) % 32u);
        const uint32_t result = apply(actor, op, tick);
        checksum = checksum * 1099511628211ull ^ result;

        const int32_t state = static_cast<int32_t>((seed >> 9) % 26u);
        frames += animation_frame(state, static_cast<int32_t>(tick & 0x3Fu));

        if (actor.stamina < 0) actor.stamina = 100;
        if (actor.ammo < 0) actor.ammo = 30;
    }

    std::printf("x           %d\n", actor.x);
    std::printf("y           %d\n", actor.y);
    std::printf("stamina     %d\n", actor.stamina);
    std::printf("ammo        %d\n", actor.ammo);
    std::printf("health      %d\n", actor.health);
    std::printf("flags       %08x\n", actor.flags);
    std::printf("frames      %llu\n", static_cast<unsigned long long>(frames));
    std::printf("checksum    %016llx\n", static_cast<unsigned long long>(checksum));
    return 0;
}
