"""How much of a flattened body's original control flow a reader gets back for nothing.

This is the attack on this project's own engines, kept here because a defence that is not measured against one is a hope. It does the cheapest thing there is: the x86-64 engine writes each edge's next state as `mov eax, imm32` and reads it back through a chain of `cmp eax, imm32` / `jne`, so both halves of the mapping are literal immediates sitting in the instruction stream. This scans bytes for them. No emulation, no solver, no dataflow -- a linear pass that does not even need the body to decode cleanly.

    python3 attack_elf_cff.py <original> <flattened>

It prints one line per moved body and a total: how many of the state writes resolve to a named block. The number to watch is that percentage. At 100% the flattening is undone by reading, and the transform is buying nothing against an attacker who writes eighty lines of Python; anything a defence does should move it down, and this is what says whether it did.

Only the x86-64 engine's shape is read. The other three spell the same two halves differently and would each need their own reader; the argument the number makes does not change with the machine.
"""
import sys, struct
from capstone import Cs, CS_ARCH_X86, CS_MODE_64
from elftools.elf.elffile import ELFFile

MOV_EAX, CMP_EAX, JMP = 0xB8, 0x3D, 0xE9
# The computed form the engine writes under OBFUGUARD_OPAQUE_STATE, byte for byte: a red-zone load, imul eax, eax, the same slot added back, and eax, 1 / neg eax, then `and eax, imm32` and `xor eax, imm32`. The slot's displacement varies by body, so the shape is matched around it.
OPAQUE_PRE = bytes((0x8B, 0x44, 0x24))      # mov eax, [rsp+disp8]
OPAQUE_MID = bytes((0x0F, 0xAF, 0xC0, 0x03, 0x44, 0x24))
OPAQUE_POST = bytes((0x83, 0xE0, 0x01, 0xF7, 0xD8))
AND_EAX, XOR_EAX = 0x25, 0x35
JNE = 0x850F
ARM = 29                                   # cmp 5 + jne 6 + restore 13 + jmp 5

def image(p):
    e = ELFFile(open(p, 'rb'))
    return [(s['p_vaddr'], s['p_filesz'], s.data()) for s in e.iter_segments()
            if s['p_type'] == 'PT_LOAD']

def rd(sg, a, n):
    for va, sz, d in sg:
        if va <= a and a + n <= va + sz: return d[a - va:a - va + n]
    return None

def rd_upto(sg, a, n):
    """As much of n bytes from a as the segment holding a actually has."""
    for va, sz, d in sg:
        if va <= a < va + sz: return d[a - va:min(a - va + n, sz)]
    return b''

def fdes(p):
    e = ELFFile(open(p, 'rb')); s = e.get_section_by_name('.eh_frame')
    base, data, out, i = s['sh_addr'], s.data(), [], 0
    while i + 4 <= len(data):
        ln = struct.unpack_from('<I', data, i)[0]
        if ln in (0, 0xffffffff): break
        b = i + 4
        if struct.unpack_from('<I', data, b)[0] != 0:
            off = base + b + 4
            out.append((struct.unpack_from('<i', data, b + 4)[0] + off,
                        struct.unpack_from('<I', data, b + 8)[0]))
        i = b + ln
    return out

def chain(sg, a, limit=4096):
    out, seen = {}, set()
    while len(out) < limit and a not in seen:
        seen.add(a)
        c = rd(sg, a, 5)
        if not c or c[0] != CMP_EAX: break
        j = rd(sg, a + 5, 6)
        if not j or struct.unpack_from('<H', j, 0)[0] != JNE: break
        t = rd(sg, a + ARM - 5, 5)
        if not t or t[0] != JMP: break
        out[struct.unpack_from('<i', c, 1)[0]] = a + ARM + struct.unpack_from('<i', t, 1)[0]
        a = a + 11 + struct.unpack_from('<i', j, 2)[0]
    return out

def edges_of(sg, md, start, size):
    """The control-flow edges of an ordinary body, to compare a recovery against."""
    code = rd(sg, start, size)
    if code is None: return set(), set()
    ends, targets, at = {}, set(), {}
    for ins in md.disasm(code, start):
        at[ins.address] = ins
        if ins.mnemonic[0] == 'j':
            ends[ins.address] = ins
            op = ins.operands
            if op and op[0].type == 2 and start <= op[0].imm < start + size:
                targets.add(op[0].imm)
    leaders = {start} | targets
    for a, ins in ends.items():
        n = a + ins.size
        if start <= n < start + size: leaders.add(n)
    e = set()
    for a, ins in ends.items():
        op = ins.operands
        if op and op[0].type == 2 and start <= op[0].imm < start + size: e.add((a, op[0].imm))
        if ins.mnemonic != 'jmp' and start <= a + ins.size < start + size: e.add((a, a + ins.size))
    return e, leaders

og, fg = image(sys.argv[1]), image(sys.argv[2])
md = Cs(CS_ARCH_X86, CS_MODE_64); md.detail = True
moved = [(pc, r) for pc, r in fdes(sys.argv[1])
         if (a := rd(og, pc, 5)) and (b := rd(fg, pc, 5)) and a != b]

# Each moved body, by the dispatcher its trampoline leads to, with the chain that dispatcher spells out.
bodies = []
for pc, rng in moved:
    t = rd(fg, pc, 5)
    new = pc + 5 + struct.unpack_from('<i', t, 1)[0]
    disp = None
    for off in range(0, 512):
        c = rd(fg, new + off, 5)
        if c and c[0] == CMP_EAX and (j := rd(fg, new + off + 5, 6)) and \
           struct.unpack_from('<H', j, 0)[0] == JNE:
            disp = new + off; break
    if disp is None:
        print(f"  {pc:<#10x}   no dispatcher found"); continue
    bodies.append((pc, rng, disp, chain(fg, disp)))

# One sweep of every loadable byte, attributing each state write to whichever dispatcher it jumps to. Scanning the image rather than walking each body is the point: this is the cheapest pass there is, it needs no bound on where a body ends, and it does not need the bytes to decode cleanly.
by_disp = {d: [] for _, _, d, _ in bodies}
for va, sz, data in fg:
    for k in range(max(len(data) - 10, 0)):
        here = va + k
        if data[k] == MOV_EAX and data[k + 5] == JMP:
            tgt = here + 10 + struct.unpack_from('<i', data, k + 6)[0]
            if tgt in by_disp: by_disp[tgt].append([struct.unpack_from('<i', data, k + 1)[0]])
            continue
        # The computed form. The mask is zero at run time, so the state is the xor's immediate; a reader who cannot decide the predicate has to carry the other arm too, and is left with the pair.
        if data[k:k + 3] != OPAQUE_PRE: continue
        if data[k + 4:k + 10] != OPAQUE_MID: continue
        if data[k + 10] != data[k + 3]: continue                 # the same slot, read twice
        if data[k + 11:k + 16] != OPAQUE_POST: continue
        j = k + 16
        if j + 15 > len(data): continue
        if data[j] != AND_EAX or data[j + 5] != XOR_EAX or data[j + 10] != JMP: continue
        tgt = va + j + 15 + struct.unpack_from('<i', data, j + 11)[0]
        if tgt not in by_disp: continue
        mask = struct.unpack_from('<i', data, j + 1)[0]
        base = struct.unpack_from('<i', data, j + 6)[0]
        by_disp[tgt].append(sorted({base, base ^ mask}))

TA = TW = TR = TB = TE = TM = 0
print(f"{'body':<12}{'blocks':>9}{'edges':>8}{'arms':>7}{'writes':>8}{'resolved':>10}")
for pc, rng, disp, ch in bodies:
    writes = by_disp[disp]
    # A write is recovered only when exactly one of the values it can leave in eax is a state this dispatcher matches on. Two live candidates is not a recovery: the reader holds the right answer with no way to say which it is.
    ok = sum(1 for cs in writes if len([c for c in cs if c in ch]) == 1)
    amb = sum(1 for cs in writes if len([c for c in cs if c in ch]) > 1)
    oe, ob = edges_of(og, md, pc, rng)
    TA += len(ch); TW += len(writes); TR += ok; TB += len(ob); TE += len(oe); TM += amb
    print(f"  {pc:<#10x}{len(ob):>9}{len(oe):>8}{len(ch):>7}{len(writes):>8}{ok:>10}")
print(f"\n{len(bodies)} moved bod(ies): {TB} original blocks across {TE} original edges. "
      f"{TA} dispatcher arms read, {TW} state writes found, {TR} of them resolved to a named "
      f"block: {100*TR/max(TW,1):.1f}% of the control flow recovered by reading, "
      f"{TM} left holding more than one candidate.")
