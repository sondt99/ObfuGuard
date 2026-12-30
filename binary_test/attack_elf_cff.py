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

TA = TW = TR = TB = TE = 0
print(f"{'body':<12}{'blocks':>9}{'edges':>8}{'arms':>7}{'writes':>8}{'resolved':>10}")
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
    ch = chain(fg, disp)
    end = max(ch.values()) if ch else new + rng
    span = end - new + 4096
    body = rd_upto(fg, new, span)
    # Every `mov eax, imm32` immediately followed by a jump that lands on the dispatcher. Scanning bytes rather than following the flow is the point: this is the cheapest pass there is, and it does not need the body to decode cleanly.
    writes = []
    for k in range(len(body) - 10):
        if body[k] != MOV_EAX or body[k + 5] != JMP: continue
        a = new + k
        if a + 10 + struct.unpack_from('<i', body, k + 6)[0] == disp:
            writes.append((a, struct.unpack_from('<i', body, k + 1)[0]))
    ok = sum(1 for _, s in writes if s in ch)
    oe, ob = edges_of(og, md, pc, rng)
    TA += len(ch); TW += len(writes); TR += ok; TB += len(ob); TE += len(oe)
    print(f"  {pc:<#10x}{len(ob):>9}{len(oe):>8}{len(ch):>7}{len(writes):>8}{ok:>10}")
print(f"\n{len(moved)} moved bod(ies): {TB} original blocks across {TE} original edges. "
      f"{TA} dispatcher arms read, {TW} state writes found, {TR} of them resolved to a named "
      f"block: {100*TR/max(TW,1):.1f}% of the control flow recovered by reading.")
