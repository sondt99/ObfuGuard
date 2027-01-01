#!/usr/bin/env python3
# SPDX-License-Identifier: MIT Copyright (c) 2025 Thai Son Dinh (sondt)
"""IDA Pro post-script: the same measurement OgMeasure.java takes, from the other decompiler.

One tool's opinion of how hard a binary is to read is one tool's opinion. Ghidra
and IDA recover functions differently, structure loops differently, and give up
at different places, so a claim that rests on either alone rests on that tool's
particular failures. Two of them agreeing is a much stronger statement, and two
of them disagreeing is itself worth knowing -- it says the number is about the
tool rather than about the code.

So this writes **the same JSON schema** as the Ghidra side, field for field, and
the same `<tag>.c` dump beside it. Everything downstream -- the aggregation, the
dispatcher-loop detector, benchmark_functions.py -- then reads either without
knowing which produced it, and the two can be put in one table.

Where the two tools name the same thing differently, the Ghidra meaning wins,
because it was there first and the readers were written against it:

  * `thunk` is IDA's FUNC_THUNK.
  * `external` is a function with no body in this image: IDA puts those in
    `extern`, Ghidra in an EXTERNAL block.
  * `jump_stub` is a body that is one unconditional jump and nothing else. Both
    engines leave one of those at a moved body's old address, and counting it
    would measure the same code twice -- once at the stub and once where it now
    lives.
  * `cyclomatic` is E - N + 2 over the function's own flow chart, which is what
    the Ghidra side computes over its p-code CFG. The two will not agree to the
    digit and are not expected to: what is compared is each tool's before
    against its own after.

Run by measure_ida.py; not useful on its own.
"""
import json
import os
import time

import ida_auto
import ida_bytes
import ida_funcs
import ida_gdl
import ida_hexrays
import ida_ida
import ida_nalt
import ida_pro
import ida_segment
import idautils
import idc

OUT = os.environ.get("OG_IDA_OUT", "")
TAG = os.environ.get("OG_IDA_TAG", "image")
FUNC_TIMEOUT = float(os.environ.get("OG_IDA_FUNC_TIMEOUT", "120"))


def is_external(func) -> bool:
    seg = ida_segment.getseg(func.start_ea)
    if seg is None:
        return True
    name = ida_segment.get_segm_name(seg) or ""
    return name in ("extern", "UNDEF", ".plt") or (seg.type == ida_segment.SEG_XTRN)


def is_jump_stub(func) -> bool:
    """One unconditional jump and nothing else.

    Both engines leave such a stub where a body used to be. Ghidra marks some of
    them as thunks and not others depending on the architecture; where it does
    not, it decompiles the target's whole body under the old address as well as
    the new one and the same code is counted twice. Recognising the shape makes
    the two tools comparable and keeps relocated code counted once.
    """
    ea = func.start_ea
    count = 0
    while ea < func.end_ea:
        count += 1
        if count > 1:
            return False
        if not ida_bytes.is_code(ida_bytes.get_flags(ea)):
            return False
        mnem = idc.print_insn_mnem(ea).lower()
        nxt = idc.next_head(ea, func.end_ea)
        if mnem not in ("jmp", "b", "j"):
            return False
        ea = nxt if nxt != idc.BADADDR else func.end_ea
    return count == 1


def shape(func) -> tuple[int, int, int]:
    """(blocks, edges, cyclomatic) over the function's own flow chart."""
    try:
        chart = ida_gdl.FlowChart(func, flags=ida_gdl.FC_NOEXT)
    except Exception:
        return 0, 0, 1
    blocks = 0
    edges = 0
    for block in chart:
        blocks += 1
        edges += sum(1 for _ in block.succs())
    # One block and no edge is complexity 1, which is what E - N + 2 gives.
    return blocks, edges, (edges - blocks + 2) if blocks else 1


def main() -> None:
    started = time.time()
    ida_auto.auto_wait()
    opened = ida_hexrays.init_hexrays_plugin()

    records = []
    decompile_seconds = 0.0
    for ea in idautils.Functions():
        func = ida_funcs.get_func(ea)
        if func is None:
            continue
        name = idc.get_func_name(ea) or ""
        thunk = bool(func.flags & ida_funcs.FUNC_THUNK)
        external = is_external(func)
        stub = (not thunk) and (not external) and is_jump_stub(func)
        blocks, edges, cyclomatic = shape(func)
        body = func.end_ea - func.start_ea
        instructions = sum(1 for _ in idautils.Heads(func.start_ea, func.end_ea)
                           if ida_bytes.is_code(ida_bytes.get_flags(_)))

        c_lines, ok, error, ctext = 0, False, "", ""
        one = time.time()
        if opened and not external and not thunk:
            try:
                cfunc = ida_hexrays.decompile(ea)
                if cfunc is None:
                    error = "the decompiler returned nothing"
                else:
                    ctext = str(cfunc)
                    c_lines = ctext.count("\n") + 1
                    ok = True
            except Exception as exc:                # noqa: BLE001 - whatever it raises is the answer
                error = f"{type(exc).__name__}: {exc}"
        elif not opened:
            error = "no decompiler"
        spent = time.time() - one
        decompile_seconds += spent

        records.append({
            "name": name, "addr": f"{ea:08x}", "thunk": thunk, "external": external,
            "body_bytes": body, "instructions": instructions, "jump_stub": stub,
            "ok": ok, "error": error, "c_lines": c_lines, "blocks": blocks,
            "edges": edges, "decisions": max(edges - blocks + 1, 0),
            "cyclomatic": cyclomatic, "seconds": round(spent, 4),
            "_c": ctext,
        })

    os.makedirs(OUT, exist_ok=True)
    # The C dump, in the shape the Ghidra side writes so the dispatcher detector reads both.
    with open(os.path.join(OUT, TAG + ".c"), "w", encoding="utf-8", errors="replace") as fh:
        for r in records:
            if r["ok"]:
                fh.write(f"/* OG_FUNC {r['addr']} {r['name']} */\n{r['_c']}\n\n")
    doc = {
        "tool": "ida",
        "program": ida_nalt.get_root_filename(),
        "executable_md5": ida_nalt.retrieve_input_file_md5().hex()
                          if hasattr(ida_nalt, "retrieve_input_file_md5") else "",
        "language": f"{ida_ida.inf_get_procname()}:"
                    f"{64 if ida_ida.inf_is_64bit() else 32}",
        "compiler_spec": "",
        "function_count": len(records),
        "decompiler_opened": bool(opened),
        "decompile_seconds": round(decompile_seconds, 4),
        "headless_wall_seconds": round(time.time() - started, 3),
        "functions": [{k: v for k, v in r.items() if k != "_c"} for r in records],
    }
    with open(os.path.join(OUT, TAG + ".json"), "w", encoding="utf-8") as fh:
        json.dump(doc, fh, indent=1)
    print(f"OgMeasureIda: {len(records)} function(s), decompiler "
          f"{'opened' if opened else 'NOT opened'}, wrote {TAG}.json")
    ida_pro.qexit(0)


main()
