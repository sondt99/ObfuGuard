import argparse
import os
import csv
import angr
import capstone
import logging

import benchlib

# Hide logs to keep terminal clean
logging.getLogger("angr").setLevel(logging.CRITICAL)
logging.getLogger("cle").setLevel(logging.CRITICAL)
logging.getLogger("pyvex").setLevel(logging.CRITICAL)

DEFAULT_OUTPUT_CSV = "benchmark_comparison_all.csv"
DEFAULT_ROOT = "../binary_test"


def parse_args():
    ap = argparse.ArgumentParser(
        description="Static shape of an original against its obfuscated variants "
                    "(PE and ELF, x86-64 and aarch64)."
    )
    # The root used to be the string "../binary_test" written into main(), so measuring an ELF corpus meant editing the script.
    ap.add_argument("--root", default=DEFAULT_ROOT,
                    help=f"directory to walk (default: {DEFAULT_ROOT})")
    ap.add_argument("--out", default=DEFAULT_OUTPUT_CSV,
                    help=f"CSV to write (default: {DEFAULT_OUTPUT_CSV})")
    return ap.parse_args()

# ---------------- STATIC ANALYSIS ---------------- #

def analyze_code_complexity(project, code, vaddr):
    # The disassembler used to be hard-wired to x86-64 here. Reading aarch64 with it does not fail: capstone decodes the bytes as x86 and returns instructions, so the figures came out plausible and meant nothing. benchlib.decode picks the machine, and on 32-bit ARM it picks the instruction set per function as well -- an Android armeabi-v7a library is almost entirely Thumb, and reading Thumb as ARM is the same silent failure one level down.
    branches = 0
    total_insns = 0

    # Counted via capstone's instruction groups rather than an explicit mnemonic list. The old list held JE/JNE/JG/JGE/JL/JLE/JO/JNO/JP/JNP/JS/JNS but none of the UNSIGNED conditionals -- JA/JAE/JB/JBE (0x77/0x73/0x72/0x76) -- which dominate MSVC /O2 output for bounds checks and loop counters, nor JCXZ/JECXZ/ JRCXZ/LOOP. It also counted RET, which is not a branch. Every `branches`, `branch_density` and `cyclomatic_complexity` figure in the CSVs this repository used to ship, and in the three boxplot_tech.py figures drawn from them, was computed that way. Those CSVs are gone for that reason.
    undecodable = 0
    for insn in benchlib.decode(project, code, vaddr):
        # SKIPDATA is on, so capstone emits a pseudo-instruction with id 0 for each byte it cannot decode. Asking such an entry for its groups raises CS_ERR_SKIPDATA, and that exception propagated out of here and out of analyze_binary_full(), where main() caught it and dropped the whole binary from the CSV with one "[!] Error analyzing" line. A .text holding a jump table, a literal pool or injected junk was therefore not measured -- silently, and in exactly the binaries this suite exists to measure. A byte that does not decode is not an instruction either, so it counts as neither.
        if insn.id == 0:
            undecodable += 1
            continue
        total_insns += 1
        groups = insn.groups
        if capstone.CS_GRP_JUMP in groups or capstone.CS_GRP_CALL in groups:
            branches += 1

    if undecodable:
        print(f"      ({undecodable} byte(s) in .text did not decode)")
    return branches, total_insns

def get_angr_functions(project):
    cfg = project.analyses.CFGFast(normalize=True, data_references=True)
    functions = {
        addr: func for addr, func in cfg.kb.functions.items()
        if benchlib.is_code_function(project, func)
    }
    return cfg, functions

def get_additional_functions_with_capstone(project, existing_funcs):
    # The patterns used to be two x86-64 byte strings, so on aarch64 this found nothing and said so by returning an empty dict -- indistinguishable from a binary angr had read completely.
    text_section = benchlib.text_section(project)
    if not text_section:
        return {}
    code = project.loader.memory.load(text_section.vaddr, text_section.memsize)
    return benchlib.extra_function_addrs(project, code, text_section.vaddr, existing_funcs)

def analyze_binary_full(path):
    project = angr.Project(path, auto_load_libs=False)
    text_sec = benchlib.text_section(project)
    if not text_sec:
        raise Exception("Section .text not found")
    code = project.loader.memory.load(text_sec.vaddr, text_sec.memsize)

    branches, total_insns = analyze_code_complexity(project, code, text_sec.vaddr)

    cfg, angr_funcs = get_angr_functions(project)
    angr_func_addrs = set(angr_funcs.keys())
    extra_funcs = get_additional_functions_with_capstone(project, angr_func_addrs)
    all_func_addrs = angr_func_addrs.union(extra_funcs)

    all_nodes = list(cfg.graph.nodes)
    all_edges = list(cfg.graph.edges)
    blocks = set()
    for addr in all_func_addrs:
        func = cfg.kb.functions.get(addr)
        if not func:
            continue
        for block in func.blocks:
            blocks.add(block.addr)

    # Real cyclomatic complexity over the recovered CFG: E - N + 2P, with P the number of procedures. It used to be literally `branches + 1`, so the two boxplots boxplot_tech.py draws from `branches` and `cyclomatic_complexity` were the same series presented as two independent findings -- visible in the data this repository used to ship as -18.12% against -18.11% for the same binary. It was also not the cyclomatic complexity of anything: a linear sweep of .text has no node, edge or connected-component term.
    cyclomatic = len(all_edges) - len(all_nodes) + 2 * len(all_func_addrs)

    return {
        "path": path,
        "arch": benchlib.arch_name(project),
        "file_size": os.path.getsize(path),
        "branches": branches,
        "instructions": total_insns,
        "branch_density": branches / total_insns if total_insns > 0 else 0.0,
        "cyclomatic_complexity": cyclomatic,
        "functions": len(all_func_addrs),
        "blocks": len(blocks),
        "nodes": len(all_nodes),
        "edges": len(all_edges)
    }

def percent_diff(new, old):
    return 0.0 if old == 0 else ((new - old) / old) * 100

def append_result(out_path, row):
    with open(out_path, "a", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=row.keys())
        writer.writerow(row)

def main():
    args = parse_args()
    metrics = [
        "file_size", "branches", "instructions", "branch_density",
        "cyclomatic_complexity", "functions", "blocks", "nodes", "edges"
    ]
    # Format and Arch are recorded per row because the suite now reads two containers and six machines, and a mixed CSV whose rows do not say which is which cannot be split again. Arch matters more than Format: pooling aarch64 with x86-64 averages two instruction sets into one box and calls the result a property of the technique.
    fieldnames = ["Original", "Variant", "Type", "Format", "Arch"]
    for m in metrics:
        fieldnames.extend([f"{m}_orig", f"{m}_variant", f"{m}_diff(%)"])
    # Find the corpus before touching the output file. The other order leaves an empty CSV on disk when the run refuses -- which is the exact artefact the refusal exists to prevent anyone from citing.
    pairs = benchlib.require_pairs(args.root)
    print(f"{len(pairs)} pair(s) under {os.path.abspath(args.root)}")

    with open(args.out, "w", newline="", encoding="utf-8") as f:
        csv.DictWriter(f, fieldnames=fieldnames).writeheader()

    written = 0
    cache = {}
    for pair in pairs:
        if pair.original not in cache:
            try:
                cache[pair.original] = analyze_binary_full(pair.original)
            except Exception as e:
                print(f"[!] Error analyzing original {pair.original}: {e}")
                cache[pair.original] = None
        base = cache[pair.original]
        if base is None:
            continue

        try:
            variant = analyze_binary_full(pair.variant)
        except Exception as e:
            print(f"[!] Error analyzing variant {pair.variant}: {e}")
            continue

        if variant["arch"] != base["arch"]:
            print(f"[!] {os.path.basename(pair.original)} is {base['arch']} but its "
                  f"variant is {variant['arch']}: not a pair, skipped")
            continue

        row = {
            "Original": os.path.basename(pair.original),
            "Variant": os.path.basename(pair.variant),
            "Type": pair.kind,
            "Format": pair.fmt,
            "Arch": base["arch"],
        }
        for m in metrics:
            b = base[m]
            v = variant[m]
            row[f"{m}_orig"] = round(b, 4) if isinstance(b, float) else b
            row[f"{m}_variant"] = round(v, 4) if isinstance(v, float) else v
            row[f"{m}_diff(%)"] = round(percent_diff(v, b), 2)
        append_result(args.out, row)
        written += 1
        print(f"[✓] Written {row['Original']} → {row['Variant']}")

    # A run that analysed nothing still produced a file, and the file still has a header. Saying "completed" over it is how an empty measurement ends up quoted as a result.
    if written == 0:
        benchlib.discard_empty(args.out)
        raise SystemExit(
            "Every pair failed to analyse; no CSV was kept. See the errors above."
        )
    print(f"\n✅ {written} row(s) written to: {args.out}")

if __name__ == "__main__":
    main()
