import os
import csv
import math
import angr
import capstone
import logging

# Hide logs to keep terminal clean
logging.getLogger("angr").setLevel(logging.CRITICAL)
logging.getLogger("cle").setLevel(logging.CRITICAL)
logging.getLogger("pyvex").setLevel(logging.CRITICAL)

OUTPUT_CSV = 'benchmark_comparison_all.csv'

# ---------------- STATIC ANALYSIS ---------------- #

def get_text_section(project):
    return next((s for s in project.loader.main_object.sections if s.name == '.text'), None)

def analyze_code_complexity(code, vaddr):
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    md.skipdata = True
    md.detail = True

    branches = 0
    total_insns = 0

    # Counted via capstone's instruction groups rather than an explicit mnemonic
    # list. The old list held JE/JNE/JG/JGE/JL/JLE/JO/JNO/JP/JNP/JS/JNS but none of
    # the UNSIGNED conditionals -- JA/JAE/JB/JBE (0x77/0x73/0x72/0x76) -- which
    # dominate MSVC /O2 output for bounds checks and loop counters, nor JCXZ/JECXZ/
    # JRCXZ/LOOP. It also counted RET, which is not a branch. Every `branches`,
    # `branch_density` and `cyclomatic_complexity` figure in the shipped CSVs and
    # in the three boxplot_tech.py figures was computed that way.
    for insn in md.disasm(code, vaddr):
        total_insns += 1
        groups = insn.groups
        if capstone.CS_GRP_JUMP in groups or capstone.CS_GRP_CALL in groups:
            branches += 1

    return branches, total_insns

def is_valid_function(project, func):
    segment = project.loader.find_segment_containing(func.addr)
    if not segment:
        return False
    if '.text' not in segment.name and 'CODE' not in segment.name:
        return False
    if func.is_simprocedure or func.is_syscall:
        return False
    return True

def get_angr_functions(project):
    cfg = project.analyses.CFGFast(normalize=True, data_references=True)
    functions = {
        addr: func for addr, func in cfg.kb.functions.items()
        if is_valid_function(project, func)
    }
    return cfg, functions

def get_additional_functions_with_capstone(project, existing_funcs):
    text_section = get_text_section(project)
    if not text_section:
        return {}
    code = project.loader.memory.load(text_section.vaddr, text_section.memsize)
    prologue_patterns = [b'\x55\x48\x89\xe5', b'\x40\x55\x48\x89\xe5']
    potential_funcs = {}
    for offset in range(0, len(code) - 5):
        if code[offset:offset+4] in prologue_patterns or code[offset:offset+5] in prologue_patterns:
            func_addr = text_section.vaddr + offset
            if func_addr not in existing_funcs:
                potential_funcs[func_addr] = f"manual_func_{hex(func_addr)}"
    return potential_funcs

def analyze_binary_full(path):
    project = angr.Project(path, auto_load_libs=False)
    text_sec = get_text_section(project)
    if not text_sec:
        raise Exception("Section .text not found")
    code = project.loader.memory.load(text_sec.vaddr, text_sec.memsize)

    branches, total_insns = analyze_code_complexity(code, text_sec.vaddr)

    cfg, angr_funcs = get_angr_functions(project)
    angr_func_addrs = set(angr_funcs.keys())
    extra_funcs = get_additional_functions_with_capstone(project, angr_func_addrs)
    all_func_addrs = angr_func_addrs.union(extra_funcs.keys())

    all_nodes = list(cfg.graph.nodes)
    all_edges = list(cfg.graph.edges)
    blocks = set()
    for addr in all_func_addrs:
        func = cfg.kb.functions.get(addr)
        if not func:
            continue
        for block in func.blocks:
            blocks.add(block.addr)

    # Real cyclomatic complexity over the recovered CFG: E - N + 2P, with P the
    # number of procedures. It used to be literally `branches + 1`, so the two
    # boxplots boxplot_tech.py draws from `branches` and `cyclomatic_complexity`
    # were the same series presented as two independent findings -- visible in the
    # shipped data as -18.12% against -18.11% for the same binary. It was also not
    # the cyclomatic complexity of anything: a linear sweep of .text has no node,
    # edge or connected-component term in it.
    cyclomatic = len(all_edges) - len(all_nodes) + 2 * len(all_func_addrs)

    return {
        "path": path,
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

def find_original_binaries(root_dir):
    for subdir, _, files in os.walk(root_dir):
        for file in files:
            if file.endswith(".exe") and ".cff." not in file and ".junk." not in file:
                yield os.path.join(subdir, file)

def write_header_if_needed(path, fieldnames):
    if not os.path.exists(path):
        with open(path, "w", newline="", encoding="utf-8") as f:
            writer = csv.DictWriter(f, fieldnames=fieldnames)
            writer.writeheader()

def append_result(row):
    with open(OUTPUT_CSV, "a", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=row.keys())
        writer.writerow(row)

def main():
    metrics = [
        "file_size", "branches", "instructions", "branch_density",
        "cyclomatic_complexity", "functions", "blocks", "nodes", "edges"
    ]
    fieldnames = ["Original", "Variant", "Type"]
    for m in metrics:
        fieldnames.extend([f"{m}_orig", f"{m}_variant", f"{m}_diff(%)"])
    with open(OUTPUT_CSV, "w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=fieldnames)
        writer.writeheader()

    for orig in find_original_binaries("../binary_test"):
        try:
            base = analyze_binary_full(orig)
        except Exception as e:
            print(f"[!] Error analyzing original {orig}: {e}")
            continue

        base_name, _ = os.path.splitext(orig)
        for suffix in [".cff.exe", ".junk.exe"]:
            vpath = base_name + suffix
            if not os.path.exists(vpath):
                continue
            try:
                variant = analyze_binary_full(vpath)
            except Exception as e:
                print(f"[!] Error analyzing variant {vpath}: {e}")
                continue

            row = {
                "Original": os.path.basename(orig),
                "Variant": os.path.basename(vpath),
                "Type": "cff" if ".cff." in vpath else "junk"
            }
            for m in metrics:
                b = base[m]
                v = variant[m]
                row[f"{m}_orig"] = round(b, 4) if isinstance(b, float) else b
                row[f"{m}_variant"] = round(v, 4) if isinstance(v, float) else v
                row[f"{m}_diff(%)"] = round(percent_diff(v, b), 2)
            append_result(row)
            print(f"[✓] Written {row['Original']} → {row['Variant']}")

    print(f"\n✅ Completed writing to: {OUTPUT_CSV}")

if __name__ == "__main__":
    main()
