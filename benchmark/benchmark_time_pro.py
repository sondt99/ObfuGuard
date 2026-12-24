import argparse
import os
import csv
import statistics
import time
import logging
import angr

import benchlib

# Hide logs to keep terminal clean
for lib in ["angr", "cle", "pyvex"]:
    logging.getLogger(lib).setLevel(logging.CRITICAL)

DEFAULT_OUTPUT_CSV = "benchmark_time_compare.csv"
DEFAULT_ROOT = "../binary_test"


def parse_args():
    ap = argparse.ArgumentParser(
        description="What an automated analyst spends on an original against its "
                    "obfuscated variants (PE and ELF, x86-64 and aarch64)."
    )
    ap.add_argument("--root", default=DEFAULT_ROOT,
                    help=f"directory to walk (default: {DEFAULT_ROOT})")
    ap.add_argument("--out", default=DEFAULT_OUTPUT_CSV,
                    help=f"CSV to write (default: {DEFAULT_OUTPUT_CSV})")
    return ap.parse_args()

# Each timing used to be a single unreplicated sample, so the headline reverse-engineering-cost proxy (time_cfg) carried no measured variance at all -- and boxplot_time.py's remove_outliers() then IQR-trimmed ACROSS BINARIES, which is not a measurement-noise correction. Take several samples per binary and report the median, as benchmark_runtime.py already does. Override with OBFUGUARD_TIMING_REPEATS; a full CFGFast run dominates the cost, so keep it low.
TIMING_REPEATS = max(1, int(os.environ.get("OBFUGUARD_TIMING_REPEATS", "3")))

def analyze_timing_ms(path: str) -> dict:
    # WARM-UP RUN — not measured, just to set up cache
    try:
        project_warm = angr.Project(path, auto_load_libs=False)
        _ = project_warm.analyses.CFGFast(normalize=True)
        text = benchlib.text_section(project_warm)
        if text:
            _ = project_warm.loader.memory.load(text.vaddr, text.memsize)
    except Exception:
        pass  # if warm-up fails, continue with actual measurement

    # MAIN RUN — start actual measurement
    t0 = time.perf_counter()

    # Load binary
    t_load0 = time.perf_counter()
    project = angr.Project(path, auto_load_libs=False)
    t_load1 = time.perf_counter()

    # Build CFGFast
    t_cfg0 = time.perf_counter()
    _ = project.analyses.CFGFast(normalize=True)
    t_cfg1 = time.perf_counter()

    # Disassemble .text. The timed region used to be just `project.loader.memory.load(...)`, a memory-backer copy with no disassembler in it at all, while boxplot_time.py labelled the column "Disassembly Time Difference (%)". The CSV that used to ship here showed what that really measured: 0.014 ms against 855 ms for time_cfg. Run a real linear sweep.
    text = benchlib.text_section(project)
    t_dis0 = time.perf_counter()
    if text:
        code = project.loader.memory.load(text.vaddr, text.memsize)
        # Hard-wired to x86-64 until the tool grew an aarch64 engine. The sweep did not fail on aarch64, it just measured how long capstone takes to decode aarch64 bytes as x86, which is not a disassembly of anything. The same applies to reading an Android armeabi-v7a library as ARM when it is Thumb, so this goes through benchlib.decode, which follows the symbol table on 32-bit ARM.
        insn_count = 0
        for _insn in benchlib.decode(project, code, text.vaddr):
            insn_count += 1
    t_dis1 = time.perf_counter()

    t_end = time.perf_counter()

    return {
        "time_load":   (t_load1 - t_load0) * 1000,
        "time_cfg":    (t_cfg1  - t_cfg0)  * 1000,
        "time_disasm": (t_dis1  - t_dis0)  * 1000,
        "time_total":  (t_end   - t0)      * 1000
    }

def percent_diff(new, old):
    return 0.0 if old == 0 else (new - old) / old * 100.0

def write_csv_header(path):
    fieldnames = ["Original", "Variant", "Type", "Format", "Arch"]
    metrics = ["time_load", "time_cfg", "time_disasm", "time_total"]
    for m in metrics:
        fieldnames += [f"{m}_orig", f"{m}_variant", f"{m}_diff(%)"]
    with open(path, "w", newline="", encoding="utf-8") as f:
        csv.DictWriter(f, fieldnames=fieldnames).writeheader()

def append_comparison_row(out_path, pair, base_metrics, variant_metrics):
    row = {
        "Original": os.path.basename(pair.original),
        "Variant": os.path.basename(pair.variant),
        "Type": pair.kind,
        "Format": pair.fmt,
        "Arch": benchlib.sniff_arch(pair.original) or "unknown",
    }
    for key in ["time_load", "time_cfg", "time_disasm", "time_total"]:
        orig = base_metrics[key]
        var = variant_metrics[key]
        row[f"{key}_orig"] = round(orig, 3)
        row[f"{key}_variant"] = round(var, 3)
        row[f"{key}_diff(%)"] = round(percent_diff(var, orig), 2)
    with open(out_path, "a", newline="", encoding="utf-8") as f:
        csv.DictWriter(f, fieldnames=row.keys()).writerow(row)

def analyze_timing_median_ms(path: str, repeats: int = TIMING_REPEATS) -> dict:
    """Median of `repeats` independent runs, per metric."""
    samples = [analyze_timing_ms(path) for _ in range(repeats)]
    return {key: statistics.median(s[key] for s in samples) for key in samples[0]}


def main():
    args = parse_args()
    print(f"Timing repeats per binary: {TIMING_REPEATS} (median reported)")
    # Corpus first, output file second: the other order leaves an empty CSV behind when the run refuses.
    pairs = benchlib.require_pairs(args.root)
    print(f"{len(pairs)} pair(s) under {os.path.abspath(args.root)}")

    write_csv_header(args.out)

    written = 0
    cache = {}
    for pair in pairs:
        # One original can have two variants; timing it twice costs a full CFGFast run and buys nothing.
        if pair.original not in cache:
            try:
                cache[pair.original] = analyze_timing_median_ms(pair.original)
            except Exception as e:
                print(f"[!] Error analyzing original {pair.original}: {e}")
                cache[pair.original] = None
        base_metrics = cache[pair.original]
        if base_metrics is None:
            continue

        try:
            variant_metrics = analyze_timing_median_ms(pair.variant)
        except Exception as e:
            print(f"[!] Error analyzing {pair.variant}: {e}")
            continue

        append_comparison_row(args.out, pair, base_metrics, variant_metrics)
        written += 1
        print(f"[✓] Comparison {os.path.basename(pair.original)} "
              f"→ {os.path.basename(pair.variant)} completed.")

    if written == 0:
        benchlib.discard_empty(args.out)
        raise SystemExit(
            "Every pair failed to analyse; no CSV was kept. See the errors above."
        )
    print(f"\n✅ {written} row(s) saved to: {args.out}")

if __name__ == "__main__":
    main()
