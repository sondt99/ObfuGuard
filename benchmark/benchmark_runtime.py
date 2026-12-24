import argparse
import os
import csv
import time
import subprocess
import logging
import statistics
import gc
import psutil
import sys
from typing import List, Tuple, Optional

import benchlib

# Turn off logs
logging.getLogger().setLevel(logging.CRITICAL)

# Output files
DEFAULT_OUTPUT_CSV = "benchmark_runtime_only.csv"
DEFAULT_OUTPUT_DETAILED = "benchmark_runtime_detailed.csv"
DEFAULT_ROOT = "../binary_test"


def parse_args():
    ap = argparse.ArgumentParser(
        description="Wall-clock cost of running an obfuscated program against "
                    "its original (PE and ELF)."
    )
    ap.add_argument("--root", default=DEFAULT_ROOT,
                    help=f"directory to walk (default: {DEFAULT_ROOT})")
    ap.add_argument("--out", default=DEFAULT_OUTPUT_CSV,
                    help=f"summary CSV (default: {DEFAULT_OUTPUT_CSV})")
    ap.add_argument("--out-detailed", default=DEFAULT_OUTPUT_DETAILED,
                    help=f"per-binary CSV (default: {DEFAULT_OUTPUT_DETAILED})")
    return ap.parse_args()

# Benchmark configuration
class BenchmarkConfig:
    WARMUP_RUNS = 3              # Number of warm-up runs
    MEASUREMENT_RUNS = 10        # Number of official measurement runs
    TIMEOUT_SECONDS = 5          # Timeout for each run
    OUTLIER_THRESHOLD = 2.5      # Z-score to remove outliers
    CPU_AFFINITY = 0             # Fixed CPU core (None = don't set)
    HIGH_PRIORITY = True         # Run with high priority
    IDLE_TIME = 0.1              # Wait time between measurements (seconds)
    MIN_VALID_RUNS = 5           # Minimum valid runs for valid results

def set_process_priority():
    """Set high priority for benchmark process"""
    if not BenchmarkConfig.HIGH_PRIORITY:
        return
    
    try:
        p = psutil.Process(os.getpid())
        if sys.platform == "win32":
            p.nice(psutil.HIGH_PRIORITY_CLASS)
        else:
            p.nice(-10)  # Unix/Linux (requires sudo)
    except Exception as e:
        print(f"[!] Cannot set high priority: {e}")

def set_cpu_affinity():
    """Bind process to fixed CPU core"""
    if BenchmarkConfig.CPU_AFFINITY is None:
        return
    
    try:
        p = psutil.Process(os.getpid())
        p.cpu_affinity([BenchmarkConfig.CPU_AFFINITY])
    except Exception as e:
        print(f"[!] Cannot set CPU affinity: {e}")

def wait_for_system_idle():
    """Wait for system to stabilize before measurement"""
    time.sleep(BenchmarkConfig.IDLE_TIME)
    gc.collect()
    gc.disable()  # Turn off GC during measurement

def restore_system_state():
    """Restore system state after measurement"""
    gc.enable()
    gc.collect()

def remove_outliers(values: List[float]) -> List[float]:
    """Remove outliers using Z-score"""
    if len(values) < 3:
        return values
    
    mean = statistics.mean(values)
    stdev = statistics.stdev(values)
    
    if stdev == 0:
        return values
    
    z_scores = [(x - mean) / stdev for x in values]
    filtered = [v for v, z in zip(values, z_scores) 
                if abs(z) < BenchmarkConfig.OUTLIER_THRESHOLD]
    
    # Ensure enough measurements remain
    if len(filtered) < BenchmarkConfig.MIN_VALID_RUNS:
        # If too many are removed, keep MIN_VALID_RUNS values closest to mean
        sorted_by_distance = sorted(values, key=lambda x: abs(x - mean))
        return sorted_by_distance[:BenchmarkConfig.MIN_VALID_RUNS]
    
    return filtered

def _run_kwargs() -> dict:
    """Subprocess arguments shared by the probe and the measured runs."""
    startupinfo = None
    if os.name == "nt":
        startupinfo = subprocess.STARTUPINFO()
        startupinfo.dwFlags |= subprocess.STARTF_USESHOWWINDOW
        startupinfo.wShowWindow = subprocess.SW_HIDE
    return dict(
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
        stdin=subprocess.DEVNULL,
        timeout=BenchmarkConfig.TIMEOUT_SECONDS,
        startupinfo=startupinfo,
        creationflags=(subprocess.CREATE_NO_WINDOW if os.name == "nt" else 0),
    )


def why_it_cannot_start(path: str) -> Optional[str]:
    """One attempt, before thirteen of them, to find out whether this host can
    start the binary at all.

    Without it a binary this host cannot run is reported once per warm-up and
    once per measurement -- thirteen identical lines, then a fourteenth saying
    there were not enough valid runs. The two reasons worth separating from a
    slow program are an ELF without its execute bit, and an aarch64 image on
    an x86-64 host: neither is a measurement, and neither is a failure of the
    thing being measured.
    """
    try:
        subprocess.run([path], **_run_kwargs())
    except subprocess.TimeoutExpired:
        return None          # slow is not "cannot start"; let the real runs judge
    except PermissionError:
        return "not executable (chmod +x, or rebuild with a tool that sets the bit)"
    except OSError as e:
        return e.strerror or str(e)
    return None


def single_runtime_measurement(path: str) -> Tuple[float, bool]:
    """
    Measure runtime once
    Returns: (runtime_ms, is_valid)
    """
    wait_for_system_idle()
    
    try:
        # Use perf_counter_ns for highest accuracy
        start_ns = time.perf_counter_ns()

        result = subprocess.run([path], **_run_kwargs())

        end_ns = time.perf_counter_ns()
        runtime_ms = (end_ns - start_ns) / 1_000_000.0
        
        restore_system_state()
        
        # Check exit code
        if result.returncode != 0:
            print(f"  [!] Non-zero exit code: {result.returncode}")
            return runtime_ms, False
        
        return runtime_ms, True
        
    except subprocess.TimeoutExpired:
        restore_system_state()
        return -1, False
    except PermissionError:
        # Worth naming rather than folding into the handler below: ObfuGuard wrote every ELF with ofstream's default mode and no execute bit, so on Linux this is what a correctly obfuscated program looked like.
        restore_system_state()
        print(f"  [!] Not executable: {path} (chmod +x, or re-run a build that sets the bit)")
        return -2, False
    except OSError as e:
        # Exec-format errors land here: an aarch64 binary on an x86-64 host cannot be timed, and saying so beats reporting it as a failed run.
        restore_system_state()
        print(f"  [!] Cannot start {os.path.basename(path)}: {e}")
        return -2, False
    except Exception as e:
        restore_system_state()
        print(f"  [!] Error: {e}")
        return -2, False

def benchmark_runtime_with_stats(path: str) -> Optional[dict]:
    """
    Run benchmark multiple times and calculate statistics
    Returns: dict with metrics or None if error
    """
    print(f"\n[*] Benchmarking: {os.path.basename(path)}")

    blocked = why_it_cannot_start(path)
    if blocked:
        print(f"  [!] Cannot start it: {blocked}")
        return None

    # Warm-up runs
    print(f"  Warm-up ({BenchmarkConfig.WARMUP_RUNS} runs)...", end='', flush=True)
    for i in range(BenchmarkConfig.WARMUP_RUNS):
        runtime, _ = single_runtime_measurement(path)
        print("." if runtime > 0 else "x", end='', flush=True)
    print(" done")
    
    # Measurement runs
    valid_runs = []
    failed_runs = 0
    
    print(f"  Measuring ({BenchmarkConfig.MEASUREMENT_RUNS} runs)...", end='', flush=True)
    for i in range(BenchmarkConfig.MEASUREMENT_RUNS):
        runtime, is_valid = single_runtime_measurement(path)
        
        if runtime > 0 and is_valid:
            valid_runs.append(runtime)
            print(".", end='', flush=True)
        else:
            failed_runs += 1
            print("x", end='', flush=True)
    print(" done")
    
    if len(valid_runs) < BenchmarkConfig.MIN_VALID_RUNS:
        print(f"  [!] Not enough valid runs ({len(valid_runs)}/{BenchmarkConfig.MIN_VALID_RUNS})")
        return None
    
    # Remove outliers
    filtered_runs = remove_outliers(valid_runs)
    outliers_removed = len(valid_runs) - len(filtered_runs)

    # Calculate statistics
    stats = {
        'mean': statistics.mean(filtered_runs),
        'median': statistics.median(filtered_runs),
        'stdev': statistics.stdev(filtered_runs) if len(filtered_runs) > 1 else 0,
        'min': min(filtered_runs),
        'max': max(filtered_runs),
        'valid_runs': len(filtered_runs),
        'total_runs': BenchmarkConfig.MEASUREMENT_RUNS,
        'outliers_removed': outliers_removed,
        'cv': 0  # Coefficient of variation
    }
    
    # Calculate CV (coefficient of variation)
    if stats['mean'] > 0:
        stats['cv'] = (stats['stdev'] / stats['mean']) * 100
    
    print(f"  Mean: {stats['mean']:.3f}ms ± {stats['stdev']:.3f}ms (CV: {stats['cv']:.1f}%)")
    print(f"  Valid runs: {stats['valid_runs']}/{stats['total_runs']}, Outliers: {stats['outliers_removed']}")
    
    return stats

def percent_diff(new, old):
    return 0.0 if old == 0 else (new - old) / old * 100.0

def write_csv_headers(out_path, detailed_path):
    """Create headers for both CSV files"""
    # Main CSV (summary)
    fieldnames_main = [
        "Original", "Variant", "Type", "Format", "Arch",
        "runtime_orig_mean", "runtime_variant_mean", "runtime_diff(%)",
        "orig_cv(%)", "variant_cv(%)"
    ]
    with open(out_path, "w", newline="", encoding="utf-8") as f:
        csv.DictWriter(f, fieldnames=fieldnames_main).writeheader()

    # Detailed CSV
    fieldnames_detail = [
        "Binary", "Type", "Mean", "Median", "StdDev", "Min", "Max",
        "CV(%)", "ValidRuns", "TotalRuns", "OutliersRemoved"
    ]
    with open(detailed_path, "w", newline="", encoding="utf-8") as f:
        csv.DictWriter(f, fieldnames=fieldnames_detail).writeheader()

def append_detailed_stats(detailed_path, binary_path, binary_type, stats):
    """Write detailed statistics"""
    row = {
        "Binary": os.path.basename(binary_path),
        "Type": binary_type,
        "Mean": round(stats['mean'], 3),
        "Median": round(stats['median'], 3),
        "StdDev": round(stats['stdev'], 3),
        "Min": round(stats['min'], 3),
        "Max": round(stats['max'], 3),
        "CV(%)": round(stats['cv'], 2),
        "ValidRuns": stats['valid_runs'],
        "TotalRuns": stats['total_runs'],
        "OutliersRemoved": stats['outliers_removed']
    }
    with open(detailed_path, "a", newline="", encoding="utf-8") as f:
        csv.DictWriter(f, fieldnames=row.keys()).writerow(row)

def append_comparison_row(out_path, pair, orig_stats, variant_stats):
    """Write comparison to main CSV"""
    row = {
        "Original": os.path.basename(pair.original),
        "Variant": os.path.basename(pair.variant),
        "Type": pair.kind,
        "Format": pair.fmt,
        # Read from the header, not from a loaded image: this collector runs binaries, it never loads one, and the machine still has to be on the row or the rows cannot be split again.
        "Arch": benchlib.sniff_arch(pair.original) or "unknown",
        "runtime_orig_mean": round(orig_stats['mean'], 3),
        "runtime_variant_mean": round(variant_stats['mean'], 3),
        "runtime_diff(%)": round(percent_diff(variant_stats['mean'], orig_stats['mean']), 2),
        "orig_cv(%)": round(orig_stats['cv'], 2),
        "variant_cv(%)": round(variant_stats['cv'], 2)
    }
    with open(out_path, "a", newline="", encoding="utf-8") as f:
        csv.DictWriter(f, fieldnames=row.keys()).writerow(row)

def main():
    args = parse_args()
    print(f"=== Enhanced Runtime Benchmark ===")
    print(f"Warm-up runs: {BenchmarkConfig.WARMUP_RUNS}")
    print(f"Measurement runs: {BenchmarkConfig.MEASUREMENT_RUNS}")
    print(f"Outlier threshold: {BenchmarkConfig.OUTLIER_THRESHOLD} σ")
    print(f"CPU affinity: {BenchmarkConfig.CPU_AFFINITY}")
    print(f"High priority: {BenchmarkConfig.HIGH_PRIORITY}")

    # System setup
    set_process_priority()
    set_cpu_affinity()

    # Corpus first, output files second: the other order leaves two empty CSVs behind when the run refuses.
    pairs = benchlib.require_pairs(args.root)
    print(f"{len(pairs)} pair(s) under {os.path.abspath(args.root)}")

    write_csv_headers(args.out, args.out_detailed)

    written = 0
    cache = {}
    for pair in pairs:
        if pair.original not in cache:
            stats = benchmark_runtime_with_stats(pair.original)
            cache[pair.original] = stats
            if stats:
                append_detailed_stats(args.out_detailed, pair.original, "original", stats)
        orig_stats = cache[pair.original]
        if not orig_stats:
            print(f"[!] Skipping {pair.original} due to benchmark error")
            continue

        variant_stats = benchmark_runtime_with_stats(pair.variant)
        if not variant_stats:
            print(f"[!] Skipping {pair.variant} due to benchmark error")
            continue

        append_detailed_stats(args.out_detailed, pair.variant, pair.kind, variant_stats)
        append_comparison_row(args.out, pair, orig_stats, variant_stats)
        written += 1

        diff = percent_diff(variant_stats['mean'], orig_stats['mean'])
        print(f"[✓] {pair.kind.upper()}: {diff:+.2f}% "
              f"({orig_stats['mean']:.3f}ms → {variant_stats['mean']:.3f}ms)")

    # Every binary refusing to start is the shape this suite hit on Linux for as long as the tool wrote ELF files with no execute bit. It used to end here with a tick.
    if written == 0:
        benchlib.discard_empty(args.out, args.out_detailed)
        raise SystemExit(
            "No pair produced a measurement; no CSV was kept.\n"
            "  A corpus whose binaries this host cannot start measures nothing:\n"
            "  look above for 'Cannot start it'. An aarch64 image needs an aarch64\n"
            "  host (or qemu-user); nothing here can time it on x86-64."
        )

    print(f"\n✅ Completed: {written} comparison(s)")
    print(f"📊 Summary results: {args.out}")
    print(f"📊 Detailed results: {args.out_detailed}")

if __name__ == "__main__":
    main()
