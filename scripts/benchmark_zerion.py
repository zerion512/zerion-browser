import argparse
import json
import os
import statistics
import subprocess
import sys
import time
from pathlib import Path


def measure_process_startup(exe_path: Path, runs: int, wait_secs: float) -> list[float]:
    timings = []
    for _ in range(runs):
        t0 = time.perf_counter()
        proc = subprocess.Popen([str(exe_path)])
        ready_ms = None
        deadline = t0 + max(wait_secs, 3.0)
        while time.perf_counter() < deadline:
            if proc.poll() is not None:
                break
            if ready_ms is None and (time.perf_counter() - t0) >= 0.25:
                ready_ms = (time.perf_counter() - t0) * 1000.0
            time.sleep(0.05)
        proc.terminate()
        try:
            proc.wait(timeout=4)
        except subprocess.TimeoutExpired:
            proc.kill()
        if ready_ms is not None:
            timings.append(round(ready_ms, 2))
        time.sleep(0.6)
    return timings


def query_windows_tree_metrics(exe_name: str) -> dict:
    ps = (
        f"$procs = Get-Process -Name '{exe_name}', 'msedgewebview2' -ErrorAction SilentlyContinue; "
        "$ws = ($procs | Measure-Object -Property WorkingSet64 -Sum).Sum; "
        "$cpu = ($procs | Measure-Object -Property CPU -Sum).Sum; "
        "[PSCustomObject]@{ count = $procs.Count; ram_mb = [math]::Round(($ws / 1MB), 2); cpu_s = [math]::Round($cpu, 2) } | ConvertTo-Json"
    )
    out = subprocess.check_output(["powershell", "-NoProfile", "-Command", ps], text=True)
    return json.loads(out)


def run_rust_security_suite(repo_root: Path) -> dict:
    t0 = time.perf_counter()
    res = subprocess.run(
        ["cargo", "test", "--manifest-path", str(repo_root / "src-tauri" / "Cargo.toml"), "--release"],
        capture_output=True,
        text=True,
    )
    elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 2)
    return {
        "exit_code": res.returncode,
        "elapsed_ms": elapsed_ms,
        "summary_lines": [ln for ln in res.stdout.splitlines() if "test result:" in ln],
    }


def main() -> None:
    parser = argparse.ArgumentParser(description="Zerion Browser local benchmark runner")
    parser.add_argument("--exe", type=Path, default=Path("src-tauri/target/release/zerion.exe"))
    parser.add_argument("--runs", type=int, default=3)
    parser.add_argument("--out", type=Path, default=Path("benchmark_report.json"))
    args = parser.parse_args()

    repo_root = Path(__file__).resolve().parent.parent
    report = {
        "platform": sys.platform,
        "timestamp_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "rust_release_tests": run_rust_security_suite(repo_root),
    }

    exe_path = args.exe if args.exe.is_absolute() else (repo_root / args.exe)
    if exe_path.exists() and os.name == "nt":
        cold = measure_process_startup(exe_path, 1, 3.0)
        warm = measure_process_startup(exe_path, max(1, args.runs), 2.5)
        report["startup_ms"] = {
            "cold": cold[0] if cold else None,
            "warm_samples": warm,
            "warm_median": round(statistics.median(warm), 2) if warm else None,
        }
        proc = subprocess.Popen([str(exe_path)])
        time.sleep(4.0)
        report["idle_tree_metrics"] = query_windows_tree_metrics(exe_path.stem)
        proc.terminate()
        try:
            proc.wait(timeout=4)
        except subprocess.TimeoutExpired:
            proc.kill()
    else:
        report["startup_ms"] = "skipped (build release binary on Windows first: npm run build:all)"

    args.out.write_text(json.dumps(report, indent=2), encoding="utf-8", newline="\n")
    print(json.dumps(report, indent=2))


if __name__ == "__main__":
    main()
