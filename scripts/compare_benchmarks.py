"""Compare wall-clock times for the isolated Criterion suites on one runner."""

import argparse
import json
import math
from pathlib import Path


EXPECTED = {
    "kx/x25519mlkem768_full/quantaegis_rustls",
    "tls13/handshake_x25519mlkem768_ed25519_aes256/quantaegis_rustls",
    *(f"quic/1rtt_encrypt_decrypt/quantaegis_{cipher}/{size}"
      for cipher in ("aes256gcm", "chacha20poly1305") for size in (1200, 16384)),
}
MAX_SLOWDOWN = 0.15


def read_results(root):
    results = {}
    for path in root.glob("**/new/benchmark.json"):
        name = json.loads(path.read_bytes())["full_id"]
        if name not in EXPECTED:
            continue
        if name in results:
            raise ValueError(f"Duplicate benchmark {name} in {root}")
        stats = json.loads(path.with_name("estimates.json").read_bytes())
        estimate = stats["median"]
        ci = estimate["confidence_interval"]
        low, mid, high = ci["lower_bound"], estimate["point_estimate"], ci["upper_bound"]
        if not (0 < low <= mid <= high and math.isfinite(high) and ci["confidence_level"] == 0.95):
            raise ValueError(f"Invalid 95% interval for {name}")
        results[name] = (low, mid, high)
    missing = EXPECTED - results.keys()
    if missing:
        raise ValueError(f"Missing benchmarks in {root}: {sorted(missing)}")
    return results


def compare(reference, candidate):
    print("\nMedian time per operation in ns. A lower time is better.\n")
    print("| Operation | Reference | Candidate | Change | Result |")
    print("| --- | ---: | ---: | ---: | --- |")
    regressions = set()
    for name in sorted(EXPECTED):
        _, base, base_high = reference[name]
        current_low, current, _ = candidate[name]
        change = current / base - 1
        if current_low / base_high > 1 + MAX_SLOWDOWN:
            result = "regression"
            regressions.add(name)
        elif current / base > 1 + MAX_SLOWDOWN:
            result = "review variance"
        else:
            result = "pass"
        print(f"| `{name}` | {base:.1f} | {current:.1f} | {change:+.1%} | {result} |")
    return regressions


def check_runs(runs):
    reports = []
    for run in runs:
        print(f"## Criterion comparison ({run.name})")
        reports.append(compare(read_results(run / "reference"), read_results(run / "candidate")))
    return set.intersection(*reports)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("runs", type=Path, nargs=2, metavar=("FORWARD", "REVERSE"),
                        help="Each contains reference/ and candidate/")
    confirmed = check_runs(parser.parse_args().runs)
    if confirmed:
        raise SystemExit(f"Repeated slowdown above {MAX_SLOWDOWN:.0%}: {sorted(confirmed)}")
