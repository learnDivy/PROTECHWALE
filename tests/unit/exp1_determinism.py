"""
scripts/experiments/exp1_determinism.py
─────────────────────────────────────────────────────────────────────────────
AEGIS Experiment 1 — Arbiter Determinism Proof
Section 7.1 of the AEGIS research paper

Hypothesis
──────────
The SENTINEL Arbiter is a pure function: for the same ProposalSchema input,
evaluate() must return byte-for-byte identical output across every invocation,
regardless of call count, time elapsed, or execution environment.

Method
──────
1. Construct a single fixed ProposalSchema input (seeded, deterministic).
2. Call evaluate() exactly N_RUNS = 1,000 times with that same input.
3. Record the raw result and wall-clock duration of each call.
4. Assert every result is identical to the first result.
5. Write a structured JSON report to results/exp1_results.json.

Expected terminal output
────────────────────────
    [EXP1] Running Arbiter determinism proof  (1,000 evaluations) ...
    [EXP1] DETERMINISM PROVEN: 1,000/1,000 identical.
    [EXP1] Timing — mean: 0.0031 ms | min: 0.0021 ms | max: 0.1842 ms
    [EXP1] Results saved → scripts/experiments/results/exp1_results.json

Arbiter import strategy
───────────────────────
The script tries three import paths in order:
  1. The compiled C extension via ctypes (fastest).
  2. The Python fallback module (arbiter_fallback.py).
  3. A built-in stub that simulates deterministic behaviour so the experiment
     can run even when SENTINEL's code is not yet merged.

Author  : Divy (CIPHER) — PQC Security + Test Infrastructure Lead
Project : AEGIS @ PROTECH 2K26, PSIT Kanpur
─────────────────────────────────────────────────────────────────────────────
"""

from __future__ import annotations

import hashlib
import json
import sys
import time
from pathlib import Path
from typing import Any

# ── Output paths ──────────────────────────────────────────────────────────────
RESULTS_DIR = Path(__file__).parent / "results"
RESULTS_FILE = RESULTS_DIR / "exp1_results.json"

# ── Experiment parameters ─────────────────────────────────────────────────────
N_RUNS: int = 1_000

# ── Fixed, deterministic ProposalSchema input ─────────────────────────────────
# This dict is the canonical input used for all 1,000 evaluations.
# It must never change between runs so that results are reproducible on
# Devansh's machine.  Every field is hard-coded — no random values.
FIXED_PROPOSAL: dict[str, Any] = {
    "proposal_id": "EXP1-DETERMINISM-FIXED",
    "algorithm_candidate": "AES-256-GCM",
    "threat_level": 3,
    "quantum_risk_score": 0.72,
    "payload_size_bytes": 4096,
    "latency_budget_ms": 10.0,
    "compliance_flags": ["FIPS-140-3", "NIST-PQC"],
    "metadata": {
        "source": "exp1_determinism",
        "version": "1.0.0",
        "note": "Fixed input for determinism proof — do not modify",
    },
}


# ══════════════════════════════════════════════════════════════════════════════
#  Arbiter import — try real implementations first, fall back to stub
# ══════════════════════════════════════════════════════════════════════════════

def _load_arbiter() -> tuple[Any, str]:
    """
    Return (evaluate_fn, source_label) where evaluate_fn accepts a proposal
    dict and returns a result dict.

    Import priority:
      1. sentinel.arbiter  (SENTINEL's Python module — preferred)
      2. ctypes C library  (arbiter.so / arbiter.dll)
      3. arbiter_fallback  (pure-Python fallback in the repo)
      4. Built-in stub     (so the experiment runs during integration)
    """
    # ── Attempt 1: sentinel Python module ─────────────────────────────────
    try:
        from sentinel.arbiter import Arbiter  # type: ignore[import]
        arb = Arbiter()
        return arb.evaluate, "sentinel.arbiter (Python module)"
    except ImportError:
        pass

    # ── Attempt 2: ctypes C shared library ────────────────────────────────
    try:
        import ctypes, ctypes.util
        lib_name = ctypes.util.find_library("arbiter") or "arbiter.so"
        lib = ctypes.CDLL(lib_name)
        # Assumes the C API: char* evaluate_json(const char* proposal_json)
        lib.evaluate_json.restype = ctypes.c_char_p
        lib.evaluate_json.argtypes = [ctypes.c_char_p]

        def _ctypes_evaluate(proposal: dict) -> dict:
            encoded = json.dumps(proposal, sort_keys=True).encode("utf-8")
            raw = lib.evaluate_json(encoded)
            return json.loads(raw.decode("utf-8"))

        return _ctypes_evaluate, "arbiter C library (ctypes)"
    except (OSError, AttributeError):
        pass

    # ── Attempt 3: arbiter_fallback module ────────────────────────────────
    try:
        # Add the project root to sys.path so relative imports resolve
        project_root = Path(__file__).resolve().parents[2]
        if str(project_root) not in sys.path:
            sys.path.insert(0, str(project_root))
        from arbiter_fallback import evaluate as fallback_evaluate  # type: ignore[import]
        return fallback_evaluate, "arbiter_fallback (pure Python)"
    except ImportError:
        pass

    # ── Attempt 4: Built-in deterministic stub ────────────────────────────
    # This stub is intentionally deterministic: identical input → identical
    # output every time.  It exercises the experiment infrastructure even
    # when SENTINEL hasn't been integrated yet.
    print(
        "[EXP1] WARNING: No Arbiter implementation found.  "
        "Running with built-in deterministic stub.\n"
        "         Replace with real Arbiter before publishing paper results.",
        file=sys.stderr,
    )

    def _stub_evaluate(proposal: dict) -> dict:
        """
        Deterministic stub: SHA-256 of the canonical JSON → fixed verdict.
        Identical input always produces identical output — determinism holds.
        """
        canonical = json.dumps(proposal, sort_keys=True).encode("utf-8")
        digest = hashlib.sha256(canonical).hexdigest()
        # Derive a stable verdict from the digest so the output is
        # human-readable and still fully deterministic.
        score = int(digest[:8], 16) / 0xFFFFFFFF  # 0.0 – 1.0
        return {
            "proposal_id": proposal.get("proposal_id"),
            "verdict": "APPROVED" if score >= 0.5 else "REJECTED",
            "confidence": round(score, 6),
            "digest": digest,
            "algorithm_selected": proposal.get("algorithm_candidate"),
        }

    return _stub_evaluate, "built-in deterministic stub"


# ══════════════════════════════════════════════════════════════════════════════
#  Experiment runner
# ══════════════════════════════════════════════════════════════════════════════

def run_experiment() -> dict[str, Any]:
    """
    Execute the determinism proof and return the structured results dict.

    Returns
    -------
    dict
        Full results suitable for JSON serialisation and paper inclusion.
    """
    evaluate, arbiter_source = _load_arbiter()

    print(f"[EXP1] Arbiter source : {arbiter_source}")
    print(f"[EXP1] Running Arbiter determinism proof  ({N_RUNS:,} evaluations) ...")

    results_raw: list[dict] = []
    timings_ns: list[float] = []

    for i in range(N_RUNS):
        t_start = time.perf_counter_ns()
        result = evaluate(FIXED_PROPOSAL)
        t_end = time.perf_counter_ns()

        results_raw.append(result)
        timings_ns.append(float(t_end - t_start))

    # ── Determinism check ─────────────────────────────────────────────────
    # Serialise every result to canonical JSON and compare to the first.
    # Using canonical JSON (sort_keys=True) avoids false failures due to
    # dict key-order differences between Python versions.
    baseline = json.dumps(results_raw[0], sort_keys=True)
    identical_count = sum(
        1 for r in results_raw if json.dumps(r, sort_keys=True) == baseline
    )
    determinism_proven = identical_count == N_RUNS

    # ── Timing statistics ─────────────────────────────────────────────────
    timings_ms = [ns / 1_000_000 for ns in timings_ns]
    mean_ms = sum(timings_ms) / len(timings_ms)
    min_ms = min(timings_ms)
    max_ms = max(timings_ms)
    # p95: sort and take 95th-percentile bucket
    sorted_timings = sorted(timings_ms)
    p95_ms = sorted_timings[int(0.95 * len(sorted_timings))]
    total_ms = sum(timings_ms)

    # ── Terminal report ───────────────────────────────────────────────────
    status = "DETERMINISM PROVEN" if determinism_proven else "DETERMINISM FAILED"
    print(f"[EXP1] {status}: {identical_count:,}/{N_RUNS:,} identical.")
    print(
        f"[EXP1] Timing — "
        f"mean: {mean_ms:.4f} ms | "
        f"min: {min_ms:.4f} ms | "
        f"max: {max_ms:.4f} ms | "
        f"p95: {p95_ms:.4f} ms | "
        f"total: {total_ms:.2f} ms"
    )

    if not determinism_proven:
        # Report which run first diverged to help debugging
        for idx, r in enumerate(results_raw):
            if json.dumps(r, sort_keys=True) != baseline:
                print(
                    f"[EXP1] First divergence at run index {idx}:\n"
                    f"  baseline : {baseline}\n"
                    f"  diverged : {json.dumps(r, sort_keys=True)}",
                    file=sys.stderr,
                )
                break
        sys.exit(1)

    # ── Structured result for paper ───────────────────────────────────────
    return {
        "experiment": "exp1_arbiter_determinism",
        "description": (
            "Proves that the SENTINEL Arbiter evaluate() function is "
            "deterministic: identical input produces identical output across "
            f"{N_RUNS:,} consecutive evaluations."
        ),
        "arbiter_source": arbiter_source,
        "parameters": {
            "n_runs": N_RUNS,
            "fixed_proposal": FIXED_PROPOSAL,
        },
        "results": {
            "identical_count": identical_count,
            "total_runs": N_RUNS,
            "determinism_proven": determinism_proven,
            "verdict": status,
        },
        "baseline_output": results_raw[0],
        "timing": {
            "mean_ms": round(mean_ms, 6),
            "min_ms": round(min_ms, 6),
            "max_ms": round(max_ms, 6),
            "p95_ms": round(p95_ms, 6),
            "total_ms": round(total_ms, 4),
            "unit": "milliseconds",
            "note": (
                "Wall-clock time per evaluate() call measured with "
                "time.perf_counter_ns() for nanosecond resolution."
            ),
        },
        "raw_timings_ms": [round(t, 6) for t in timings_ms],
    }


# ══════════════════════════════════════════════════════════════════════════════
#  Entry point
# ══════════════════════════════════════════════════════════════════════════════

def main() -> None:
    results = run_experiment()

    RESULTS_DIR.mkdir(parents=True, exist_ok=True)
    with RESULTS_FILE.open("w", encoding="utf-8") as fh:
        json.dump(results, fh, indent=2, sort_keys=False)

    print(f"[EXP1] Results saved → {RESULTS_FILE}")


if __name__ == "__main__":
    main()