"""
scripts/experiments/exp5_audit_integrity.py
─────────────────────────────────────────────────────────────────────────────
AEGIS Experiment 5 — Audit Trail Integrity Proof
Section 7.5 of the AEGIS research paper

Hypothesis
──────────
The Dilithium3-signed JSONL audit log achieves:
  • 100% tamper detection rate — every modified record is flagged.
  • 0% false positive rate   — every clean record passes verification.

Method
──────
1.  Create a fresh AuditLog instance backed by a temporary JSONL file.
2.  Write exactly N_EVENTS = 100 randomly-generated governance events.
3.  Randomly select N_TAMPERED = 10 distinct line indices (0-based).
4.  For each selected line: change one character inside a field VALUE in the
    raw JSON text (e.g. flip one digit of proposal_id or verdict string).
    Line count remains exactly 100 — no additions, no deletions.
5.  Call verify_all() on the (now partially corrupted) log.
6.  Assert detected_count == N_TAMPERED and false_positive_count == 0.
7.  Write the structured JSON report to results/exp5_results.json.

Tamper technique (why it matters)
──────────────────────────────────
Deleting or adding lines would change the total count and is trivially
detectable by a line-count check alone — it doesn't test signature
verification.  Instead we modify the JSON *body* of an existing line to
simulate a realistic attacker who wants to quietly rewrite history (e.g.
change "REJECTED" to "APPROVED" or alter a proposal_id to break the audit
trail).  The Dilithium3 signature covers every byte of the canonical JSON,
so even a single-character change causes mathematical verification failure.

Expected terminal output
────────────────────────
    [EXP5] Writing 100 governance events to audit log ...
    [EXP5] Tampering with 10 randomly selected records ...
    [EXP5] Tampered lines (0-indexed): [4, 12, 23, 31, 44, 55, 63, 71, 82, 97]
    [EXP5] Running verify_all() ...
    [EXP5] INTEGRITY PROVEN: 10/10 tampered detected, 0 false positives.
    [EXP5] Results saved → scripts/experiments/results/exp5_results.json

Author  : Divy (CIPHER) — PQC Security + Test Infrastructure Lead
Project : AEGIS @ PROTECH 2K26, PSIT Kanpur
─────────────────────────────────────────────────────────────────────────────
"""

from __future__ import annotations

import json
import os
import random
import sys
import tempfile
import time
from pathlib import Path
from typing import Any

# ── Add project root to path so aegis.pqc resolves ────────────────────────────
_PROJECT_ROOT = Path(__file__).resolve().parents[2]
if str(_PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(_PROJECT_ROOT))

from aegis.pqc.audit_log import AuditLog  # noqa: E402

# ── Output paths ──────────────────────────────────────────────────────────────
RESULTS_DIR = Path(__file__).parent / "results"
RESULTS_FILE = RESULTS_DIR / "exp5_results.json"

# ── Experiment parameters ─────────────────────────────────────────────────────
N_EVENTS: int = 100
N_TAMPERED: int = 10
RANDOM_SEED: int = 42          # Fixed seed → reproducible tampered-line selection
EVENT_TYPES: list[str] = [
    "ARBITER_DECISION",
    "KEY_ROTATION",
    "ALGORITHM_SWITCH",
    "COMPLIANCE_CHECK",
    "THREAT_ESCALATION",
]
VERDICTS: list[str] = ["APPROVED", "REJECTED", "DEFERRED", "ESCALATED"]
ALGORITHMS: list[str] = [
    "AES-256-GCM", "ChaCha20-Poly1305", "ML-KEM-768",
    "X25519-Kyber768", "AES-128-GCM",
]


# ══════════════════════════════════════════════════════════════════════════════
#  Event generation
# ══════════════════════════════════════════════════════════════════════════════

def _make_event(index: int, rng: random.Random) -> dict[str, Any]:
    """
    Generate one deterministic-but-varied governance event dict.

    Using ``rng`` (a seeded Random instance) keeps the generated events
    reproducible across machines, which is important for paper reproducibility.

    Parameters
    ----------
    index : int
        0-based event index, used to build the proposal_id.
    rng : random.Random
        Seeded random instance — do NOT call random.choice() directly, always
        use this instance so the sequence is reproducible.
    """
    return {
        "event_type": rng.choice(EVENT_TYPES),
        "proposal_id": f"P-{index:05d}",
        "verdict": rng.choice(VERDICTS),
        "details": {
            "algorithm": rng.choice(ALGORITHMS),
            "threat_score": round(rng.uniform(0.0, 1.0), 4),
            "latency_ms": round(rng.uniform(0.5, 50.0), 3),
            "payload_kb": rng.randint(1, 512),
            "agent": f"agent-{rng.randint(1, 5):02d}",
        },
    }


# ══════════════════════════════════════════════════════════════════════════════
#  Tamper engine
# ══════════════════════════════════════════════════════════════════════════════

def _tamper_line(raw_line: str, rng: random.Random) -> tuple[str, str]:
    """
    Flip exactly one character in the JSON body of ``raw_line``.

    Strategy
    ────────
    1. Parse the line to find the ``proposal_id`` value (format ``P-NNNNN``).
    2. Increment the last digit of the numeric suffix by 1 (wrapping 9 → 0).
    3. Replace the first occurrence of the original proposal_id string in the
       raw line text.

    Using string replacement on the raw text (not on a re-serialised dict)
    is important: it guarantees the tamper is applied to the exact bytes on
    disk without any JSON re-formatting that might accidentally undo other
    tamper attempts or affect line structure.

    Parameters
    ----------
    raw_line : str
        One raw line from the JSONL file (including the trailing ``\\n``).
    rng : random.Random
        Not used for the primary tamper (proposal_id flip is deterministic)
        but kept as a parameter for future extension (e.g. random field
        selection).

    Returns
    -------
    tuple[str, str]
        (tampered_line, tamper_description) — the modified line and a
        human-readable description of what was changed for the results log.
    """
    record = json.loads(raw_line.strip())
    original_pid = record["proposal_id"]          # e.g. "P-00042"

    # Flip the last digit of the 5-digit numeric suffix
    prefix = original_pid[:-1]                    # "P-0004"
    last_digit = int(original_pid[-1])             # 2
    new_last_digit = (last_digit + 1) % 10        # 3
    tampered_pid = f"{prefix}{new_last_digit}"     # "P-00043"

    # Replace the first occurrence in the raw text — not in a re-serialised
    # dict — so the JSON structure stays intact but the bytes differ.
    tampered_line = raw_line.replace(
        f'"proposal_id": "{original_pid}"',
        f'"proposal_id": "{tampered_pid}"',
        1,  # replace only the first occurrence
    )

    if tampered_line == raw_line:
        # Fallback: try without spaces (in case log was written without spaces)
        tampered_line = raw_line.replace(
            f'"proposal_id":"{original_pid}"',
            f'"proposal_id":"{tampered_pid}"',
            1,
        )

    description = f"{original_pid} → {tampered_pid}"
    return tampered_line, description


def _apply_tampering(
    log_path: Path,
    tamper_indices: list[int],
    rng: random.Random,
) -> list[dict[str, Any]]:
    """
    Overwrite ``log_path`` with tampered content at the specified line indices.

    The line count stays exactly the same — no lines are added or removed.
    This is critical: the experiment tests signature verification, not a
    simple line-count check.

    Parameters
    ----------
    log_path : Path
        Path to the JSONL file on disk.
    tamper_indices : list[int]
        0-based line indices to tamper.
    rng : random.Random
        Passed to ``_tamper_line`` for reproducibility.

    Returns
    -------
    list[dict]
        Per-tamper records: {line_index, original_proposal_id, tamper_description}
        for inclusion in the results JSON.
    """
    with log_path.open("r", encoding="utf-8") as fh:
        lines = fh.readlines()

    assert len(lines) == N_EVENTS, (
        f"Expected {N_EVENTS} lines before tampering, found {len(lines)}."
    )

    tamper_records: list[dict[str, Any]] = []
    tamper_set = set(tamper_indices)

    for idx in range(len(lines)):
        if idx in tamper_set:
            original_pid = json.loads(lines[idx].strip()).get("proposal_id", "?")
            tampered_line, description = _tamper_line(lines[idx], rng)
            lines[idx] = tampered_line
            tamper_records.append({
                "line_index": idx,
                "original_proposal_id": original_pid,
                "tamper_description": description,
            })

    # Write back atomically: write to a temp file, then replace
    tmp_path = log_path.with_suffix(".tmp")
    with tmp_path.open("w", encoding="utf-8") as fh:
        fh.writelines(lines)
    tmp_path.replace(log_path)

    assert len(tamper_records) == N_TAMPERED

    return tamper_records


# ══════════════════════════════════════════════════════════════════════════════
#  Experiment runner
# ══════════════════════════════════════════════════════════════════════════════

def run_experiment() -> dict[str, Any]:
    """
    Execute the full audit integrity experiment and return the results dict.
    """
    rng = random.Random(RANDOM_SEED)

    # ── Step 1: Write 100 events to a fresh temporary log ─────────────────
    # Using a temp directory keeps the working tree clean and avoids
    # leftover audit.jsonl files between runs.
    tmp_dir = Path(tempfile.mkdtemp(prefix="aegis_exp5_"))
    log_path = tmp_dir / "audit.jsonl"
    log = AuditLog(log_path=log_path)

    print(f"[EXP5] Writing {N_EVENTS} governance events to audit log ...")
    t_write_start = time.perf_counter()

    for i in range(N_EVENTS):
        ev = _make_event(i, rng)
        log.log_event(
            event_type=ev["event_type"],
            proposal_id=ev["proposal_id"],
            details=ev["details"],
            verdict=ev["verdict"],
        )

    t_write_end = time.perf_counter()
    write_duration_ms = (t_write_end - t_write_start) * 1000

    # Sanity-check: file must have exactly 100 lines
    actual_count = log.record_count()
    assert actual_count == N_EVENTS, (
        f"Expected {N_EVENTS} records after writing, got {actual_count}."
    )

    # ── Step 2: Select and tamper exactly 10 lines ────────────────────────
    tamper_indices = sorted(rng.sample(range(N_EVENTS), N_TAMPERED))

    print(f"[EXP5] Tampering with {N_TAMPERED} randomly selected records ...")
    print(f"[EXP5] Tampered lines (0-indexed): {tamper_indices}")

    tamper_records = _apply_tampering(log_path, tamper_indices, rng)

    # Confirm line count is unchanged after tampering
    post_tamper_count = log.record_count()
    assert post_tamper_count == N_EVENTS, (
        f"Line count changed after tampering! "
        f"Expected {N_EVENTS}, got {post_tamper_count}."
    )

    # ── Step 3: Run verify_all() ──────────────────────────────────────────
    print("[EXP5] Running verify_all() ...")
    t_verify_start = time.perf_counter()
    total_verified, tampered_ids = log.verify_all()
    t_verify_end = time.perf_counter()
    verify_duration_ms = (t_verify_end - t_verify_start) * 1000

    detected_count = len(tampered_ids)
    false_positives = detected_count - N_TAMPERED if detected_count > N_TAMPERED else 0
    missed = N_TAMPERED - detected_count if detected_count < N_TAMPERED else 0

    # ── Step 4: Assertions ────────────────────────────────────────────────
    assert total_verified == N_EVENTS, (
        f"verify_all() should have checked {N_EVENTS} records, "
        f"but checked {total_verified}."
    )
    assert detected_count == N_TAMPERED, (
        f"Expected {N_TAMPERED} tampered records detected, "
        f"got {detected_count}.  Tampered IDs: {tampered_ids}"
    )
    assert false_positives == 0, (
        f"False positives detected: verify_all() returned {detected_count} "
        f"tampered but only {N_TAMPERED} were actually tampered."
    )

    # ── Step 5: Terminal report ───────────────────────────────────────────
    print(
        f"[EXP5] INTEGRITY PROVEN: "
        f"{detected_count}/{N_TAMPERED} tampered detected, "
        f"{false_positives} false positives."
    )
    print(
        f"[EXP5] Timing — "
        f"write: {write_duration_ms:.2f} ms | "
        f"verify: {verify_duration_ms:.2f} ms"
    )

    # ── Step 6: Build results dict ────────────────────────────────────────
    detection_rate = detected_count / N_TAMPERED * 100
    false_positive_rate = false_positives / (N_EVENTS - N_TAMPERED) * 100

    return {
        "experiment": "exp5_audit_trail_integrity",
        "description": (
            "Proves the tamper-evidence property of the Dilithium3-signed "
            f"JSONL audit log: {N_TAMPERED} records are silently modified "
            f"in a {N_EVENTS}-record log.  verify_all() must detect all "
            f"{N_TAMPERED} with zero false positives."
        ),
        "parameters": {
            "n_events": N_EVENTS,
            "n_tampered": N_TAMPERED,
            "random_seed": RANDOM_SEED,
            "signature_algorithm": "Dilithium3 (ML-DSA-65, FIPS 204)",
            "tamper_strategy": (
                "Single-character field mutation in raw JSON text: "
                "last digit of proposal_id incremented by 1 (mod 10). "
                "Line count unchanged — tests signature verification, "
                "not structural integrity."
            ),
        },
        "results": {
            "total_records_verified": total_verified,
            "tampered_detected": detected_count,
            "false_positives": false_positives,
            "missed_tampers": missed,
            "detection_rate_pct": round(detection_rate, 2),
            "false_positive_rate_pct": round(false_positive_rate, 4),
            "integrity_proven": detected_count == N_TAMPERED and false_positives == 0,
            "verdict": (
                "INTEGRITY PROVEN"
                if detected_count == N_TAMPERED and false_positives == 0
                else "INTEGRITY FAILED"
            ),
            "tampered_proposal_ids_detected": tampered_ids,
        },
        "tamper_details": tamper_records,
        "timing": {
            "write_100_events_ms": round(write_duration_ms, 4),
            "verify_all_ms": round(verify_duration_ms, 4),
            "avg_sign_per_event_ms": round(write_duration_ms / N_EVENTS, 6),
            "avg_verify_per_record_ms": round(verify_duration_ms / N_EVENTS, 6),
            "unit": "milliseconds",
        },
    }


# ══════════════════════════════════════════════════════════════════════════════
#  Entry point
# ══════════════════════════════════════════════════════════════════════════════

def main() -> None:
    results = run_experiment()

    RESULTS_DIR.mkdir(parents=True, exist_ok=True)
    with RESULTS_FILE.open("w", encoding="utf-8") as fh:
        json.dump(results, fh, indent=2, sort_keys=False)

    print(f"[EXP5] Results saved → {RESULTS_FILE}")


if __name__ == "__main__":
    main()