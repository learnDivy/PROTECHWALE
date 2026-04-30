"""
tests/unit/test_audit_signer.py
================================
AEGIS — CIPHER Assignment | Phase 4: Testing & Coverage
Author  : Generated for Divy (CIPHER) by ARCHITECT tooling
Project : PROTECH 2K26 | PSIT Kanpur
Module  : PQC Security + Test Infrastructure Lead

Test suite for:
  - aegis/pqc/audit_signer.py  (AuditSigner)
  - aegis/pqc/audit_log.py     (AuditLog)

Run with coverage:
  pytest tests/unit/test_audit_signer.py \
         --cov=aegis/pqc \
         --cov-report=term-missing \
         -v
"""

import base64
import json
import os
import time

import pytest

from aegis.pqc.audit_signer import AuditSigner
from aegis.pqc.audit_log import AuditLog


# ---------------------------------------------------------------------------
# Fixtures
# ---------------------------------------------------------------------------

@pytest.fixture(scope="module")
def signer() -> AuditSigner:
    """A single AuditSigner instance reused across read-only tests."""
    return AuditSigner()


@pytest.fixture
def sample_event() -> dict:
    """A representative governance event payload."""
    return {
        "event_type": "GOVERNANCE_DECISION",
        "proposal_id": "P-00042",
        "verdict": "APPROVED",
        "details": {
            "proposed_algo": "AES-256-GCM",
            "risk_score": 0.12,
            "arbiter_confidence": 0.97,
        },
        "timestamp": "2026-04-19T09:00:00+00:00",
    }


@pytest.fixture
def audit_log(tmp_path, monkeypatch) -> AuditLog:
    """
    An AuditLog whose JSONL file is written to a fresh tmp directory.
    Monkeypatches AuditLog.LOG_PATH so tests never touch the real audit.jsonl.
    """
    log_file = str(tmp_path / "audit.jsonl")
    monkeypatch.setattr(AuditLog, "LOG_PATH", log_file)
    return AuditLog()


# ---------------------------------------------------------------------------
# ── AuditSigner tests ───────────────────────────────────────────────────────
# ---------------------------------------------------------------------------

class TestAuditSigner:

    # ── 1. Sign → Verify roundtrip ─────────────────────────────────────────

    def test_sign_verify_roundtrip(self, signer, sample_event):
        """
        A freshly signed event must verify correctly with the signer's
        own public key.  This is the fundamental correctness proof.
        """
        sig_b64 = signer.sign_event(sample_event)
        result = signer.verify_event(sample_event, sig_b64, signer.public_key)
        assert result is True, (
            "Roundtrip verification failed: sign_event / verify_event contract broken."
        )

    # ── 2. Tamper detection ────────────────────────────────────────────────

    def test_tamper_detection(self, signer, sample_event):
        """
        Modifying a single field in the event dict after signing must
        cause verify_event to return False.  Even a one-character change
        produces a completely different canonical JSON, invalidating the
        Dilithium signature.
        """
        sig_b64 = signer.sign_event(sample_event)

        # Deep-copy by round-tripping through JSON so we don't mutate fixture.
        tampered = json.loads(json.dumps(sample_event))
        tampered["verdict"] = "REJECTED"          # flipped one field

        result = signer.verify_event(tampered, sig_b64, signer.public_key)
        assert result is False, (
            "Tamper detection failed: modified event should NOT verify."
        )

    # ── 3. Wrong public key ────────────────────────────────────────────────

    def test_wrong_key_fails(self, signer, sample_event):
        """
        A signature produced by *signer* must fail when verified against
        a completely independent keypair.  Tests cross-instance key isolation.
        """
        sig_b64 = signer.sign_event(sample_event)

        other_signer = AuditSigner()          # fresh keypair
        result = signer.verify_event(
            sample_event, sig_b64, other_signer.public_key
        )
        assert result is False, (
            "Wrong-key check failed: a foreign public key should reject the signature."
        )

    # ── 4. Canonical JSON consistency (sort_keys) ──────────────────────────

    def test_canonical_json_consistency(self, signer):
        """
        Two dicts with the same key-value pairs but different insertion
        orders must produce byte-for-byte identical signatures.
        This proves that sort_keys=True prevents ordering-based
        non-determinism in canonical serialisation.
        """
        event_alpha = {
            "verdict": "APPROVED",
            "proposal_id": "P-00001",
            "event_type": "GOVERNANCE_DECISION",
        }
        event_beta = {
            "event_type": "GOVERNANCE_DECISION",   # different insertion order
            "proposal_id": "P-00001",
            "verdict": "APPROVED",
        }

        sig_alpha = signer.sign_event(event_alpha)

        # Both orderings must verify successfully against each other's sigs.
        assert signer.verify_event(event_beta, sig_alpha, signer.public_key) is True, (
            "Canonical JSON consistency failed: key order must not affect the signature."
        )

        sig_beta = signer.sign_event(event_beta)
        assert signer.verify_event(event_alpha, sig_beta, signer.public_key) is True

    # ── 5. Signature size (Dilithium3 ≈ 2 420 bytes) ──────────────────────

    def test_signature_size(self, signer, sample_event):
        """
        ML-DSA-65 (Dilithium3) signatures are specified at ~2 420 bytes.
        We allow ±50 bytes tolerance to account for minor implementation
        differences between liboqs versions.
        """
        sig_b64 = signer.sign_event(sample_event)
        raw_sig = base64.b64decode(sig_b64)

        assert 2_370 <= len(raw_sig) <= 2_470, (
            f"Unexpected Dilithium3 signature size: {len(raw_sig)} bytes "
            "(expected ~2 420 bytes for ML-DSA-65)."
        )

    # ── 6. Signing performance (100 events < 2 seconds) ───────────────────

    def test_sign_performance(self, signer, sample_event):
        """
        Signing 100 governance events must complete in under 2 seconds on
        standard hardware.  Dilithium signing is sub-millisecond; this
        budget allows generous headroom for Python overhead.
        """
        start = time.perf_counter()
        for i in range(100):
            event = {**sample_event, "proposal_id": f"P-{i:05d}"}
            signer.sign_event(event)
        elapsed = time.perf_counter() - start

        assert elapsed < 2.0, (
            f"Signing 100 events took {elapsed:.3f}s — exceeds 2-second budget."
        )

    # ── 7. Public key hex representation ──────────────────────────────────

    def test_get_public_key_hex(self, signer):
        """
        get_public_key_hex() must return a non-empty lowercase hex string
        whose decoded length matches the public key bytes.
        ML-DSA-65 public keys are ~1 952 bytes.
        """
        hex_key = signer.get_public_key_hex()
        assert isinstance(hex_key, str)
        assert len(hex_key) > 0
        raw = bytes.fromhex(hex_key)
        assert raw == signer.public_key, (
            "get_public_key_hex() returned a hex string that does not match public_key bytes."
        )


# ---------------------------------------------------------------------------
# ── AuditLog tests ──────────────────────────────────────────────────────────
# ---------------------------------------------------------------------------

class TestAuditLog:

    # ── 8. log_event appends lines ─────────────────────────────────────────

    def test_log_event_appends(self, audit_log):
        """
        Each call to log_event() must append exactly one line to the
        JSONL file.  After 5 calls the file must have exactly 5 lines.
        """
        for i in range(5):
            audit_log.log_event(
                event_type="KEY_ROTATION",
                proposal_id=f"P-{i:05d}",
                details={"algo": "AES-256-GCM"},
                verdict="APPROVED",
            )

        with open(audit_log.LOG_PATH) as f:
            lines = [l for l in f if l.strip()]

        assert len(lines) == 5, (
            f"Expected 5 lines in audit log after 5 events, got {len(lines)}."
        )

    def test_log_event_is_valid_json(self, audit_log):
        """Every appended line must be a valid JSON object."""
        audit_log.log_event(
            event_type="ALGO_SWITCH",
            proposal_id="P-99999",
            details={"from": "RSA-2048", "to": "Kyber-768"},
            verdict="APPROVED",
        )
        with open(audit_log.LOG_PATH) as f:
            line = f.readline().strip()

        record = json.loads(line)          # raises if invalid
        assert "signature" in record
        assert "proposal_id" in record

    # ── 9. verify_all — clean log ─────────────────────────────────────────

    def test_verify_all_clean(self, audit_log):
        """
        A log with 10 legitimately signed events must return (10, []):
        10 records verified, zero tampered entries detected.
        """
        for i in range(10):
            audit_log.log_event(
                event_type="GOVERNANCE_DECISION",
                proposal_id=f"P-{i:05d}",
                details={"risk": 0.05 * i},
                verdict="APPROVED",
            )

        total, tampered = audit_log.verify_all()

        assert total == 10, f"Expected 10 total records, got {total}."
        assert tampered == [], f"Expected no tampered records, found: {tampered}."

    # ── 10. verify_all — tampered records ────────────────────────────────

    def test_verify_all_tampered(self, audit_log):
        """
        After writing 10 events and then altering exactly 3 of them
        (flipping one character in the JSON body), verify_all() must
        return (10, [list of 3 tampered proposal_ids]).

        Tampering strategy: read the raw line, replace the target
        proposal_id substring with a corrupted value, write back.
        This mirrors a realistic adversary who modifies a field value
        without recomputing the signature.
        """
        target_ids = {"P-00002", "P-00005", "P-00008"}

        # Write 10 clean events.
        for i in range(10):
            audit_log.log_event(
                event_type="GOVERNANCE_DECISION",
                proposal_id=f"P-{i:05d}",
                details={"risk": 0.1 * i},
                verdict="APPROVED",
            )

        # Tamper: flip the proposal_id in 3 specific lines.
        with open(audit_log.LOG_PATH, "r") as f:
            lines = f.readlines()

        for idx, line in enumerate(lines):
            record = json.loads(line)
            if record["proposal_id"] in target_ids:
                # Modify the raw JSON body (not the signature) by
                # replacing proposal_id value with a corrupted string.
                original_id = record["proposal_id"]
                corrupted_id = original_id[:-1] + (
                    "X" if original_id[-1] != "X" else "Y"
                )
                lines[idx] = line.replace(
                    f'"proposal_id": "{original_id}"',
                    f'"proposal_id": "{corrupted_id}"',
                    1,
                )

        with open(audit_log.LOG_PATH, "w") as f:
            f.writelines(lines)

        total, tampered = audit_log.verify_all()

        assert total == 10, f"Expected 10 total records, got {total}."
        assert len(tampered) == 3, (
            f"Expected 3 tampered records, got {len(tampered)}: {tampered}"
        )

    # ── 11. verify_all — missing file ────────────────────────────────────

    def test_verify_all_missing_file(self, audit_log):
        """
        If the JSONL file does not exist yet, verify_all() must return
        (0, []) gracefully instead of raising FileNotFoundError.
        """
        # Guarantee the file is absent.
        if os.path.exists(audit_log.LOG_PATH):
            os.remove(audit_log.LOG_PATH)

        total, tampered = audit_log.verify_all()
        assert total == 0
        assert tampered == []

    # ── 12. get_recent ────────────────────────────────────────────────────

    def test_get_recent(self, audit_log):
        """
        After logging 20 events, get_recent(5) must return exactly 5
        records in newest-first order (the last 5 written).
        """
        for i in range(20):
            audit_log.log_event(
                event_type="KEY_ROTATION",
                proposal_id=f"P-{i:05d}",
                details={"seq": i},
                verdict="APPROVED",
            )

        recent = audit_log.get_recent(5)

        assert len(recent) == 5, (
            f"get_recent(5) returned {len(recent)} records, expected 5."
        )
        # Newest-first: the last event written was P-00019.
        assert recent[0]["proposal_id"] == "P-00019", (
            f"Expected newest record P-00019 first, got {recent[0]['proposal_id']}."
        )
        assert recent[-1]["proposal_id"] == "P-00015", (
            f"Expected oldest of the 5 to be P-00015, got {recent[-1]['proposal_id']}."
        )

    def test_get_recent_missing_file(self, audit_log):
        """
        get_recent() on a non-existent log must return an empty list
        without raising.
        """
        if os.path.exists(audit_log.LOG_PATH):
            os.remove(audit_log.LOG_PATH)

        result = audit_log.get_recent(10)
        assert result == []

    def test_get_recent_fewer_than_n(self, audit_log):
        """
        If the log contains fewer records than n, get_recent(n) must
        return all records that exist (not crash or pad with None).
        """
        for i in range(3):
            audit_log.log_event(
                event_type="ALGO_SWITCH",
                proposal_id=f"P-{i:05d}",
                details={},
                verdict="APPROVED",
            )

        result = audit_log.get_recent(50)
        assert len(result) == 3


# ---------------------------------------------------------------------------
# ── Edge-case / robustness tests ────────────────────────────────────────────
# ---------------------------------------------------------------------------

class TestEdgeCases:

    def test_empty_event_signs_and_verifies(self):
        """An empty dict is a degenerate but valid input; must not crash."""
        s = AuditSigner()
        sig = s.sign_event({})
        assert s.verify_event({}, sig, s.public_key) is True

    def test_nested_event_canonical(self):
        """
        Deeply nested dicts with out-of-order keys at every level must
        still produce a consistent canonical signature.
        """
        s = AuditSigner()
        event_a = {"z": {"b": 2, "a": 1}, "a": {"y": 9, "x": 8}}
        event_b = {"a": {"x": 8, "y": 9}, "z": {"a": 1, "b": 2}}
        sig = s.sign_event(event_a)
        assert s.verify_event(event_b, sig, s.public_key) is True

    def test_each_instance_has_unique_keypair(self):
        """
        Two independently instantiated AuditSigner objects must have
        different public keys (cryptographically negligible collision
        probability — practically guaranteed).
        """
        s1 = AuditSigner()
        s2 = AuditSigner()
        assert s1.public_key != s2.public_key, (
            "Two independent AuditSigner instances produced the same public key — "
            "key generation is not randomised."
        )

    def test_base64_signature_is_ascii(self, ):
        """
        sign_event() must return a plain ASCII string so it is safely
        embeddable in JSON without escaping.
        """
        s = AuditSigner()
        sig = s.sign_event({"x": 1})
        assert sig.isascii(), "Signature contains non-ASCII characters."
        # Verify it is also valid base64.
        base64.b64decode(sig)   # raises if malformed