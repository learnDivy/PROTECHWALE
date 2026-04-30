"""
aegis/pqc/audit_log.py
─────────────────────────────────────────────────────────────────────────────
AEGIS — Append-Only Post-Quantum Audit Log
Layer 3: Tamper-Evident JSONL Event Store

File format  : JSON Lines (.jsonl) — one JSON object per line, UTF-8
Signature alg: Dilithium3 (ML-DSA-65, FIPS 204) via AuditSigner

Each line on disk looks like:
    {"details":{...},"event_type":"...","proposal_id":"P-00001",
     "timestamp":"2026-04-19T15:30:00+00:00","verdict":"APPROVED",
     "signature":"<base64>"}

The ``signature`` field covers the five event fields ONLY — it is computed
BEFORE the signature is added to the record.  verify_all() must strip
``signature`` before re-running verification; leaving it in would change the
canonical JSON and cause every record to appear tampered.

Author  : Divy (CIPHER) — PQC Security + Test Infrastructure Lead
Project : AEGIS @ PROTECH 2K26, Pranveer Singh Institute of Technology, Kanpur
─────────────────────────────────────────────────────────────────────────────
"""

from __future__ import annotations

import json
import logging
import os
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from aegis.pqc.audit_signer import AuditSigner

logger = logging.getLogger(__name__)

# Fields that form the signed payload — ORDER DOES NOT MATTER because
# AuditSigner._to_canonical_bytes() sorts keys, but the set must be exact.
_SIGNED_FIELDS: frozenset[str] = frozenset(
    {"event_type", "proposal_id", "verdict", "details", "timestamp"}
)


class AuditLogError(Exception):
    """Raised when a log I/O or structural integrity error is detected."""


class AuditLog:
    """
    Append-only, tamper-evident audit log backed by a JSONL file.

    Every governance decision written through ``log_event`` is individually
    signed with a Dilithium3 (ML-DSA-65) signature.  ``verify_all`` checks
    every record in the file and reports any whose signature no longer matches
    the stored data — indicating the file has been tampered with after the
    fact.

    Concurrency model
    ─────────────────
    ``log_event`` opens the file in append mode (``'a'``) and closes it
    immediately.  This is safe for single-process, sequential writes.  For
    multi-process production use you would add an advisory file lock (e.g.
    ``fcntl.flock`` on Linux), but that is out of scope for PROTECH.

    Key design decisions
    ────────────────────
    1. **Signature computed over the event dict — never over the full record.**
       The record written to disk is ``{**event, 'signature': sig}``.  If the
       signature were computed over the record (which already includes the
       signature), the canonical JSON would circularly include the signature
       itself — nonsensical and unverifiable.  ``log_event`` signs *before*
       merging the signature in.

    2. **verify_all pops (not discards) the signature field into a local
       variable.**  Using ``record.pop('signature')`` mutates only the
       in-memory dict, never the file.  The original line on disk is
       untouched.  This is critical: the file must remain append-only; we
       never write back to it during verification.

    3. **get_recent returns a shallow copy list** — callers can mutate the
       returned list or its dicts without affecting the file.

    4. **Configurable LOG_PATH** — the class attribute is a string default
       that ``__init__`` converts to a ``pathlib.Path``.  Tests can pass a
       tmp-directory path to avoid polluting the working directory.
    """

    # Default log file path — override by passing ``log_path`` to __init__,
    # or by subclassing and changing this attribute.
    LOG_PATH: str = "audit.jsonl"

    def __init__(self, log_path: str | os.PathLike | None = None) -> None:
        """
        Initialise the audit log.

        Parameters
        ----------
        log_path : str | Path | None
            Path to the JSONL file.  Defaults to ``AuditLog.LOG_PATH``
            (``'audit.jsonl'`` in the current working directory).
            Pass a ``tmp_path / 'audit.jsonl'`` from pytest fixtures to keep
            tests isolated.
        """
        self._log_path: Path = Path(log_path) if log_path is not None else Path(self.LOG_PATH)
        self.signer: AuditSigner = AuditSigner()
        logger.debug("AuditLog initialised.  log_path=%s", self._log_path)

    # ── Public interface ──────────────────────────────────────────────────

    def log_event(
        self,
        event_type: str,
        proposal_id: str,
        details: dict[str, Any],
        verdict: str,
    ) -> None:
        """
        Sign and append one governance event to the audit log.

        The method:
          1. Builds the event dict from the five signed fields.
          2. Calls ``AuditSigner.sign_event`` to produce a Base64 signature
             over the canonical JSON of those five fields.
          3. Merges the signature into a record dict and appends it as a
             single JSON line followed by ``\\n``.

        The ``timestamp`` is generated inside this method (UTC, ISO-8601 with
        timezone offset).  This means the timestamp is part of the signed
        payload and cannot be altered without invalidating the signature.

        Parameters
        ----------
        event_type : str
            Category of the event, e.g. ``'ARBITER_DECISION'``.
        proposal_id : str
            Unique proposal identifier, e.g. ``'P-00042'``.
        details : dict
            Arbitrary JSON-serialisable metadata about the event.
        verdict : str
            Outcome of the governance decision, e.g. ``'APPROVED'`` or
            ``'REJECTED'``.

        Raises
        ------
        AuditLogError
            If the event dict cannot be serialised or the file cannot be
            opened for writing.
        """
        # ── Step 1: Build the signed payload ──────────────────────────────
        # The five fields below are what the signature covers.
        # Do NOT add 'signature' here — that would make signing circular.
        event: dict[str, Any] = {
            "event_type": event_type,
            "proposal_id": proposal_id,
            "verdict": verdict,
            "details": details,
            "timestamp": datetime.now(timezone.utc).isoformat(),
        }

        # ── Step 2: Sign the event (canonical JSON, sort_keys) ────────────
        sig: str = self.signer.sign_event(event)

        # ── Step 3: Build the full on-disk record and append to file ───────
        # We use dict unpacking to preserve the event fields and add the
        # signature.  The 'signature' key is intentionally last for
        # readability, though JSON key order is semantically irrelevant.
        record: dict[str, Any] = {**event, "signature": sig}

        try:
            with self._log_path.open("a", encoding="utf-8") as fh:
                fh.write(json.dumps(record) + "\n")
        except OSError as exc:
            raise AuditLogError(
                f"Failed to append to audit log at {self._log_path}: {exc}"
            ) from exc

        logger.debug(
            "Logged event  proposal_id=%r  verdict=%r  event_type=%r",
            proposal_id,
            verdict,
            event_type,
        )

    def verify_all(self) -> tuple[int, list[str]]:
        """
        Verify the Dilithium3 signature on every record in the log file.

        Algorithm
        ─────────
        For each line in the JSONL file:
          1. Parse the JSON into a dict (``record``).
          2. **Pop** the ``'signature'`` field into a local variable.
             This mutates the in-memory dict only — the file is never touched.
             After the pop, ``record`` contains exactly the five signed fields.
          3. Re-serialise ``record`` to canonical JSON (via ``AuditSigner``)
             and verify against the stored signature and the signer's public
             key.
          4. If verification fails, record the ``proposal_id`` as tampered.

        Why pop() and not just read the field?
        ───────────────────────────────────────
        The signature was computed over the canonical JSON of the five event
        fields.  If we verified with ``'signature'`` still in the dict, the
        canonical JSON would include the signature string itself — a different
        byte sequence from what was signed.  Every record would fail
        verification, giving 100% false positives.  Popping the field
        reconstructs the exact dict that was signed.

        Returns
        -------
        tuple[int, list[str]]
            ``(total, tampered)`` where:
            - ``total``    — number of records read (including tampered ones).
            - ``tampered`` — list of ``proposal_id`` strings whose signatures
                             did not verify.  Empty list means the log is
                             clean.  ``'?'`` is used as a fallback if a
                             tampered record has no ``proposal_id`` field
                             (e.g. if the tampering removed that field).

        Raises
        ------
        AuditLogError
            If a line in the file is not valid JSON (structural corruption
            beyond signature tampering).
        """
        if not self._log_path.exists():
            logger.debug("verify_all: log file does not exist yet — returning (0, [])")
            return (0, [])

        total: int = 0
        tampered: list[str] = []

        with self._log_path.open("r", encoding="utf-8") as fh:
            for line_number, raw_line in enumerate(fh, start=1):
                stripped = raw_line.strip()
                if not stripped:
                    # Skip blank lines (e.g. trailing newline after last record)
                    continue

                total += 1

                # ── Parse ──────────────────────────────────────────────────
                try:
                    record: dict[str, Any] = json.loads(stripped)
                except json.JSONDecodeError as exc:
                    raise AuditLogError(
                        f"Structural corruption on line {line_number} of "
                        f"{self._log_path}: {exc}"
                    ) from exc

                # ── Extract signature BEFORE verification ──────────────────
                # record.pop() removes 'signature' from the in-memory dict so
                # that the remaining dict exactly matches what was signed.
                # If 'signature' is missing the record is structurally broken;
                # treat it as tampered.
                sig: str | None = record.pop("signature", None)
                if sig is None:
                    logger.warning(
                        "Line %d has no 'signature' field — treating as tampered.",
                        line_number,
                    )
                    tampered.append(record.get("proposal_id", "?"))
                    continue

                # ── Verify ─────────────────────────────────────────────────
                # record now contains only the five signed fields.
                is_valid: bool = self.signer.verify_event(
                    record, sig, self.signer.public_key
                )

                if not is_valid:
                    pid = record.get("proposal_id", "?")
                    tampered.append(pid)
                    logger.warning(
                        "Tampered record detected on line %d  proposal_id=%r",
                        line_number,
                        pid,
                    )

        logger.info(
            "verify_all complete.  total=%d  tampered=%d",
            total,
            len(tampered),
        )
        return (total, tampered)

    def get_recent(self, n: int = 50) -> list[dict[str, Any]]:
        """
        Return the most recent ``n`` records from the audit log.

        Records are returned in **reverse chronological order** (newest first),
        matching the expected display order for a dashboard feed.

        Implementation note
        ───────────────────
        The entire file is read into memory as lines, then the last ``n``
        lines are sliced and reversed.  For PROTECH demo scale (thousands of
        events) this is perfectly acceptable.  For production systems with
        millions of records you would maintain a line-offset index.

        Parameters
        ----------
        n : int
            Maximum number of records to return.  Defaults to 50.

        Returns
        -------
        list[dict]
            Up to ``n`` records as dicts (including the ``'signature'``
            field), newest first.  Returns an empty list if the file does not
            exist or is empty.

        Raises
        ------
        AuditLogError
            If any of the last ``n`` lines cannot be parsed as JSON.
        """
        if not self._log_path.exists():
            return []

        with self._log_path.open("r", encoding="utf-8") as fh:
            lines = fh.readlines()

        # Filter out blank lines (e.g. trailing newline)
        non_empty_lines = [ln for ln in lines if ln.strip()]

        if not non_empty_lines:
            return []

        recent_lines = non_empty_lines[-n:]

        records: list[dict[str, Any]] = []
        for ln in recent_lines:
            try:
                records.append(json.loads(ln.strip()))
            except json.JSONDecodeError as exc:
                raise AuditLogError(
                    f"Could not parse log line in get_recent: {exc}"
                ) from exc

        records.reverse()  # newest first
        return records

    # ── Convenience helpers ───────────────────────────────────────────────

    @property
    def log_path(self) -> Path:
        """Read-only path to the underlying JSONL file."""
        return self._log_path

    def record_count(self) -> int:
        """
        Return the total number of records currently in the log.

        Useful for quick sanity checks without running full verification.
        Returns 0 if the file does not exist.
        """
        if not self._log_path.exists():
            return 0
        with self._log_path.open("r", encoding="utf-8") as fh:
            return sum(1 for ln in fh if ln.strip())