"""
aegis/pqc/audit_signer.py
─────────────────────────────────────────────────────────────────────────────
AEGIS — Post-Quantum Cryptographic Audit Signer
Layer 3: Cryptographic Wrapper around liboqs Dilithium3 (ML-DSA-65)

NIST Standard : FIPS 204 (ML-DSA), standardised August 2024
Security Level : NIST Level 3  (~192-bit classical equivalent)
Signature Size : ~2,420 bytes
Public Key Size: ~1,952 bytes

Author  : Divy (CIPHER) — PQC Security + Test Infrastructure Lead
Project : AEGIS @ PROTECH 2K26, Pranveer Singh Institute of Technology, Kanpur
─────────────────────────────────────────────────────────────────────────────
"""

from __future__ import annotations

import base64
import json
import logging
from typing import Any

try:
    import oqs  # liboqs-python — pip install liboqs-python
except ImportError as exc:  # pragma: no cover
    raise ImportError(
        "liboqs-python is not installed.  Run:  pip install liboqs-python\n"
        "Refer to https://github.com/open-quantum-safe/liboqs-python for setup."
    ) from exc

logger = logging.getLogger(__name__)


class AuditSignerError(Exception):
    """Raised when a cryptographic operation fails for a non-cryptographic reason."""


class AuditSigner:
    """
    Post-Quantum digital-signature helper for the AEGIS audit trail.

    Wraps the liboqs ``Signature`` object to provide three clean operations:

    1. ``generate_keypair``   — called once in ``__init__``; stores the public
                                key as ``self.public_key`` (bytes).  The private
                                key lives inside the opaque ``oqs.Signature``
                                object and is never exposed as a plain attribute.

    2. ``sign_event``         — serialises a dict to *canonical* JSON
                                (``sort_keys=True``, UTF-8), signs with the
                                Dilithium3 private key, and returns the
                                signature as a Base64-encoded ASCII string safe
                                for embedding in JSON records.

    3. ``verify_event``       — re-serialises the dict to the *same* canonical
                                JSON, Base64-decodes the stored signature, and
                                delegates mathematical verification to liboqs.

    Design decisions that prevent subtle bugs
    ─────────────────────────────────────────
    * **sort_keys=True on every JSON serialisation.**  Python dicts preserve
      insertion order (3.7+), so the *same* logical dict created via two
      different code paths can produce different JSON bytes if keys happen to
      appear in different orders.  Sorting guarantees a unique canonical form,
      making sign/verify symmetric regardless of how the caller built the dict.

    * **separators=(',', ':').**  Python's ``json.dumps`` adds a space after
      ``:`` by default (``': '``).  Stripping that whitespace keeps the
      canonical representation minimal and consistent across Python versions
      and platforms.

    * **Explicit UTF-8 encoding.**  The signature algorithm operates on raw
      bytes.  Encoding with UTF-8 explicitly (rather than relying on the
      system locale) prevents locale-dependent encoding bugs on Windows.

    * **Separate ``oqs.Signature`` object for verification.**  liboqs requires
      a fresh ``oqs.Signature`` context when verifying; reusing the signing
      context can cause state-corruption errors.  ``verify_event`` therefore
      creates a short-lived verifier object inside each call — cheap, safe,
      and stateless.

    * **``public_key`` stored as plain bytes.**  The caller (``AuditLog``,
      test suite, dashboard) needs the public key for verification.  Storing
      it as ``bytes`` keeps the interface simple; ``get_public_key_hex()``
      provides a human-readable form for display/logging.
    """

    # ── Algorithm identifier ──────────────────────────────────────────────
    # 'Dilithium3' is the liboqs name for ML-DSA-65 (NIST Security Level 3).
    # Do NOT change this constant without updating all callers and tests.
    SIG_ALGORITHM: str = "Dilithium3"

    def __init__(self) -> None:
        """
        Initialise the signer and immediately generate a fresh Dilithium3
        keypair.

        After construction:
            self.public_key  — bytes, ~1,952 bytes, safe to share/store.
            self.signer      — oqs.Signature object holding the private key.
        """
        self._signer = oqs.Signature(self.SIG_ALGORITHM)
        # generate_keypair() returns the public key as bytes and stores the
        # private key internally inside the oqs.Signature object.
        self.public_key: bytes = self._signer.generate_keypair()
        logger.debug(
            "AuditSigner initialised.  Algorithm=%s  pub_key_len=%d bytes",
            self.SIG_ALGORITHM,
            len(self.public_key),
        )

    # ── Public interface ──────────────────────────────────────────────────

    def sign_event(self, event: dict[str, Any]) -> str:
        """
        Sign a governance event dictionary and return a Base64-encoded
        Dilithium3 signature.

        Parameters
        ----------
        event : dict
            The event data to sign.  Must be JSON-serialisable.  The dict is
            **not** mutated; the ``signature`` field must be added by the
            caller *after* this method returns (see ``AuditLog.log_event``).

        Returns
        -------
        str
            URL-safe Base64-encoded signature string (ASCII, no newlines).

        Raises
        ------
        AuditSignerError
            If ``event`` contains non-JSON-serialisable values.
        TypeError
            If ``event`` is not a dict.
        """
        if not isinstance(event, dict):
            raise TypeError(f"event must be a dict, got {type(event).__name__!r}")

        canonical_bytes = self._to_canonical_bytes(event)
        signature_bytes: bytes = self._signer.sign(canonical_bytes)

        sig_b64 = base64.b64encode(signature_bytes).decode("ascii")
        logger.debug(
            "Signed event  proposal_id=%r  sig_len=%d bytes  b64_len=%d chars",
            event.get("proposal_id", "?"),
            len(signature_bytes),
            len(sig_b64),
        )
        return sig_b64

    def verify_event(
        self,
        event: dict[str, Any],
        sig_b64: str,
        pub_key: bytes,
    ) -> bool:
        """
        Verify a Dilithium3 signature against an event dictionary.

        The ``event`` dict passed here must be the **original event without
        the ``signature`` field**.  ``AuditLog.verify_all`` is responsible for
        stripping that field before calling this method (because the signature
        was computed over the event data alone, not over the combined record).

        Parameters
        ----------
        event : dict
            The original event data (no ``'signature'`` key).
        sig_b64 : str
            Base64-encoded signature produced by ``sign_event``.
        pub_key : bytes
            The public key belonging to the signer.  Typically
            ``self.public_key`` from the same ``AuditSigner`` instance that
            signed the event, or the public key deserialized from storage.

        Returns
        -------
        bool
            ``True``  — signature is valid; the event has not been tampered with.
            ``False`` — signature is invalid; the event or key is wrong.

        Notes
        -----
        A *new* ``oqs.Signature`` context is created per call.  This is
        intentional: liboqs verification contexts are stateless for Dilithium
        and creating a fresh one is the safest pattern.
        """
        if not isinstance(event, dict):
            raise TypeError(f"event must be a dict, got {type(event).__name__!r}")
        if not isinstance(pub_key, bytes):
            raise TypeError(f"pub_key must be bytes, got {type(pub_key).__name__!r}")

        canonical_bytes = self._to_canonical_bytes(event)

        try:
            signature_bytes = base64.b64decode(sig_b64)
        except Exception as exc:
            logger.warning("Base64 decode failed for sig_b64: %s", exc)
            return False

        # Fresh verifier context — do NOT reuse self._signer for verification.
        verifier = oqs.Signature(self.SIG_ALGORITHM)
        result: bool = verifier.verify(canonical_bytes, signature_bytes, pub_key)

        logger.debug(
            "Verified event  proposal_id=%r  result=%s",
            event.get("proposal_id", "?"),
            "PASS" if result else "FAIL",
        )
        return result

    def get_public_key_hex(self) -> str:
        """
        Return the public key as a lowercase hexadecimal string.

        Useful for logging, dashboard display, and storing a human-readable
        fingerprint alongside the audit log.

        Returns
        -------
        str
            Hex-encoded public key (~3,904 hex characters for Dilithium3).
        """
        return self.public_key.hex()

    # ── Private helpers ───────────────────────────────────────────────────

    @staticmethod
    def _to_canonical_bytes(event: dict[str, Any]) -> bytes:
        """
        Serialise *event* to deterministic, canonical JSON bytes.

        Rules applied
        ─────────────
        * ``sort_keys=True``           — key order is alphabetical, not
                                         insertion-order-dependent.
        * ``separators=(',', ':')``    — no spaces after ``,`` or ``:``;
                                         produces minimal JSON with no
                                         platform-specific whitespace.
        * ``ensure_ascii=True``        — (default) non-ASCII characters are
                                         escaped, making the byte sequence
                                         identical across locales.
        * ``encoding='utf-8'``         — explicit encoding prevents locale
                                         surprises on Windows.

        Parameters
        ----------
        event : dict
            The event dict to serialise.

        Returns
        -------
        bytes
            UTF-8-encoded canonical JSON.

        Raises
        ------
        AuditSignerError
            If the dict is not JSON-serialisable.
        """
        try:
            return json.dumps(
                event,
                sort_keys=True,
                separators=(",", ":"),
                ensure_ascii=True,
            ).encode("utf-8")
        except (TypeError, ValueError) as exc:
            raise AuditSignerError(
                f"Event is not JSON-serialisable: {exc}"
            ) from exc