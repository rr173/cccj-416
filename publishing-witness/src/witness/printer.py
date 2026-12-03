"""Downstream printer: the trust boundary that makes printing irrevocable.

A printer holds only:
  * the preconfigured map of witness public keys (trust anchors), and
  * whatever credential the issuer hands it.
It performs a purely offline verification. On success it records an
immutable print decision; the model exposes this as an append-only log so a
scenario can afterwards assert that two distinct summaries for one book can
never both pass. There is deliberately no network interface here.
"""

from __future__ import annotations

from dataclasses import dataclass

from .credential import is_valid, VerificationError, verify_credential


@dataclass
class PrintDecision:
    printer_id: str
    book_id: str
    value: bytes
    credential: dict


class Printer:
    def __init__(self, printer_id: str, trust_anchors: dict[str, bytes]):
        self.printer_id = printer_id
        self.trust_anchors = trust_anchors
        # book_id -> PrintDecision; once written it is never replaced.
        self.decisions: dict[str, PrintDecision] = {}
        self.rejected: list[tuple[str, str]] = []

    def accept(self, credential: dict) -> tuple[bool, str]:
        """Verify and, on success, irrevocably accept for printing."""
        book = credential["book_id"]
        try:
            verify_credential(credential, self.trust_anchors)
        except VerificationError as exc:
            self.rejected.append((book, str(exc)))
            return False, str(exc)

        value = bytes.fromhex(credential["value_hex"])
        prior = self.decisions.get(book)
        if prior is not None:
            # A second, different summary must never validate. Even if it
            # does (which would be a protocol failure), we keep the original
            # irrevocable decision and flag a safety violation.
            if prior.value != value:
                self.rejected.append(
                    (book, "SAFETY VIOLATION: second distinct valid summary"))
                return False, "safety violation"
            return True, "duplicate of already-accepted print"

        self.decisions[book] = PrintDecision(
            self.printer_id, book, value, credential)
        return True, "accepted for printing"

    def can_validate(self, credential: dict) -> bool:
        """Stateless offline check used by scenario assertions."""
        return is_valid(credential, self.trust_anchors)
