"""Witness service package: Paxos-based book-number publication and the
print-quota ledger / cross-factory transfer service built on top of it.

Main entry points for the quota subsystem::

    from witness import PrintService, setup_environment, reopen_environment
    from witness.quota import QuotaLedger, validate_config
    from witness.machine import PrintMachine

The book-number credential service remains available via
``witness.cluster.build_cluster`` and ``witness.publisher.Publisher``;
credentials are verified offline with ``witness.credential.verify_credential``.
"""

from .printworks import PrintService, reopen_environment, setup_environment
from .quota import (
    ConfigError,
    QuotaLedger,
    RETURNED,
    RECEIVED,
    SETTLED,
    WAIT,
    validate_config,
)
from .machine import PrintMachine

__all__ = [
    "PrintService",
    "setup_environment",
    "reopen_environment",
    "QuotaLedger",
    "PrintMachine",
    "validate_config",
    "ConfigError",
    "WAIT",
    "RECEIVED",
    "RETURNED",
    "SETTLED",
]
