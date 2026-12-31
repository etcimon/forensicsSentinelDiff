#!/usr/bin/env python3
"""Purpose-oriented database backend contracts for SentinelDiff.

The collector keeps database-tuned SQL inside implementations rather than
trying to make one SQL dialect fit both engines.  SQLite remains the embedded
authoritative low-latency store; PostgreSQL implementations are fleet/mirror
stores whose privileged behavior is implemented in PL/pgSQL functions.
"""
from abc import ABC, abstractmethod
from dataclasses import dataclass
from typing import Any, Iterable, Mapping, Optional


@dataclass(frozen=True)
class DatabaseEndpoint:
    purpose: str
    dialect: str
    location: str
    computer_id: Optional[str] = None


class EvidenceDatabaseBackend(ABC):
    """Contract for a database participating in evidence storage."""

    endpoint: DatabaseEndpoint

    @abstractmethod
    def ensure_schema(self):
        """Create or migrate database-specific schema."""

    @abstractmethod
    def health(self):
        """Return a small non-secret health dictionary."""


class CollectorEvidenceBackend(EvidenceDatabaseBackend):
    """Local collector evidence backend contract (SQLite in current runtime)."""

    @abstractmethod
    def execute_write(self, sql: str, params: Iterable[Any] = ()):
        """Execute a database-tuned local write."""


class FleetMirrorBackend(EvidenceDatabaseBackend):
    """Remote/central fleet mirror contract.

    Implementations must authenticate computer identity and prevent the
    collector-facing role from reading other computers' evidence. The
    PostgreSQL implementation exposes only SECURITY DEFINER functions to the
    ingest role; direct table access remains with the database owner.
    """

    @abstractmethod
    def start(self):
        """Start asynchronous mirroring workers and return worker count."""

    @abstractmethod
    def stop(self):
        """Stop asynchronous mirroring workers."""

    @abstractmethod
    def cleanup_outbox(self):
        """Remove local CDC rows acknowledged by every configured target."""

    @abstractmethod
    def status(self):
        """Return non-secret target/checkpoint status."""


class SQLiteSQL:
    """Marker structure for SQLite-tuned SQL strings. PostgreSQL must not use
    these strings blindly because indexing, upsert, type, and lock behavior differ."""

    dialect = 'sqlite'

    def __init__(self, purpose: str, sql: str):
        self.purpose = purpose
        self.sql = sql


class PostgresSQL:
    """Marker structure for PostgreSQL-tuned SQL or function-call strings."""

    dialect = 'postgresql'

    def __init__(self, purpose: str, sql: str):
        self.purpose = purpose
        self.sql = sql


def configured_backend_selection(config):
    """Validate and return configured backend choices.

    The authoritative on-host collector store is currently SQLite. PostgreSQL
    is the fleet mirror dialect and may be replicated to any number of targets.
    The explicit selection object keeps the boundary intentional instead of
    hiding dialect choice behind generic SQL strings.
    """
    db_cfg = config.get('database') if isinstance(config.get('database'), dict) else {}
    collector = str(db_cfg.get('collector_backend') or 'sqlite').lower()
    fleet = str(db_cfg.get('fleet_mirror_backend') or 'postgresql').lower()
    if collector != 'sqlite':
        raise ValueError('unsupported collector_backend %r: sqlite is the authoritative on-host backend' % collector)
    if fleet != 'postgresql':
        raise ValueError('unsupported fleet_mirror_backend %r: postgresql is implemented' % fleet)
    return {'collector_backend': collector, 'fleet_mirror_backend': fleet}
