"""Prototype: conservative dependency provenance, not removal authority.

Pure classification only. No package-manager probes, filesystem writes, command
execution, install/uninstall actions, or authorization. A trusted future
installer must supply scoped, verified before/after receipts. This module is
intentionally not included in the live installer or its install manifest.
"""
from __future__ import annotations

from dataclasses import dataclass
import json
import re


_ID = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.+@-]{0,127}")
_MANAGERS = frozenset({
    "system_tool", "homebrew_formula", "homebrew_cask", "uv_runtime",
    "release_venv", "product_component", "other",
})
_PRESENCE = frozenset({"present", "absent", "unknown"})
_RESULTS = frozenset({"installed", "reused", "failed", "not_attempted", "unknown"})
_USAGE = frozenset({"shared", "in_use", "private_unused", "unknown"})


def _identifier(value: object) -> None:
    # Structured package/run/receipt identifiers only, never raw logs, paths,
    # credentials, commands, URLs or arbitrary provider output.
    if type(value) is not str or not _ID.fullmatch(value):
        raise ValueError("Invalid registry identifier")


def _version(value: object) -> None:
    if value is not None:
        _identifier(value)


def _verified(value: object) -> None:
    if type(value) is not bool:
        raise ValueError("Invalid evidence verification flag")


def _sequence(value: object) -> None:
    if type(value) is not int or not 1 <= value <= (1 << 63) - 1:
        raise ValueError("Invalid registry evidence sequence")


def _choice(value: object, allowed: frozenset) -> None:
    if type(value) is not str or value not in allowed:
        raise ValueError("Invalid registry evidence category")


@dataclass(frozen=True)
class DependencyKey:
    manager: str
    name: str
    scope: str

    def __post_init__(self):
        _choice(self.manager, _MANAGERS)
        _identifier(self.name)
        _identifier(self.scope)


def _context(key: object, run_id: object, evidence_id: object, verified: object, sequence: object) -> None:
    if type(key) is not DependencyKey:
        raise ValueError("Invalid dependency key")
    _identifier(run_id)
    _identifier(evidence_id)
    _verified(verified)
    _sequence(sequence)


@dataclass(frozen=True)
class Observation:
    key: DependencyKey
    run_id: str
    phase: str
    presence: str
    evidence_id: str
    verified: bool
    sequence: int
    version: str | None = None

    def __post_init__(self):
        _context(self.key, self.run_id, self.evidence_id, self.verified, self.sequence)
        _choice(self.phase, frozenset({"before", "after"}))
        _choice(self.presence, _PRESENCE)
        _version(self.version)
        if self.presence != "present" and self.version is not None:
            raise ValueError("Invalid observation version")


@dataclass(frozen=True)
class InstallReceipt:
    key: DependencyKey
    run_id: str
    result: str
    evidence_id: str
    verified: bool
    sequence: int
    version: str | None = None

    def __post_init__(self):
        _context(self.key, self.run_id, self.evidence_id, self.verified, self.sequence)
        _choice(self.result, _RESULTS)
        _version(self.version)


@dataclass(frozen=True)
class UsageEvidence:
    key: DependencyKey
    run_id: str
    usage: str
    evidence_id: str
    verified: bool
    sequence: int

    def __post_init__(self):
        _context(self.key, self.run_id, self.evidence_id, self.verified, self.sequence)
        _choice(self.usage, _USAGE)


def _matched(value, expected_type, key, run_id):
    # Invalid or foreign/unverified observations cannot provide evidence.
    if value is None:
        return None
    if type(value) is not expected_type:
        raise ValueError("Invalid dependency evidence")
    if value.key != key or value.run_id != run_id or not value.verified:
        return None
    return value


def _observation_record(value):
    if value is None:
        return {"presence": "unknown", "version": None, "evidence_id": None, "sequence": None}
    return {"presence": value.presence, "version": value.version,
            "evidence_id": value.evidence_id, "sequence": value.sequence}


def compose_record(
    run_id: str,
    key: DependencyKey,
    *,
    before: Observation | None = None,
    after: Observation | None = None,
    receipt: InstallReceipt | None = None,
    usage: UsageEvidence | None = None,
) -> dict:
    """Compose a non-authorizing provenance snapshot from scoped evidence.

    Provenance and usage are independent. In particular a dependency installed
    by this run, even one with a verified unused observation, is NOT marked
    removable. A separate future owner-reviewed lifecycle must verify current
    facts and the regular product safeguards, not trust this record as consent.
    """
    _identifier(run_id)
    if type(key) is not DependencyKey:
        raise ValueError("Invalid dependency key")
    b = _matched(before, Observation, key, run_id)
    a = _matched(after, Observation, key, run_id)
    r = _matched(receipt, InstallReceipt, key, run_id)
    u = _matched(usage, UsageEvidence, key, run_id)
    if b is not None and b.phase != "before":
        b = None
    if a is not None and a.phase != "after":
        a = None

    origin = "unknown"
    if b is not None and b.presence == "present":
        origin, origin_reason = "preexisting", "baseline_present"
    elif b is None or b.presence != "absent":
        origin_reason = "baseline_absence_unproven"
    elif a is None or a.presence != "present":
        origin_reason = "post_install_presence_unproven"
    elif r is None or r.result != "installed":
        origin_reason = "installer_addition_unproven"
    elif len({b.evidence_id, a.evidence_id, r.evidence_id}) != 3:
        origin_reason = "evidence_reused"
    elif not b.sequence < r.sequence < a.sequence:
        origin_reason = "evidence_order_unproven"
    elif key.manager == "other":
        origin_reason = "manager_unknown"
    elif a.version is None or r.version != a.version:
        origin_reason = "installed_version_unproven"
    else:
        origin, origin_reason = "installed_by_this_run", "verified_addition"

    other_evidence = {v.evidence_id for v in (b, a, r) if v is not None}
    # A private-unused observation must be newer than verified presence. A
    # positive shared/in-use observation is always conservative, but an
    # unverified or reused receipt cannot substantiate it.
    if (u is None or u.usage == "unknown" or u.evidence_id in other_evidence
            or (u.usage == "private_unused" and
                (a is None or a.presence != "present" or u.sequence <= a.sequence))):
        usage_status, usage_evidence_id, usage_sequence = "unknown", None, None
    else:
        usage_status, usage_evidence_id, usage_sequence = u.usage, u.evidence_id, u.sequence

    return {
        "schema_version": 1,
        "run_id": run_id,
        "dependency": {"manager": key.manager, "name": key.name, "scope": key.scope},
        "before": _observation_record(b),
        "after": _observation_record(a),
        "receipt": ({"result": r.result, "version": r.version, "evidence_id": r.evidence_id,
                     "sequence": r.sequence}
                    if r is not None else
                    {"result": "unknown", "version": None, "evidence_id": None, "sequence": None}),
        "origin": origin,
        "origin_reason": origin_reason,
        "usage": usage_status,
        "usage_evidence_id": usage_evidence_id,
        "usage_sequence": usage_sequence,
        "disposition": "preserve",
        "cleanup_authorized": False,
    }


def encode_record(
    run_id: str,
    key: DependencyKey,
    *,
    before: Observation | None = None,
    after: Observation | None = None,
    receipt: InstallReceipt | None = None,
    usage: UsageEvidence | None = None,
) -> str:
    """Emit one canonical JSON line for a future append-only evidence writer."""
    # Do not accept an arbitrary caller-supplied dict or authorization field.
    record = compose_record(run_id, key, before=before, after=after,
                            receipt=receipt, usage=usage)
    return json.dumps(record, sort_keys=True, separators=(",", ":"), ensure_ascii=True) + "\n"
