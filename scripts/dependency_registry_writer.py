"""Owner-local, append-only evidence writer for an opt-in fresh installer.

No package operations, authorization decisions, or cleanup actions. Existing
history is never opened for writing, repaired, replaced, or removed.
"""
from __future__ import annotations

import json
import os
from pathlib import Path
import stat
import uuid

try:
    from scripts.dependency_registry import (
        DependencyKey, Observation, InstallReceipt, compose_record,
    )
except ModuleNotFoundError as error:
    if error.name != "scripts":
        raise
    from dependency_registry import (
        DependencyKey, Observation, InstallReceipt, compose_record,
    )


class RegistryWriterError(RuntimeError):
    """Fixed diagnostic only; never includes paths, payloads or OS messages."""


_MAX_LINE = 16384
_MAX_EVENTS = 4096
_MAX_PERSISTED_READ = 8 * 1024 * 1024


def _unique_pairs(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("Invalid persisted registry event")
        result[key] = value
    return result


def _reject_json_constant(value):
    raise ValueError("Invalid persisted registry event")


def classify_persisted_completion(contents: bytes) -> dict:
    """Conservative *marker classification*, never proof of durable finish.

    A failed final fsync may leave a fully readable terminal line. Even valid
    persisted bytes cannot prove that the writer's fsync returned success.
    No separate trusted confirmation protocol is implemented in Stage A.
    This reader accepts bytes only; it performs no file I/O and never grants
    cleanup authority or reports a persisted run as complete.
    """
    def result(marker):
        return {"status": "incomplete", "terminal_marker": marker,
                "confirmation": "not_proven_from_persisted_bytes",
                "disposition": "preserve", "cleanup_authorized": False}
    if type(contents) is not bytes or len(contents) > _MAX_PERSISTED_READ:
        return result("invalid")
    if not contents:
        return result("missing")
    if not contents.endswith(b"\n"):
        return result("invalid")
    lines = contents.splitlines(keepends=True)
    if not 1 <= len(lines) <= _MAX_EVENTS:
        return result("invalid")
    events = {"run_started", "observation", "receipt", "record", "run_finished"}
    run_id = None
    terminal = "missing"
    try:
        for index, line in enumerate(lines, start=1):
            if len(line) > _MAX_LINE or not line.endswith(b"\n") or line.endswith(b"\r\n"):
                return result("invalid")
            event = json.loads(line.decode("ascii"), object_pairs_hook=_unique_pairs,
                               parse_constant=_reject_json_constant)
            if (type(event) is not dict or type(event.get("schema_version")) is not int
                    or event.get("schema_version") != 1
                    or type(event.get("sequence")) is not int or event.get("sequence") != index
                    or type(event.get("type")) is not str or event["type"] not in events):
                return result("invalid")
            identity = event.get("run_id")
            if (type(identity) is not str or len(identity) != 32
                    or any(char not in "0123456789abcdef" for char in identity)):
                return result("invalid")
            if index == 1:
                if event["type"] != "run_started":
                    return result("invalid")
                run_id = identity
            elif identity != run_id or event["type"] == "run_started":
                return result("invalid")
            if event["type"] == "run_finished":
                if index != len(lines):
                    return result("invalid")
                status = event.get("status")
                if status == "complete":
                    terminal = "legacy_ambiguous"
                elif (status in ("completion_candidate", "incomplete")
                      and event.get("durable_completion_confirmed") is False):
                    terminal = "candidate" if status == "completion_candidate" else "incomplete"
                else:
                    return result("invalid")
    except (ValueError, UnicodeError, RecursionError, TypeError):
        return result("invalid")
    return result(terminal)


def _private_directory(info):
    return (stat.S_ISDIR(info.st_mode) and info.st_uid == os.getuid()
            and stat.S_IMODE(info.st_mode) == 0o700)


def _private_file(info):
    return (stat.S_ISREG(info.st_mode) and info.st_uid == os.getuid()
            and info.st_nlink == 1 and stat.S_IMODE(info.st_mode) == 0o600)


def _key_record(key: DependencyKey) -> dict:
    if type(key) is not DependencyKey:
        raise RegistryWriterError("Invalid dependency identity")
    return {"manager": key.manager, "name": key.name, "scope": key.scope}


class DependencyRegistryWriter:
    """One fresh run, at a fixed owned data/dependency-registry/events.jsonl.

    The caller holds the install lifecycle lock. Exclusive creation refuses
    previous history (including interrupted writes). No resume/repair in this
    version. Persisted run_finished is a coverage marker only; no persisted
    bytes prove final fsync success. Same-process finish() returns its ack.
    """

    def __init__(self, data: Path):
        self.run_id = uuid.uuid4().hex
        self._fd = None
        self._sequence = 0
        self._broken = False
        self._finished = False
        self._terminal_attempted = False
        self._events = {}
        self._phases = set()
        self._records = {}
        root_fd = data_fd = ledger_fd = None
        try:
            data = Path(data).absolute()
            if (data.name != "data" or data.resolve(strict=True) != data
                    or any(p.is_symlink() for p in (data, *data.parents))
                    or not hasattr(os, "O_NOFOLLOW")):
                raise RegistryWriterError("Unsafe dependency registry directory")
            flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
            root_fd = os.open(data.parent, flags)
            if not _private_directory(os.fstat(root_fd)):
                raise RegistryWriterError("Unsafe dependency registry directory")
            data_fd = os.open("data", flags, dir_fd=root_fd)
            if not _private_directory(os.fstat(data_fd)):
                raise RegistryWriterError("Unsafe dependency registry directory")
            os.mkdir("dependency-registry", 0o700, dir_fd=data_fd)
            ledger_fd = os.open("dependency-registry", flags, dir_fd=data_fd)
            if not _private_directory(os.fstat(ledger_fd)):
                raise RegistryWriterError("Unsafe dependency registry directory")
            self._fd = os.open(
                "events.jsonl", os.O_WRONLY | os.O_APPEND | os.O_CREAT |
                os.O_EXCL | os.O_NOFOLLOW | os.O_NONBLOCK, 0o600, dir_fd=ledger_fd)
            if not _private_file(os.fstat(self._fd)) or os.fstat(self._fd).st_size:
                raise RegistryWriterError("Unsafe dependency registry file")
            self._append("run_started", {})
            # Persist the new directory and file entries as well as file data.
            os.fsync(ledger_fd)
            os.fsync(data_fd)
        except (OSError, RuntimeError, ValueError):
            self.close()
            raise RegistryWriterError("Dependency registry initialization failed") from None
        except BaseException:
            self.close()
            raise
        finally:
            for fd in (ledger_fd, data_fd, root_fd):
                if fd is not None:
                    os.close(fd)

    @property
    def next_sequence(self) -> int:
        return self._sequence + 1

    def _append(self, event_type: str, payload: dict) -> int:
        if (self._fd is None or self._broken or self._finished or self._sequence >= _MAX_EVENTS
                or (self._terminal_attempted and event_type != "run_finished")):
            raise RegistryWriterError("Dependency registry unavailable")
        sequence = self.next_sequence
        event = {"schema_version": 1, "type": event_type,
                 "run_id": self.run_id, "sequence": sequence, **payload}
        try:
            line = (json.dumps(event, sort_keys=True, separators=(",", ":"),
                               ensure_ascii=True) + "\n").encode("ascii")
            if len(line) > _MAX_LINE:
                raise RegistryWriterError("Dependency registry record too large")
            if not _private_file(os.fstat(self._fd)):
                raise RegistryWriterError("Unsafe dependency registry file")
            # No partial-write retry: a truncated record must remain evidence
            # of an incomplete run, never be truncated or repaired silently.
            if os.write(self._fd, line) != len(line):
                raise RegistryWriterError("Dependency registry append incomplete")
            os.fsync(self._fd)
            self._sequence = sequence
            return sequence
        except (OSError, RuntimeError, ValueError):
            self._broken = True
            raise RegistryWriterError("Dependency registry append failed") from None
        except BaseException:
            # Ctrl+C (including at fsync) may arrive after bytes were written.
            # Preserve the interruption and leave the ledger unusable for
            # further appends; never retry an uncertain write.
            self._broken = True
            raise

    def _evidence_id(self) -> str:
        return f"{self.run_id}-{self.next_sequence}"

    def observe(self, key: DependencyKey, phase: str, presence: str,
                *, verified: bool, version: str | None = None) -> Observation:
        evidence = Observation(key, self.run_id, phase, presence,
                               self._evidence_id(), verified, self.next_sequence, version)
        identity = (evidence.key, evidence.phase)
        if identity in self._phases:
            raise RegistryWriterError("Dependency observation already recorded")
        self._append("observation", {
            "dependency": _key_record(key), "phase": evidence.phase,
            "presence": evidence.presence, "verified": evidence.verified,
            "evidence_id": evidence.evidence_id, "version": evidence.version,
        })
        self._phases.add(identity)
        self._events[evidence.evidence_id] = evidence
        return evidence

    def receipt(self, key: DependencyKey, result: str, *, verified: bool,
                version: str | None = None) -> InstallReceipt:
        evidence = InstallReceipt(key, self.run_id, result, self._evidence_id(),
                                  verified, self.next_sequence, version)
        identity = (evidence.key, "receipt")
        if identity in self._phases:
            raise RegistryWriterError("Dependency receipt already recorded")
        self._append("receipt", {
            "dependency": _key_record(key), "result": evidence.result,
            "verified": evidence.verified, "evidence_id": evidence.evidence_id,
            "version": evidence.version,
        })
        self._phases.add(identity)
        self._events[evidence.evidence_id] = evidence
        return evidence

    def record(self, key: DependencyKey, *, before=None, after=None, receipt=None) -> dict:
        if type(key) is not DependencyKey or key in self._records:
            raise RegistryWriterError("Dependency record invalid or already written")
        for value, cls in ((before, Observation), (after, Observation), (receipt, InstallReceipt)):
            if value is not None and (type(value) is not cls or value.key != key
                                      or self._events.get(value.evidence_id) != value):
                raise RegistryWriterError("Dependency evidence not recorded in this run")
        record = compose_record(self.run_id, key, before=before, after=after, receipt=receipt)
        self._append("record", {"record": record})
        evidence_complete = (
            before is not None and after is not None and receipt is not None
            and before.verified and after.verified and receipt.verified
            and before.phase == "before" and after.phase == "after"
            and before.presence in ("present", "absent") and after.presence == "present"
            and len({before.evidence_id, receipt.evidence_id, after.evidence_id}) == 3
            and before.sequence < receipt.sequence < after.sequence
            and receipt.result == ("installed" if before.presence == "absent" else "reused")
            and after.version is not None and receipt.version == after.version
        )
        self._records[key] = (record["origin"], evidence_complete)
        return record

    def finish(self, *, complete: bool, expected_records: int) -> bool:
        if (type(complete) is not bool or type(expected_records) is not int
                or not 1 <= expected_records <= _MAX_EVENTS):
            raise RegistryWriterError("Invalid dependency registry completion")
        complete = (complete and len(self._records) == expected_records
                    and all(origin != "unknown" and coverage
                            for origin, coverage in self._records.values()))
        if self._terminal_attempted or self._finished:
            raise RegistryWriterError("Dependency registry terminal already attempted")
        # Reserve the one terminal attempt before appending. The line can
        # remain readable even when fsync fails or is interrupted. No retry
        # can append another terminal line, including on an interrupt at the
        # boundary between append return and finish return.
        try:
            self._terminal_attempted = True
            self._append("run_finished", {"status": "completion_candidate" if complete else "incomplete",
                                           "durable_completion_confirmed": False,
                                           "record_count": len(self._records),
                                           "expected_records": expected_records})
            return complete
        finally:
            self._finished = True

    def close(self) -> None:
        if self._fd is not None:
            fd, self._fd = self._fd, None
            try:
                os.close(fd)
            except OSError:
                self._broken = True
