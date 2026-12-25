"""Opt-in observer for a fresh, owned release venv and its frozen pins.

Does not execute package managers or install/uninstall anything. Installation
calls remain in the existing installer. All usage is unknown; provenance
cannot authorize cleanup. No global package, OAuth, or network observation.
"""
from __future__ import annotations

import hashlib
from pathlib import Path
import re
import stat
import os
from itertools import islice
from contextlib import contextmanager

try:
    from scripts.dependency_registry import DependencyKey
    from scripts.dependency_registry_writer import DependencyRegistryWriter
except ModuleNotFoundError as error:
    if error.name != "scripts":
        raise
    from dependency_registry import DependencyKey
    from dependency_registry_writer import DependencyRegistryWriter


class DependencyObservationError(RuntimeError):
    """Fixed diagnostic only."""


_MAX_PINS = 256
_MAX_MANIFEST = 65536
_MAX_ENTRIES = 4096
_MAX_HEADER = 65536
_NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,127}")
_VERSION = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.+@-]{0,127}")


def _canonical_name(value: str) -> str:
    if type(value) is not str or not _NAME.fullmatch(value):
        raise DependencyObservationError("Invalid dependency name")
    return re.sub(r"[-_.]+", "-", value).lower()


def _owned_dir(path: Path, *, private=False):
    info = path.lstat()
    if (path.is_symlink() or not stat.S_ISDIR(info.st_mode)
            or info.st_uid != os.getuid()
            or (stat.S_IMODE(info.st_mode) != 0o700 if private else info.st_mode & 0o022)):
        raise DependencyObservationError("Unsafe dependency observation directory")
    return info


def _safe_file(path: Path):
    info = path.lstat()
    if path.is_symlink() or not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid() or info.st_mode & 0o022:
        raise DependencyObservationError("Unsafe dependency observation file")
    return info


@contextmanager
def _open_owned_file(path: Path):
    prior = _safe_file(path)
    if not hasattr(os, "O_NOFOLLOW"):
        raise DependencyObservationError("Unsafe dependency observation file")
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    try:
        actual = os.fstat(fd)
        if ((prior.st_dev, prior.st_ino, prior.st_size, prior.st_mtime_ns) !=
                (actual.st_dev, actual.st_ino, actual.st_size, actual.st_mtime_ns)
                or not stat.S_ISREG(actual.st_mode) or actual.st_uid != os.getuid()
                or actual.st_mode & 0o022):
            raise DependencyObservationError("Unsafe dependency observation file")
        with os.fdopen(fd, "rb", closefd=False) as stream:
            yield stream, actual
    finally:
        os.close(fd)


def require_fresh_root(root: Path, *, locked: bool = False) -> None:
    """Extra opt-in gate only. Never called by default installer modes."""
    try:
        root = Path(root).expanduser().absolute()
        if any(path.is_symlink() for path in (root, *root.parents)):
            raise DependencyObservationError("Dependency recording requires a clean root")
        if not locked:
            if not root.exists():
                return
            _owned_dir(root, private=True)
            if next(root.iterdir(), None) is not None:
                raise DependencyObservationError("Dependency recording requires a clean root")
            return
        _owned_dir(root, private=True)
        data, run = root / "data", root / "data/run"
        _owned_dir(data, private=True)
        _owned_dir(run, private=True)
        if ({p.name for p in islice(root.iterdir(), 2)} != {"data"}
                or {p.name for p in islice(data.iterdir(), 2)} != {"run"}
                or {p.name for p in islice(run.iterdir(), 2)} != {"install-lifecycle.lock"}):
            raise DependencyObservationError("Dependency recording requires a clean root")
        lock = _safe_file(run / "install-lifecycle.lock")
        if stat.S_IMODE(lock.st_mode) != 0o600 or lock.st_nlink != 1:
            raise DependencyObservationError("Dependency recording requires a clean root")
    except (OSError, RuntimeError, ValueError):
        raise DependencyObservationError("Dependency recording requires a clean root") from None


def read_pins(path: Path) -> tuple[dict[str, str], str]:
    """Strict frozen name==version manifest only; no URLs/options/raw output."""
    try:
        with _open_owned_file(path) as (stream, info):
            if info.st_size > _MAX_MANIFEST:
                raise DependencyObservationError("Invalid frozen dependency manifest")
            raw = stream.read(_MAX_MANIFEST + 1)
            final = os.fstat(stream.fileno())
        if len(raw) != info.st_size or (final.st_size, final.st_mtime_ns) != (info.st_size, info.st_mtime_ns):
            raise DependencyObservationError("Invalid frozen dependency manifest")
        pins = {}
        for line in raw.decode("ascii").splitlines():
            if line.count("==") != 1:
                raise DependencyObservationError("Invalid frozen dependency manifest")
            name, version = line.split("==")
            name = _canonical_name(name)
            if not _VERSION.fullmatch(version) or name in pins:
                raise DependencyObservationError("Invalid frozen dependency manifest")
            pins[name] = version
        if not 1 <= len(pins) <= _MAX_PINS:
            raise DependencyObservationError("Invalid frozen dependency manifest")
        return pins, hashlib.sha256(raw).hexdigest()
    except (OSError, RuntimeError, ValueError, UnicodeError):
        raise DependencyObservationError("Invalid frozen dependency manifest") from None


def _site_identity(venv: Path):
    """Exact owned Python 3.13 venv site-packages, not external sys.path."""
    venv = Path(venv).absolute()
    lib = venv / "lib"
    py = lib / "python3.13"
    site = py / "site-packages"
    if site.resolve(strict=True) != site:
        raise DependencyObservationError("Unsafe dependency observation directory")
    vinfo = _owned_dir(venv)
    _owned_dir(lib)
    _owned_dir(py)
    sinfo = _owned_dir(site)
    return site, (vinfo.st_dev, vinfo.st_ino, sinfo.st_dev, sinfo.st_ino)


def _metadata_version(path: Path, expected_name: str, expected_folder_version: str) -> str:
    _owned_dir(path)
    metadata = path / "METADATA"
    values = {}
    read = 0
    ended = False
    with _open_owned_file(metadata) as (stream, info):
        while read < _MAX_HEADER:
            line = stream.readline(_MAX_HEADER - read + 1)
            read += len(line)
            if read > _MAX_HEADER:
                break
            if line in (b"", b"\n", b"\r\n"):
                ended = True
                break
            key, sep, value = line.partition(b":")
            if sep and key.lower() in (b"name", b"version"):
                key = key.lower()
                if key in values:
                    raise DependencyObservationError("Invalid package metadata")
                values[key] = value.strip().decode("ascii")
        final = os.fstat(stream.fileno())
    if not ended or (final.st_size, final.st_mtime_ns) != (info.st_size, info.st_mtime_ns):
        raise DependencyObservationError("Invalid package metadata")
    name, version = values.get(b"name"), values.get(b"version")
    if (name is None or _canonical_name(name) != expected_name
            or version is None or not _VERSION.fullmatch(version)
            or version != expected_folder_version):
        raise DependencyObservationError("Invalid package metadata")
    return version


def scan_pins(venv: Path, pins: dict[str, str]):
    """Snapshot only normalized names/versions in the owned local site path.

    A malformed, aliased or incomplete inventory cannot prove absence. Unknown
    entries are preserved. No package is imported or executed.
    """
    unknown = {name: ("unknown", None, False) for name in pins}
    try:
        site, identity = _site_identity(venv)
        prior_listing = _owned_dir(site)
        entries = list(islice(site.iterdir(), _MAX_ENTRIES + 1))
        if len(entries) > _MAX_ENTRIES:
            return None, unknown
        found = {name: [] for name in pins}
        for entry in entries:
            if (entry.name.endswith((".egg-info", ".egg-link"))
                    or (entry.name.endswith(".pth")
                        and entry.name not in {"_virtualenv.pth", "distutils-precedence.pth"})):
                # Alternate discovery mechanism: no safe absence assertion.
                return None, unknown
            if entry.name.endswith(".pth"):
                _safe_file(entry)
                continue
            if not entry.name.endswith(".dist-info"):
                continue
            stem = entry.name[:-len(".dist-info")]
            name, sep, version = stem.rpartition("-")
            if not sep or not _VERSION.fullmatch(version):
                return None, unknown
            name = _canonical_name(name)
            if name in found:
                found[name].append((entry, version))
        result = {}
        for name, candidates in found.items():
            if not candidates:
                result[name] = ("absent", None, True)
            elif len(candidates) != 1:
                result[name] = unknown[name]
            else:
                try:
                    entry, version = candidates[0]
                    exact = _metadata_version(entry, name, version)
                    result[name] = ("present", exact, True)
                except (OSError, RuntimeError, ValueError, UnicodeError):
                    result[name] = unknown[name]
        # Check inode and directory listing timestamps across this bounded
        # snapshot. The install transaction may change them between snapshots,
        # but an in-progress listing must not establish a false absence.
        final_listing = _owned_dir(site)
        if (_site_identity(venv)[1] != identity
                or (prior_listing.st_mtime_ns, prior_listing.st_ctime_ns) !=
                   (final_listing.st_mtime_ns, final_listing.st_ctime_ns)):
            return None, unknown
        return identity, result
    except (OSError, RuntimeError, ValueError, UnicodeError):
        return None, unknown


class DependencyInstallObserver:
    """Record scoped evidence around existing installer actions, never run them."""

    def __init__(self, data: Path, release: Path, manifest: Path):
        self.release = Path(release).absolute()
        self.venv = self.release / ".venv"
        if self.release.parent != Path(data).absolute().parent / "releases":
            raise DependencyObservationError("Invalid dependency observation scope")
        self.pins, self.manifest_sha = read_pins(manifest)
        self.aggregate = DependencyKey("product_component", "release-venv", self.release.name)
        self.keys = {name: DependencyKey("release_venv", name, self.release.name)
                     for name in self.pins}
        self.writer = DependencyRegistryWriter(data)
        self._venv_before = None
        self._venv_origin = "unknown"
        self._before = {}
        self._identity = None
        self._records = {}
        self._incomplete = False
        self._recording_failed = False
        self._finished = False
        self._completion_acknowledged = False

    def _manifest_exact(self) -> bool:
        try:
            pins, digest = read_pins(self.release / "requirements/dev-frozen.txt")
            return pins == self.pins and digest == self.manifest_sha
        except DependencyObservationError:
            return False

    @staticmethod
    def _success(result) -> bool:
        return type(getattr(result, "returncode", None)) is int and result.returncode == 0

    def before_venv(self) -> None:
        # Called before the first existing package action. Failure in the new
        # explicitly selected clean mode stops before package provisioning.
        try:
            _owned_dir(self.release, private=True)
            if self.venv.exists() or self.venv.is_symlink() or not self._manifest_exact():
                raise DependencyObservationError("Dependency preflight failed")
            self._venv_before = self.writer.observe(
                self.aggregate, "before", "absent", verified=True)
        except (OSError, RuntimeError, ValueError):
            self._incomplete = self._recording_failed = True
            raise DependencyObservationError("Dependency recording preflight failed") from None

    def after_venv(self, result) -> None:
        # The standard installer created the venv. No new package action here.
        if self._recording_failed:
            return
        try:
            success = self._success(result)
            self._identity, inventory = scan_pins(self.venv, self.pins)
            verified = self._identity is not None
            confirmed = bool(success and verified and self._manifest_exact()
                             and self._venv_before is not None
                             and self._venv_before.verified
                             and self._venv_before.presence == "absent")
            receipt = self.writer.receipt(
                self.aggregate, "installed" if confirmed else "unknown",
                verified=confirmed, version=self.release.name if confirmed else None)
            after = self.writer.observe(
                self.aggregate, "after", "present" if verified else "unknown",
                verified=verified, version=self.release.name if verified else None)
            aggregate = self.writer.record(self.aggregate, before=self._venv_before,
                                           receipt=receipt, after=after)
            self._venv_origin = aggregate["origin"]
            for name, key in self.keys.items():
                presence, version, proven = inventory[name]
                self._before[name] = self.writer.observe(
                    key, "before", presence, verified=proven, version=version)
            if not verified or self._venv_origin == "unknown":
                self._incomplete = True
        except (OSError, RuntimeError, ValueError):
            self._incomplete = self._recording_failed = True

    def before_pip(self) -> None:
        # Reconfirm the exact copied pinned input before its ordinary action.
        # This opt-in gate is not applied in the default installer.
        if not self._manifest_exact():
            self._incomplete = True
            raise DependencyObservationError("Dependency recording manifest changed")
        try:
            current_identity = _site_identity(self.venv)[1]
            if self._identity is not None and current_identity != self._identity:
                raise DependencyObservationError("Dependency recording scope changed")
        except (OSError, RuntimeError, ValueError):
            self._incomplete = True
            raise DependencyObservationError("Dependency recording scope changed") from None

    def after_pip(self, result) -> None:
        if self._recording_failed:
            return
        try:
            # First capture an independent post-action readback. The single
            # pinned transaction's exit0 is NOT a per-package receipt. Only
            # scoped before + successful transaction + exact matching after
            # evidence may produce a verified receipt in this fresh venv.
            identity, inventory = scan_pins(self.venv, self.pins)
            matching_identity = self._identity is not None and identity == self._identity
            proven_transaction = (self._success(result) and self._manifest_exact()
                                  and self._venv_origin == "installed_by_this_run"
                                  and matching_identity)
            if not matching_identity:
                inventory = {name: ("unknown", None, False) for name in self.pins}
            for name, key in self.keys.items():
                before = self._before.get(name)
                presence, version, verified = inventory[name]
                confirmed = bool(proven_transaction and before is not None
                                 and before.verified and before.presence in ("present", "absent")
                                 and verified and presence == "present" and version == self.pins[name])
                action = ("installed" if before.presence == "absent" else "reused") if confirmed else "unknown"
                # Sequence is journal emission order. The receipt is already
                # checked against the captured readback before either event
                # claims a verified addition; then append the after evidence.
                receipt = self.writer.receipt(key, action, verified=confirmed,
                                              version=self.pins[name] if confirmed else None)
                after = self.writer.observe(key, "after", presence,
                                            verified=verified, version=version)
                record = self.writer.record(key, before=before,
                                            receipt=receipt, after=after)
                self._records[name] = record["origin"]
                if (record["origin"] == "unknown" or not verified
                        or presence != "present" or version != self.pins[name]):
                    self._incomplete = True
        except (OSError, RuntimeError, ValueError):
            self._incomplete = self._recording_failed = True

    def _coverage_complete(self) -> bool:
        return (not self._incomplete and not self._recording_failed
                and self._venv_origin != "unknown"
                and len(self._records) == len(self.keys)
                and all(origin != "unknown" for origin in self._records.values()))

    def _summary(self) -> dict:
        counts = {"preexisting": 0, "installed_by_this_run": 0, "unknown": 0}
        for name in self.keys:
            counts[self._records.get(name, "unknown")] += 1
        # A complete-looking coverage snapshot is NOT a confirmed finish.
        # Only the synchronous successful return from the final fsync can
        # acknowledge completion in this process, never persisted bytes.
        complete = (self._finished and self._completion_acknowledged
                    and self._coverage_complete())
        return {"status": "complete" if complete else "incomplete",
                "completion_acknowledged_in_process": bool(complete),
                "persisted_completion": "unconfirmed",
                "pins_expected": len(self.keys), "pins_recorded": len(self._records),
                "origin_counts": counts, "venv_origin": self._venv_origin,
                "disposition": "preserve", "cleanup_authorized": False}

    def finish(self) -> dict:
        if self._finished:
            return self._summary()
        try:
            completed = self.writer.finish(complete=self._coverage_complete(),
                                           expected_records=len(self.keys) + 1)
            self._completion_acknowledged = completed is True
            if not self._completion_acknowledged:
                self._incomplete = True
        except (OSError, RuntimeError, ValueError):
            self._incomplete = self._recording_failed = True
            self._completion_acknowledged = False
        except BaseException:
            # Preserve the original cancellation/interrupt. An attempted
            # terminal write is never repeated by context-manager cleanup.
            self._incomplete = self._recording_failed = True
            self._completion_acknowledged = False
            raise
        finally:
            self._finished = True
        return self._summary()

    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc, traceback):
        if exc_type is not None:
            self._incomplete = True
            self._completion_acknowledged = False
            if not issubclass(exc_type, Exception):
                # Cancelled/interrupted context: preserve the original outcome
                # and any partial evidence. Do not start a terminal append.
                self._recording_failed = True
                self._finished = True
        try:
            if not self._finished:
                self.finish()
        finally:
            self.writer.close()
        return False
