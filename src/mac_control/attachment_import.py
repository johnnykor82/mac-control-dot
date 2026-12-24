"""Owner-scoped binary import from public HTTPS URLs and provided files."""
from __future__ import annotations

from dataclasses import dataclass, field
import hashlib
import http.client
import ipaddress
import os
import queue
from pathlib import Path
import re
import secrets
import socket
import ssl
import stat
import threading
import time
from typing import Annotated
from urllib.parse import quote, urljoin, urlsplit

from pydantic import ConfigDict, Field
from typing_extensions import NotRequired, TypedDict

MAX_BYTES = 32 * 1024**3
CHUNK_BYTES = 1024**2
TIMEOUT = 15
DEADLINE = 7200
MAX_ACTIVE = 2  # includes resumeable partials; no unbounded disk reservations
MAX_HISTORY = 64
PARTIAL_TTL = 3600
_DNS_SLOTS = threading.BoundedSemaphore(MAX_ACTIVE)
MAX_REDIRECTS = 5
DISK_RESERVE = 64 * 1024**2
FQDN_LABEL = re.compile(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\Z")
REQUEST_ID = re.compile(r"[A-Za-z0-9._-]{1,128}\Z")
ID = re.compile(r"[a-f0-9]{64}\Z")
SHA = re.compile(r"[a-fA-F0-9]{64}\Z")


class OpenAIFile(TypedDict):
    __pydantic_config__ = ConfigDict(extra="forbid", hide_input_in_errors=True)
    download_url: str
    file_id: str
    mime_type: NotRequired[str]
    file_name: NotRequired[str]


class ImportFailure(Exception):
    """Only a fixed code is ever returned or logged, never upstream error text."""
    def __init__(self, code: str, *, retryable: bool = False):
        super().__init__(code)
        self.code = code
        self.retryable = retryable


@dataclass(frozen=True)
class SourcePolicy:
    # Dot: both routes share the public-network policy, no domain allowlist.
    # Other adapters may additionally restrict exact provider hosts.
    allowed_hosts: frozenset[str] | None = None
    max_redirects: int = MAX_REDIRECTS


PUBLIC_SOURCE = SourcePolicy()


def _url(url: str, policy: SourcePolicy = PUBLIC_SOURCE) -> tuple[str, str]:
    if (not isinstance(url, str) or not 1 <= len(url) <= 16384
            or any(c.isspace() or ord(c) < 33 or ord(c) == 127 for c in url)
            or "\\" in url or "#" in url):
        raise ImportFailure("SOURCE_URL_NOT_ALLOWED")
    try:
        u = urlsplit(url)
        raw_host = u.hostname or ""
        host = raw_host.encode("idna").decode("ascii").lower()
        labels = host.split(".")
        # Require a DNS FQDN, not a local name, numeric/IP syntax or a
        # userinfo/port ambiguity. DNS answers are validated independently.
        if (u.scheme != "https" or not 2 <= len(labels) or len(host) > 253
                or any(not FQDN_LABEL.fullmatch(label) for label in labels)
                or not any(c.isalpha() for c in labels[-1])
                or host.endswith((".localhost", ".local", ".internal", ".home.arpa", ".onion", ".lan", ".invalid", ".test"))
                or u.netloc.lower() not in (raw_host.lower(), raw_host.lower()+":443")
                or u.port not in (None, 443) or u.username is not None
                or (u.path and (not u.path.startswith("/") or u.path.startswith("//")))
                or (policy.allowed_hosts is not None and host not in policy.allowed_hosts)):
            raise ImportFailure("SOURCE_URL_NOT_ALLOWED")
        try:
            ipaddress.ip_address(host)
        except ValueError:
            pass
        else:
            raise ImportFailure("SOURCE_URL_NOT_ALLOWED")
        # Preserve already encoded/signature-bearing ASCII URL bytes. Permit
        # internationalized paths using the normal UTF-8 percent encoding.
        path = quote(u.path or "/", safe="/%:@!$&'()*+,;=-._~")
        query = quote(u.query, safe="/%?:@!$&'()*+,;=-._~[]")
        return host, path + ("?" + query if u.query else "")
    except (ValueError, TypeError, UnicodeError):
        raise ImportFailure("SOURCE_URL_NOT_ALLOWED") from None


_TRANSITION_V6 = tuple(ipaddress.ip_network(x) for x in ("64:ff9b::/96", "64:ff9b:1::/48", "2002::/16", "2001::/32"))


def _public_ip(raw: str):
    try:
        addr = ipaddress.ip_address(raw)
        if isinstance(addr, ipaddress.IPv6Address):
            if addr.scope_id is not None or addr.is_site_local or any(addr in net for net in _TRANSITION_V6):
                raise ValueError()
            if addr.ipv4_mapped:
                addr = addr.ipv4_mapped
        if (not addr.is_global or addr.is_reserved or addr.is_multicast or addr.is_private
                or addr.is_loopback or addr.is_link_local or addr.is_unspecified):
            raise ValueError()
        return str(addr)
    except ValueError:
        raise ImportFailure("SOURCE_DNS_NOT_PUBLIC") from None


def resolve_public(host: str) -> str:
    # Validate *every* answer, including a mixed public/private DNS response.
    # System resolver may stall; cap outstanding resolver jobs and caller wait.
    if not _DNS_SLOTS.acquire(blocking=False):
        raise ImportFailure("SOURCE_DNS_BUSY", retryable=True)
    results = queue.Queue(maxsize=1)
    def lookup():
        try:
            records = socket.getaddrinfo(host, 443, type=socket.SOCK_STREAM,
                                         proto=socket.IPPROTO_TCP)
            results.put(records)
        except Exception:
            results.put(None)
        finally:
            _DNS_SLOTS.release()
    try:
        threading.Thread(target=lookup, daemon=True, name="attachment-dns").start()
    except RuntimeError:
        _DNS_SLOTS.release()
        raise ImportFailure("SOURCE_DNS_FAILED", retryable=True) from None
    try:
        records = results.get(timeout=TIMEOUT)
    except queue.Empty:
        raise ImportFailure("SOURCE_DNS_TIMEOUT", retryable=True) from None
    if records is None:
        raise ImportFailure("SOURCE_DNS_FAILED", retryable=True)
    addresses = [_public_ip(record[4][0]) for record in records]
    if not addresses:
        raise ImportFailure("SOURCE_DNS_FAILED", retryable=True)
    return addresses[0]


class PinnedHTTPS(http.client.HTTPSConnection):
    """Direct connection to the validated IP, certificate/SNI to trusted hostname."""
    def __init__(self, host: str, address: str):
        super().__init__(host, 443, timeout=TIMEOUT, context=ssl.create_default_context())
        self.address = address

    def connect(self):
        raw = socket.create_connection((self.address, 443), timeout=TIMEOUT)
        try:
            self.sock = self._context.wrap_socket(raw, server_hostname=self.host)
        except BaseException:
            raw.close()
            raise


def open_response(url: str, offset: int, etag: str | None, *,
                  policy: SourcePolicy = PUBLIC_SOURCE, resume_host: str | None = None):
    """GET public HTTPS; validate every redirect and pin every socket.

    No ambient proxy, cookies, bearer auth or referrer. Range validators are
    never forwarded to another origin when a transfer is resumed.
    """
    visited = set()
    for hop in range(min(MAX_REDIRECTS, policy.max_redirects) + 1):
        host, target = _url(url, policy)
        key = (host, target)
        if key in visited:
            raise ImportFailure("REDIRECT_LOOP")
        visited.add(key)
        if offset and resume_host is not None and host != resume_host:
            raise ImportFailure("RESUME_ORIGIN_MISMATCH")
        con = PinnedHTTPS(host, resolve_public(host))
        headers = {"Accept-Encoding": "identity", "Connection": "close"}
        if offset:
            headers.update({"Range": f"bytes={offset}-", "If-Range": etag or ""})
        response = None
        try:
            con.request("GET", target, headers=headers)
            response = con.getresponse()
            if response.status not in (301, 302, 303, 307, 308):
                return response, con
            location = response.getheader("Location")
            if (not isinstance(location, str) or not location or len(location) > 16384
                    or any(c.isspace() or ord(c) < 33 or ord(c) == 127 for c in location)
                    or "\\" in location or "#" in location):
                raise ImportFailure("REDIRECT_NOT_ALLOWED")
            if hop >= min(MAX_REDIRECTS, policy.max_redirects):
                raise ImportFailure("REDIRECT_LIMIT")
            destination = urljoin(url, location)
            new_host, _ = _url(destination, policy)
            if offset and new_host != host:
                raise ImportFailure("RESUME_ORIGIN_MISMATCH")
            url = destination
        except BaseException:
            if response is not None:
                response.close()
            con.close()
            raise
        response.close()
        con.close()
    raise ImportFailure("REDIRECT_LIMIT")


def _filename(name: str) -> str:
    if (not isinstance(name, str) or name in ("", ".", "..")
            or name.startswith(".mc-import-") or name != name.strip()
            or any(c in name for c in ("/", "\\", ":"))
            or any(ord(c) < 32 or ord(c) == 127 for c in name)
            or len(name.encode("utf-8", errors="replace")) > 255):
        raise ImportFailure("INVALID_FILENAME")
    return name


def _descriptor(file: dict, filename: str, n: int, digest: str, policy: SourcePolicy = PUBLIC_SOURCE):
    if (not isinstance(file, dict) or set(file) - {"download_url", "file_id", "mime_type", "file_name"}
            or not isinstance(file.get("file_id"), str) or not 1 <= len(file["file_id"]) <= 512
            or any(ord(c) < 32 for c in file["file_id"])):
        raise ImportFailure("INVALID_PROVIDED_FILE")
    _url(file.get("download_url"), policy)
    _filename(filename)
    if type(n) is not int or not 0 <= n <= MAX_BYTES:
        raise ImportFailure("INVALID_EXPECTED_BYTES")
    if not isinstance(digest, str) or not SHA.fullmatch(digest):
        raise ImportFailure("INVALID_EXPECTED_SHA256")
    return hashlib.sha256(file["file_id"].encode()).hexdigest()


def safe_download_dir(root: Path) -> int:
    """Open canonical owner workspace/downloads without traversing symlinks."""
    target = Path(root) / "downloads"
    if not target.is_absolute() or ".." in target.parts:
        raise ImportFailure("UNSAFE_DOWNLOAD_ROOT")
    flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
    fd = os.open("/", flags)
    try:
        for part in target.parts[1:]:
            nxt = os.open(part, flags, dir_fd=fd)
            os.close(fd)
            fd = nxt
        info = os.fstat(fd)
        if info.st_uid != os.getuid() or info.st_mode & 0o022:
            raise ImportFailure("UNSAFE_DOWNLOAD_ROOT")
        return fd
    except BaseException:
        os.close(fd)
        raise


def _exists(dfd: int, name: str) -> bool:
    try:
        os.stat(name, dir_fd=dfd, follow_symlinks=False)
        return True
    except FileNotFoundError:
        return False


def _strong_etag(value: str | None) -> str | None:
    if (isinstance(value, str) and 2 <= len(value) <= 512 and value[0] == value[-1] == '"'
            and all(32 < ord(c) < 127 for c in value) and '"' not in value[1:-1]):
        return value
    return None


@dataclass
class Job:
    transfer_id: str
    owner: str
    root: Path
    filename: str
    expected_bytes: int | None
    expected_sha256: str | None
    file_key: str
    dir_fd: int
    fd: int
    part: str
    source_kind: str = "attachment"
    max_bytes: int = MAX_BYTES
    request_id: str | None = None
    final_host: str | None = None
    actual_sha256: str | None = None
    state: str = "queued"
    received_bytes: int = 0
    verified_sha256: str | None = None
    error_code: str | None = None
    etag: str | None = None
    started: float = field(default_factory=time.monotonic)
    updated: float = field(default_factory=time.monotonic)
    ended: float | None = None

    def receipt(self):
        receipt = {"transfer_id": self.transfer_id, "state": self.state,
                "filename": self.filename, "received_bytes": self.received_bytes,
                "expected_bytes": self.expected_bytes,
                "elapsed_seconds": round((self.ended or time.monotonic()) - self.started, 3),
                "verified_sha256": self.verified_sha256, "error_code": self.error_code,
                "resumable": self.state == "interrupted"}
        if self.source_kind == "url":
            receipt.update(actual_sha256=self.actual_sha256, max_bytes=self.max_bytes,
                           sha256_verification=("verified" if self.verified_sha256 is not None
                                                else "calculated_without_expected" if self.actual_sha256 is not None
                                                else None))
        return receipt


class ImportManager:
    def __init__(self, root_provider, *, fetch=None, inline=False,
                 attachment_policy: SourcePolicy = PUBLIC_SOURCE,
                 url_policy: SourcePolicy = PUBLIC_SOURCE):
        self.root_provider = root_provider
        self.fetch = fetch  # injectable deterministic byte source for tests
        self.attachment_policy = attachment_policy
        self.url_policy = url_policy
        self.inline = inline  # deterministic unit tests only; default uses worker thread
        self.jobs: dict[str, Job] = {}
        self.lock = threading.RLock()

    def _change(self, job: Job, **fields):
        with self.lock:
            for k, v in fields.items():
                setattr(job, k, v)
            job.updated = time.monotonic()

    @staticmethod
    def _ours(job: Job):
        a = os.fstat(job.fd)
        b = os.stat(job.part, dir_fd=job.dir_fd, follow_symlinks=False)
        if (not stat.S_ISREG(a.st_mode) or a.st_uid != os.getuid()
                or a.st_nlink != 1 or a.st_mode & 0o077
                or (a.st_dev, a.st_ino) != (b.st_dev, b.st_ino)):
            raise ImportFailure("STAGING_CHANGED")
        return a

    def _close(self, job: Job, *, unlink: bool):
        if job.fd < 0:
            return
        try:
            if unlink:
                self._ours(job)
                os.unlink(job.part, dir_fd=job.dir_fd)
        except (OSError, ImportFailure):
            # Never remove an unknown or substituted inode.
            pass
        finally:
            os.close(job.fd)
            os.close(job.dir_fd)
            job.fd = job.dir_fd = -1

    def _prune(self):
        now = time.monotonic()
        for j in self.jobs.values():
            if j.state == "interrupted" and now - j.updated > PARTIAL_TTL:
                self._close(j, unlink=True)
                self._change(j, state="failed", error_code="PARTIAL_EXPIRED", ended=now)
        terminal = sorted((j for j in self.jobs.values() if j.state in ("completed", "failed")),
                          key=lambda j:j.updated)
        while len(self.jobs) >= MAX_HISTORY and terminal:
            self.jobs.pop(terminal.pop(0).transfer_id, None)

    def status(self, owner: str, transfer_id: str):
        with self.lock:
            j = self.jobs.get(transfer_id) if isinstance(transfer_id, str) and ID.fullmatch(transfer_id) else None
            if not j or not secrets.compare_digest(j.owner, owner):
                return {"state": "unknown", "error_code": "TRANSFER_NOT_FOUND"}
            return j.receipt()

    def start(self, owner: str, file: dict, filename: str, expected_bytes: int,
              expected_sha256: str, resume_id: str | None = None):
        try:
            file_key = _descriptor(file, filename, expected_bytes, expected_sha256,
                                   self.attachment_policy)
            return self._start(owner, file["download_url"], filename, expected_bytes,
                               expected_sha256.lower(), file_key, expected_bytes,
                               "attachment", None, resume_id)
        except ImportFailure as exc:
            return {"state":"failed", "error_code":exc.code}
        except Exception:
            return {"state":"failed", "error_code":"IMPORT_SETUP_FAILED"}

    def start_url(self, owner: str, url: str, filename: str,
                  expected_bytes: int | None = None, expected_sha256: str | None = None,
                  max_bytes: int | None = None, request_id: str | None = None):
        try:
            _url(url, self.url_policy)
            _filename(filename)
            if expected_bytes is not None and (type(expected_bytes) is not int or
                                               not 0 <= expected_bytes <= MAX_BYTES):
                raise ImportFailure("INVALID_EXPECTED_BYTES")
            if expected_sha256 is not None and (not isinstance(expected_sha256, str) or
                                                not SHA.fullmatch(expected_sha256)):
                raise ImportFailure("INVALID_EXPECTED_SHA256")
            if max_bytes is None:
                max_bytes = expected_bytes if expected_bytes is not None else MAX_BYTES
            if type(max_bytes) is not int or not 0 <= max_bytes <= MAX_BYTES:
                raise ImportFailure("INVALID_MAX_BYTES")
            if expected_bytes is not None and expected_bytes > max_bytes:
                raise ImportFailure("INVALID_EXPECTED_BYTES")
            if request_id is not None and (not isinstance(request_id, str) or
                                           not REQUEST_ID.fullmatch(request_id)):
                raise ImportFailure("INVALID_REQUEST_ID")
            # In-process identity only; neither URL nor hash of the URL is
            # returned/logged/persisted. Generic restarts require a new explicit
            # request; no ETag-based resume of an unspecified representation.
            file_key = hashlib.sha256(url.encode("utf-8")).hexdigest()
            return self._start(owner, url, filename, expected_bytes,
                               expected_sha256.lower() if expected_sha256 is not None else None,
                               file_key, max_bytes, "url", request_id, None)
        except ImportFailure as exc:
            return {"state":"failed", "error_code":exc.code}
        except Exception:
            return {"state":"failed", "error_code":"IMPORT_SETUP_FAILED"}

    def _start(self, owner, url, filename, expected_bytes, expected_sha256, file_key,
               max_bytes, source_kind, request_id, resume_id):
        root = Path(self.root_provider())
        with self.lock:
            if source_kind == "url" and request_id is not None:
                for prior in self.jobs.values():
                    if (prior.source_kind == "url" and secrets.compare_digest(prior.owner, owner)
                            and prior.request_id == request_id):
                        if (prior.root, prior.filename, prior.expected_bytes, prior.expected_sha256,
                                prior.max_bytes, prior.file_key) != (root, filename, expected_bytes,
                                expected_sha256, max_bytes, file_key):
                            raise ImportFailure("REQUEST_ID_CONFLICT")
                        return prior.receipt()
            self._prune()
            if resume_id is not None:
                j = self.jobs.get(resume_id) if isinstance(resume_id, str) and ID.fullmatch(resume_id) else None
                if not j or not secrets.compare_digest(j.owner, owner):
                    raise ImportFailure("TRANSFER_NOT_FOUND")
                if (j.source_kind != "attachment" or j.state != "interrupted" or j.etag is None or j.root != root
                        or (j.filename,j.expected_bytes,j.expected_sha256,j.file_key) !=
                            (filename,expected_bytes,expected_sha256,file_key)):
                    raise ImportFailure("RESUME_MISMATCH")
                if self._ours(j).st_size != j.received_bytes or _exists(j.dir_fd, j.filename):
                    raise ImportFailure("RESUME_MISMATCH")
                self._change(j, state="queued", error_code=None, ended=None)
            else:
                active = [j for j in self.jobs.values()
                          if j.state in ("queued","downloading","verifying","interrupted")]
                # Shared cap across both entrypoints and reservations (same process).
                if len(self.jobs) >= MAX_HISTORY or len(active) >= MAX_ACTIVE:
                    raise ImportFailure("IMPORT_CAPACITY")
                if any(j.root == root and j.filename == filename for j in active):
                    raise ImportFailure("DESTINATION_RESERVED")
                transfer_id = secrets.token_hex(32)
                dfd = safe_download_dir(root)
                part = ".mc-import-" + transfer_id + ".part"
                try:
                    if _exists(dfd, filename):
                        raise ImportFailure("DESTINATION_EXISTS")
                    space=os.fstatvfs(dfd)
                    # Reserve known not-yet-received sizes within this manager.
                    # Unknown streams must also pass the incremental disk guard.
                    reserved = sum(max(0,j.expected_bytes-j.received_bytes)
                                   for j in active if j.root == root and j.expected_bytes is not None)
                    if space.f_bavail*space.f_frsize < reserved + (expected_bytes or 0) + DISK_RESERVE:
                        raise ImportFailure("INSUFFICIENT_FREE_SPACE")
                    fd = os.open(part, os.O_CREAT | os.O_EXCL | os.O_RDWR | os.O_NOFOLLOW,
                                 0o600, dir_fd=dfd)
                except BaseException:
                    os.close(dfd)
                    raise
                j = Job(transfer_id, owner, root, filename, expected_bytes,
                        expected_sha256,file_key,dfd,fd,part,source_kind=source_kind,
                        max_bytes=max_bytes,request_id=request_id)
                self.jobs[transfer_id] = j
        # URL passes directly into worker args; NOT persisted in job/state/logs.
        if self.inline:
            self._run(j, url)
        else:
            try:
                threading.Thread(target=self._run, args=(j,url), daemon=True,
                                 name="attachment-import").start()
            except RuntimeError:
                self._close(j, unlink=True)
                self._change(j, state="failed", error_code="WORKER_START_FAILED", ended=time.monotonic())
        return self.status(owner,j.transfer_id)

    def _run(self, j: Job, url: str):
        resp = con = None
        try:
            offset = j.received_bytes
            if self._ours(j).st_size != offset:
                raise ImportFailure("STAGING_CHANGED")
            digest = hashlib.sha256()
            os.lseek(j.fd,0,os.SEEK_SET)
            remaining = offset
            while remaining:
                data = os.read(j.fd,min(CHUNK_BYTES,remaining))
                if not data:
                    raise ImportFailure("STAGING_CHANGED")
                digest.update(data); remaining -= len(data)
            self._change(j,state="downloading")
            deadline = time.monotonic()+DEADLINE
            if self.fetch is None:
                policy = self.attachment_policy if j.source_kind == "attachment" else self.url_policy
                resp,con = open_response(url,offset,j.etag,policy=policy,resume_host=j.final_host)
            else:
                resp,con = self.fetch(url,offset,j.etag)
            if resp.status in (401,403,404,410):
                raise ImportFailure("SOURCE_UNAVAILABLE",retryable=True)
            if 300 <= resp.status < 400:
                raise ImportFailure("REDIRECT_NOT_ALLOWED")
            etag = _strong_etag(resp.getheader("ETag"))
            if offset:
                if (resp.status != 206 or etag != j.etag or
                        resp.getheader("Content-Range") != f"bytes {offset}-{j.expected_bytes-1}/{j.expected_bytes}"):
                    raise ImportFailure("RESUME_VALIDATOR_FAILED")
            elif resp.status != 200:
                raise ImportFailure("SOURCE_HTTP_ERROR")
            if not offset:
                effective = getattr(con, "host", None)
                self._change(j,etag=etag,final_host=effective if isinstance(effective, str) else None)
            encoding = resp.getheader("Content-Encoding")
            if encoding and encoding.lower() != "identity":
                raise ImportFailure("ENCODING_NOT_ALLOWED")
            length = resp.getheader("Content-Length")
            transfer_encoding = resp.getheader("Transfer-Encoding")
            if transfer_encoding and (transfer_encoding.lower() != "chunked" or length is not None):
                raise ImportFailure("AMBIGUOUS_TRANSFER_ENCODING")
            wire_total = None
            if length is not None:
                if not length.isascii() or not length.isdecimal() or len(length) > 12:
                    raise ImportFailure("SIZE_MISMATCH")
                wire_total = int(length)+offset
                if j.expected_bytes is not None and wire_total != j.expected_bytes:
                    raise ImportFailure("SIZE_MISMATCH")
                if wire_total > j.max_bytes:
                    raise ImportFailure("MAX_BYTES_EXCEEDED")
            while True:
                if time.monotonic() > deadline:
                    raise ImportFailure("TRANSFER_TIMEOUT",retryable=True)
                data = resp.read1(CHUNK_BYTES)
                if not data:
                    break
                after = j.received_bytes+len(data)
                if len(data)>CHUNK_BYTES or (j.expected_bytes is not None and after>j.expected_bytes):
                    raise ImportFailure("SIZE_MISMATCH")
                if after>j.max_bytes:
                    raise ImportFailure("MAX_BYTES_EXCEEDED")
                if wire_total is not None and after>wire_total:
                    raise ImportFailure("SIZE_MISMATCH")
                # Avoid filling the disk when no length is declared. Serialize
                # same-manager free-space checks and writes and preserve room
                # for other active known-size reservations. External writers may
                # still race, so write failures remain fail-closed.
                with self.lock:
                    space=os.fstatvfs(j.dir_fd)
                    others=sum(max(0,k.expected_bytes-k.received_bytes) for k in self.jobs.values()
                               if k is not j and k.root==j.root and k.expected_bytes is not None
                               and k.state in ("queued","downloading","verifying","interrupted"))
                    if space.f_bavail*space.f_frsize < DISK_RESERVE+others+len(data):
                        raise ImportFailure("INSUFFICIENT_FREE_SPACE")
                    view=memoryview(data)
                    while view:
                        wrote=os.write(j.fd,view)
                        if wrote<=0:
                            raise ImportFailure("STAGING_WRITE_FAILED")
                        view=view[wrote:]
                    digest.update(data)
                    self._change(j,received_bytes=after)
            if ((j.expected_bytes is not None and j.received_bytes != j.expected_bytes)
                    or (wire_total is not None and j.received_bytes != wire_total)):
                raise ImportFailure("INCOMPLETE_TRANSFER",retryable=True)
            self._change(j,state="verifying")
            calculated=digest.hexdigest()
            if j.expected_sha256 is not None and calculated != j.expected_sha256:
                raise ImportFailure("SHA256_MISMATCH")
            # Defense: re-hash actual staged bytes, not just network buffers.
            os.lseek(j.fd,0,os.SEEK_SET)
            check=hashlib.sha256(); size=0
            while True:
                data=os.read(j.fd,CHUNK_BYTES)
                if not data:break
                check.update(data);size+=len(data)
                if size>j.received_bytes:raise ImportFailure("STAGING_CHANGED")
            if size!=j.received_bytes or check.hexdigest()!=calculated:
                raise ImportFailure("SHA256_MISMATCH")
            # Recheck configured downloads identity before atomic publish.
            if Path(self.root_provider()) != j.root:
                raise ImportFailure("WORKSPACE_CHANGED")
            current=safe_download_dir(j.root)
            try:
                a,b=os.fstat(current),os.fstat(j.dir_fd)
                if (a.st_dev,a.st_ino)!=(b.st_dev,b.st_ino):raise ImportFailure("WORKSPACE_CHANGED")
            finally:os.close(current)
            os.fsync(j.fd)
            self._ours(j)
            try:
                os.link(j.part,j.filename,src_dir_fd=j.dir_fd,dst_dir_fd=j.dir_fd,follow_symlinks=False)
            except FileExistsError:
                raise ImportFailure("DESTINATION_EXISTS") from None
            # Link creates the final entry atomically and refuses any existing entry.
            # Once committed, failure to remove stage must not misreport import failure.
            try:os.unlink(j.part,dir_fd=j.dir_fd)
            except OSError:pass
            try:os.fsync(j.dir_fd)
            except OSError:pass
            self._close(j,unlink=False)
            self._change(j,state="completed",
                         verified_sha256=check.hexdigest() if j.expected_sha256 is not None else None,
                         actual_sha256=check.hexdigest(),ended=time.monotonic())
            return
        except ImportFailure as exc:
            code=exc.code; retryable=exc.retryable
        except (socket.timeout,TimeoutError,http.client.HTTPException,ConnectionError) as _:
            code="NETWORK_INTERRUPTED";retryable=True
        except OSError:
            code="IMPORT_IO_FAILED";retryable=False
        except Exception:
            code="IMPORT_FAILED";retryable=False
        finally:
            if resp is not None:
                try:resp.close()
                except Exception:pass
            if con is not None:
                try:con.close()
                except Exception:pass
        recover=False
        if (j.source_kind == "attachment" and retryable and j.etag
                and j.expected_bytes is not None and 0<j.received_bytes<j.expected_bytes):
            try:
                recover=self._ours(j).st_size==j.received_bytes
                if recover:os.fsync(j.fd)
            except (OSError,ImportFailure):recover=False
        if not recover:self._close(j,unlink=True)
        self._change(j,state="interrupted" if recover else "failed",error_code=code,ended=time.monotonic())


def validate_import_input(name: str, args: object) -> None:
    """Reject malformed input before Pydantic reports untrusted argument values.

    The mandatory audit wrapper and principal authorization still validate
    normal requests. No invalid input reaches the network or staging layer.
    """
    from fastmcp.exceptions import ToolError
    from .mandatory_audit_context import AuditContext
    allowed = {
        "fs_import_attachment": {"file","filename","expected_bytes","expected_sha256","resume_id","audit_context"},
        "fs_import_url": {"url","filename","expected_bytes","expected_sha256","max_bytes","request_id","audit_context"},
        "fs_import_status": {"transfer_id","audit_context"},
    }
    required = {
        "fs_import_attachment": {"file","filename","expected_bytes","expected_sha256","audit_context"},
        "fs_import_url": {"url","filename","audit_context"},
        "fs_import_status": {"transfer_id","audit_context"},
    }
    try:
        if not isinstance(args,dict) or not required[name].issubset(args) or set(args)-allowed[name]:
            raise ValueError()
        AuditContext.model_validate(args["audit_context"])
        for field in ("filename","url","transfer_id"):
            if field in args and not isinstance(args[field],str):raise ValueError()
        for field in ("expected_sha256","resume_id","request_id"):
            if field in args and args[field] is not None and not isinstance(args[field],str):raise ValueError()
        for field in ("expected_bytes","max_bytes"):
            if field in args and args[field] is not None:
                if type(args[field]) is not int or not 0 <= args[field] <= MAX_BYTES:raise ValueError()
        if name == "fs_import_attachment":
            f=args["file"]
            if (not isinstance(f,dict) or set(f)-{"download_url","file_id","mime_type","file_name"}
                    or not {"download_url","file_id"}.issubset(f)
                    or not all(isinstance(value,str) for value in f.values())
                    or args["expected_bytes"] is None or args["expected_sha256"] is None):
                raise ValueError()
    except Exception:
        raise ToolError("INVALID_IMPORT_ARGUMENTS (including required audit_context)") from None


def install_input_guard(mcp):
    # FastMCP's default ValidationError includes raw input values on malformed
    # arguments. Avoid allowing a signed URL in error text before handler entry.
    from fastmcp.server.middleware import Middleware
    class ImportInputGuard(Middleware):
        async def on_call_tool(self, context, call_next):
            name = context.message.name
            if name in ("fs_import_attachment","fs_import_url","fs_import_status"):
                validate_import_input(name,getattr(context.message,"arguments",None))
            return await call_next(context)
    mcp.add_middleware(ImportInputGuard())


def register(mcp, *, remote: bool):
    from .workspace_config import workspace_root
    from .account_profile import authenticated_principal
    manager = ImportManager(workspace_root)

    def principal():
        # Remote callers must prove the approved provider subject; stdio is owner UID.
        if remote:
            return authenticated_principal()
        return "local:" + str(os.getuid())

    @mcp.tool(meta={"openai/fileParams":["file"]}, annotations={
        "readOnlyHint":False,"destructiveHint":False,"idempotentHint":False,"openWorldHint":True})
    def fs_import_attachment(file: OpenAIFile, filename: str,
            expected_bytes: Annotated[int,Field(strict=True,ge=0,le=MAX_BYTES)],
            expected_sha256: str, resume_id: str | None = None) -> dict:
        """Import a host-provided attachment over HTTPS to workspace/downloads without overwrite.
        Pass a host-supported local file path; the host must supply its temporary file descriptor.
        Supply size and SHA256. Poll fs_import_status; use a fresh descriptor and resume_id only if interrupted/resumable.
        Never paste a signed URL into audit context or chat. Nonpublic or malformed HTTPS sources are refused."""
        return manager.start(principal(),file,filename,expected_bytes,expected_sha256,resume_id)

    @mcp.tool(annotations={"readOnlyHint":False,"destructiveHint":False,"idempotentHint":False,"openWorldHint":True})
    def fs_import_url(url: str, filename: str,
            expected_bytes: Annotated[int,Field(strict=True,ge=0,le=MAX_BYTES)] | None = None,
            expected_sha256: str | None = None,
            max_bytes: Annotated[int,Field(strict=True,ge=0,le=MAX_BYTES)] | None = None,
            request_id: str | None = None) -> dict:
        """Stream a public HTTPS FQDN URL to workspace/downloads without overwrite.

        No credentials, proxies, private destinations or HTTP downgrade. Owner
        may supply expected size and SHA256 and an explicit max_bytes bound.
        Redirects are individually validated. A caller-supplied request_id
        deduplicates matching requests within this process's bounded history.
        Query/status and audit never expose a signed URL. Without expected
        SHA256 a completed transfer reports a calculated, not verified, hash.
        """
        return manager.start_url(principal(),url,filename,expected_bytes,expected_sha256,max_bytes,request_id)

    @mcp.tool(annotations={"readOnlyHint":True,"destructiveHint":False,"idempotentHint":True,"openWorldHint":False})
    def fs_import_status(transfer_id: str) -> dict:
        """Read your own HTTPS attachment/URL import progress by returned transfer_id. No listing, URL or data payload."""
        return manager.status(principal(),transfer_id)
