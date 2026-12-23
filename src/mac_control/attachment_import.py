"""Owner-scoped binary import of host-provided OpenAI files (never arbitrary URLs)."""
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
from urllib.parse import urlsplit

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
ALLOWED_HOSTS = frozenset({"files.oaiusercontent.com"})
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


def _url(url: str) -> tuple[str, str]:
    if (not isinstance(url, str) or not 1 <= len(url) <= 16384
            or any(ord(c) < 33 or ord(c) >= 127 for c in url)
            or "\\" in url or "#" in url):
        raise ImportFailure("SOURCE_URL_NOT_ALLOWED")
    try:
        u = urlsplit(url)
        host = u.hostname or ""
        if (u.scheme != "https" or host not in ALLOWED_HOSTS
                or u.netloc.lower() not in (host, host+":443")
                or u.port not in (None, 443) or u.username is not None
                or not u.path.startswith("/") or u.path.startswith("//")):
            raise ImportFailure("SOURCE_URL_NOT_ALLOWED")
    except (ValueError, TypeError):
        raise ImportFailure("SOURCE_URL_NOT_ALLOWED") from None
    return host, u.path + ("?" + u.query if u.query else "")


def _public_ip(raw: str):
    try:
        addr = ipaddress.ip_address(raw)
        if isinstance(addr, ipaddress.IPv6Address) and addr.ipv4_mapped:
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


def open_response(url: str, offset: int, etag: str | None):
    host, target = _url(url)
    con = PinnedHTTPS(host, resolve_public(host))
    headers = {"Accept-Encoding": "identity", "Connection": "close"}
    if offset:
        headers.update({"Range": f"bytes={offset}-", "If-Range": etag or ""})
    try:
        con.request("GET", target, headers=headers)
        return con.getresponse(), con
    except BaseException:
        con.close()
        raise


def _filename(name: str) -> str:
    if (not isinstance(name, str) or name in ("", ".", "..")
            or name.startswith(".mc-import-") or name != name.strip()
            or any(c in name for c in ("/", "\\", ":"))
            or any(ord(c) < 32 or ord(c) == 127 for c in name)
            or len(name.encode("utf-8", errors="replace")) > 255):
        raise ImportFailure("INVALID_FILENAME")
    return name


def _descriptor(file: dict, filename: str, n: int, digest: str):
    if (not isinstance(file, dict) or set(file) - {"download_url", "file_id", "mime_type", "file_name"}
            or not isinstance(file.get("file_id"), str) or not 1 <= len(file["file_id"]) <= 512
            or any(ord(c) < 32 for c in file["file_id"])):
        raise ImportFailure("INVALID_PROVIDED_FILE")
    _url(file.get("download_url"))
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
    expected_bytes: int
    expected_sha256: str
    file_key: str
    dir_fd: int
    fd: int
    part: str
    state: str = "queued"
    received_bytes: int = 0
    verified_sha256: str | None = None
    error_code: str | None = None
    etag: str | None = None
    started: float = field(default_factory=time.monotonic)
    updated: float = field(default_factory=time.monotonic)
    ended: float | None = None

    def receipt(self):
        return {"transfer_id": self.transfer_id, "state": self.state,
                "filename": self.filename, "received_bytes": self.received_bytes,
                "expected_bytes": self.expected_bytes,
                "elapsed_seconds": round((self.ended or time.monotonic()) - self.started, 3),
                "verified_sha256": self.verified_sha256, "error_code": self.error_code,
                "resumable": self.state == "interrupted"}


class ImportManager:
    def __init__(self, root_provider, *, fetch=open_response, inline=False):
        self.root_provider = root_provider
        self.fetch = fetch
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
            file_key = _descriptor(file, filename, expected_bytes, expected_sha256)
            expected_sha256 = expected_sha256.lower()
            root = Path(self.root_provider())
            with self.lock:
                self._prune()
                if resume_id is not None:
                    j = self.jobs.get(resume_id) if isinstance(resume_id, str) and ID.fullmatch(resume_id) else None
                    if not j or not secrets.compare_digest(j.owner, owner):
                        raise ImportFailure("TRANSFER_NOT_FOUND")
                    if (j.state != "interrupted" or j.etag is None or j.root != root
                            or (j.filename,j.expected_bytes,j.expected_sha256,j.file_key) !=
                                (filename,expected_bytes,expected_sha256,file_key)):
                        raise ImportFailure("RESUME_MISMATCH")
                    if self._ours(j).st_size != j.received_bytes or _exists(j.dir_fd, j.filename):
                        raise ImportFailure("RESUME_MISMATCH")
                    self._change(j, state="queued", error_code=None, ended=None)
                else:
                    if (len(self.jobs) >= MAX_HISTORY or
                            sum(j.state in ("queued", "downloading", "verifying", "interrupted") for j in self.jobs.values()) >= MAX_ACTIVE):
                        raise ImportFailure("IMPORT_CAPACITY")
                    transfer_id = secrets.token_hex(32)
                    dfd = safe_download_dir(root)
                    part = ".mc-import-" + transfer_id + ".part"
                    try:
                        if _exists(dfd, filename):
                            raise ImportFailure("DESTINATION_EXISTS")
                        space=os.fstatvfs(dfd)
                        if space.f_bavail*space.f_frsize < expected_bytes + 64*1024**2:
                            raise ImportFailure("INSUFFICIENT_FREE_SPACE")
                        fd = os.open(part, os.O_CREAT | os.O_EXCL | os.O_RDWR | os.O_NOFOLLOW,
                                     0o600, dir_fd=dfd)
                    except BaseException:
                        os.close(dfd)
                        raise
                    j = Job(transfer_id, owner, root, filename, expected_bytes,
                            expected_sha256,file_key,dfd,fd,part)
                    self.jobs[transfer_id] = j
            # URL passes directly into worker args; NOT persisted in job/state/logs.
            if self.inline:
                self._run(j, file["download_url"])
            else:
                try:
                    threading.Thread(target=self._run, args=(j,file["download_url"]), daemon=True,
                                     name="attachment-import").start()
                except RuntimeError:
                    self._close(j, unlink=True)
                    self._change(j, state="failed", error_code="WORKER_START_FAILED", ended=time.monotonic())
            return self.status(owner,j.transfer_id)
        except ImportFailure as exc:
            return {"state":"failed", "error_code":exc.code}
        except Exception:
            return {"state":"failed", "error_code":"IMPORT_SETUP_FAILED"}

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
                self._change(j,etag=etag)
            encoding = resp.getheader("Content-Encoding")
            if encoding and encoding.lower() != "identity":
                raise ImportFailure("ENCODING_NOT_ALLOWED")
            length = resp.getheader("Content-Length")
            if length is not None and (not length.isascii() or not length.isdecimal()
                    or len(length) > 12 or int(length) != j.expected_bytes-offset):
                raise ImportFailure("SIZE_MISMATCH")
            while True:
                if time.monotonic() > deadline:
                    raise ImportFailure("TRANSFER_TIMEOUT",retryable=True)
                data = resp.read1(CHUNK_BYTES)
                if not data:
                    break
                if len(data)>CHUNK_BYTES or j.received_bytes+len(data)>j.expected_bytes:
                    raise ImportFailure("SIZE_MISMATCH")
                view=memoryview(data)
                while view:
                    wrote=os.write(j.fd,view)
                    if wrote<=0:
                        raise ImportFailure("STAGING_WRITE_FAILED")
                    view=view[wrote:]
                digest.update(data)
                self._change(j,received_bytes=j.received_bytes+len(data))
            if j.received_bytes != j.expected_bytes:
                raise ImportFailure("INCOMPLETE_TRANSFER",retryable=True)
            self._change(j,state="verifying")
            if digest.hexdigest() != j.expected_sha256:
                raise ImportFailure("SHA256_MISMATCH")
            # Defense: re-hash actual staged bytes, not just data received from the network.
            os.lseek(j.fd,0,os.SEEK_SET)
            check=hashlib.sha256(); size=0
            while True:
                data=os.read(j.fd,CHUNK_BYTES)
                if not data:break
                check.update(data);size+=len(data)
                if size>j.expected_bytes:raise ImportFailure("STAGING_CHANGED")
            if size!=j.expected_bytes or check.hexdigest()!=j.expected_sha256:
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
            self._change(j,state="completed",verified_sha256=check.hexdigest(),ended=time.monotonic())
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
        if retryable and j.etag and 0<j.received_bytes<j.expected_bytes:
            try:
                recover=self._ours(j).st_size==j.received_bytes
                if recover:os.fsync(j.fd)
            except (OSError,ImportFailure):recover=False
        if not recover:self._close(j,unlink=True)
        self._change(j,state="interrupted" if recover else "failed",error_code=code,ended=time.monotonic())


def register(mcp, *, remote: bool):
    from .workspace_config import workspace_root
    from .account_profile import authenticated_profile
    manager = ImportManager(workspace_root)

    def principal():
        # Remote callers must prove approved GitHub subject; local stdio is owner UID.
        if remote:
            return "github:" + authenticated_profile()["id"]
        return "local:" + str(os.getuid())

    @mcp.tool(meta={"openai/fileParams":["file"]}, annotations={
        "readOnlyHint":False,"destructiveHint":False,"idempotentHint":False,"openWorldHint":True})
    def fs_import_attachment(file: OpenAIFile, filename: str,
            expected_bytes: Annotated[int,Field(strict=True,ge=0,le=MAX_BYTES)],
            expected_sha256: str, resume_id: str | None = None) -> dict:
        """Import a host-provided attachment over HTTPS to workspace/downloads without overwrite.
        Pass a host-supported local file path; the host must supply its temporary file descriptor.
        Supply size and SHA256. Poll fs_import_status; use a fresh descriptor and resume_id only if interrupted/resumable.
        Never paste a signed URL into audit context or chat. Unsupported host/URL is refused."""
        return manager.start(principal(),file,filename,expected_bytes,expected_sha256,resume_id)

    @mcp.tool(annotations={"readOnlyHint":True,"destructiveHint":False,"idempotentHint":True,"openWorldHint":False})
    def fs_import_status(transfer_id: str) -> dict:
        """Read your own attachment import progress by the returned transfer_id. No listing or data payload."""
        return manager.status(principal(),transfer_id)
