"""HTTP fetch route for one-time file links (SPEC-MACCONTROL-DOT-02, phase 03).

``GET {prefix}/files/{token}`` is registered as a sibling Route BEFORE the
FastMCP Mount in ``create_remote_app`` (spec §8 invariant: Mount would
otherwise capture /files/*). Capability model: the token in the URL is the
authorization; no Bearer token is required.

Handler order (REQ-002): token format -> atomic lookup+consume (before any
bytes) -> expired 410 / unknown-used 404 -> stream-slot limit 429 ->
fetch-time revalidation (realpath + denylist, 403 + deny event on failure)
-> re-stat (Content-Length = fetch-time size) -> streamed body.
"""
from __future__ import annotations

import re

from starlette.responses import Response, StreamingResponse
from starlette.routing import Route

from . import file_link
from .file_link import FileLinkError, TOKEN_BYTES

# secrets.token_urlsafe(TOKEN_BYTES) yields ceil(bits/6) URL-safe characters.
_TOKEN_LEN = -(-TOKEN_BYTES * 8 // 6)
_TOKEN_RE = re.compile(rf"[A-Za-z0-9_-]{{{_TOKEN_LEN}}}")
_STREAM_CHUNK = 1 << 20  # 1 MiB, streamed without buffering the whole file


def create_file_link_route(public_path: str) -> Route:
    """``public_path`` includes the {token} placeholder (mounted prefix)."""
    return Route(public_path, fetch_file_link, methods=["GET"],
                 name="file_link_fetch")


async def fetch_file_link(request):
    token = request.path_params["token"]
    service = file_link._get_service()
    if not _TOKEN_RE.fullmatch(token):
        # Malformed token: 404, existence never revealed (REQ-011).
        service.auditor.record("unknown_token", token_prefix8=token[:8],
                                outcome="404")
        return Response(status_code=404)
    status, record = service.consume(token)
    if status == "expired":
        return Response(status_code=410)  # audited as "expired" by the service
    if status != "ok":
        return Response(status_code=404)  # unknown/used/purged; already audited
    binding_id = record["binding_id"]
    if not service.limiter.acquire(binding_id):
        service.auditor.record("limit", binding_id=binding_id,
                                token_prefix8=token[:8], outcome="429")
        return Response(status_code=429)
    try:
        resolved = service.policy.validate(record["path"])
    except FileLinkError as exc:
        # Fetch-time denial (deleted, denylist, symlink swap, ...): 403 + deny.
        service.limiter.release(binding_id)
        service.auditor.record("deny", binding_id=binding_id,
                                token_prefix8=token[:8], path=record["path"],
                                realpath=record.get("realpath"),
                                outcome=exc.code)
        return Response(status_code=403)
    # Re-stat: Content-Length reflects the fetch-time size, not issue-time.
    size_bytes = resolved.stat().st_size
    return _stream(service, record, resolved, token, size_bytes)


def _stream(service, record, resolved, token: str, size_bytes: int):
    binding_id = record["binding_id"]
    prefix = token[:8]
    completed = False

    def body():
        nonlocal completed
        try:
            with resolved.open("rb") as stream:
                # fetch_ok = the stream successfully opened (REQ-004). An
                # open() failure yields fetch_fail only, never fetch_ok.
                service.auditor.record("fetch_ok", binding_id=binding_id,
                                        token_prefix8=prefix,
                                        sha256=record.get("sha256"),
                                        outcome="200")
                while True:
                    chunk = stream.read(_STREAM_CHUNK)
                    if not chunk:
                        break
                    yield chunk
            completed = True
        finally:
            if not completed:
                # Abnormal close (client disconnect/read error): fetch_fail.
                service.auditor.record("fetch_fail", binding_id=binding_id,
                                        token_prefix8=prefix,
                                        outcome="stream_error")
            service.limiter.release(binding_id)

    return StreamingResponse(body(), media_type="application/octet-stream",
                              headers={"Content-Length": str(size_bytes)})