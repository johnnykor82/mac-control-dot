"""Integration tests for GET {prefix}/files/{token} (SPEC-MACCONTROL-DOT-02, phase 03).

Full cycle through create_remote_app + TestClient: 200 with identical bytes,
Content-Length = fetch-time size, sha256 match on an unchanged file (AC-002);
reuse -> 404, expired-within-grace -> 410 (AC-003); parallel single-use
consume; third stream -> 429 + limit (AC-004); fetch after deletion and
denylist path -> 403 + deny (never 410, REQ-005); stream-open failure ->
fetch_fail without fetch_ok; client disconnect mid-stream -> fetch_fail;
AC-005 token-leak scan over the whole test data root.
"""
import asyncio
import hashlib
import json
import tempfile
import threading
import time
import unittest
from pathlib import Path
from unittest.mock import patch

from fastmcp import FastMCP
from starlette.testclient import TestClient

from mac_control import file_link, file_link_route
from mac_control.file_link import FileLinkService
from mac_control.remote_mount import create_remote_app

ORIGIN = "https://mac-control.example.test/maccontrol-dot"
PREFIX = "/maccontrol-dot"
PAYLOAD = b"one-time link fixture\x00\xff binary" * 64


def make_layout(root: Path):
    data = root / "install" / "data"
    workspace = root / "workspace"
    home = root / "home"
    for folder in (data, workspace, home):
        folder.mkdir(parents=True)
    return data, workspace, home


class FileLinkRouteTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name).resolve()
        self.data, self.workspace, self.home = make_layout(self.root)
        docs = self.workspace / "docs"
        docs.mkdir()
        self.file = docs / "report.bin"
        self.file.write_bytes(PAYLOAD)
        self.service = FileLinkService(data_root=self.data,
                                       workspace_root=self.workspace,
                                       home=self.home)
        self.app = create_remote_app(FastMCP("test"), ORIGIN)
        self._patch = patch.object(file_link, "_service", self.service)
        self._patch.start()
        self.addCleanup(self._patch.stop)

    def client(self):
        return TestClient(self.app, base_url="https://mac-control.example.test")

    def url(self, token):
        return f"{PREFIX}/files/{token}"

    def issue(self, path=None, binding_id="b1", **kwargs):
        return self.service.issue(str(path or self.file),
                                  binding_id=binding_id, **kwargs)

    def audit_lines(self):
        output = self.data / "audit" / "file-link.jsonl"
        if not output.exists():
            return []
        return [json.loads(line) for line in
                output.read_text(encoding="utf-8").splitlines()]

    def test_fetch_200_bytes_content_length_and_sha256(self):
        issued = self.issue()
        with self.client() as c:
            response = c.get(self.url(issued["token"]))  # no Bearer header
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.content, PAYLOAD)
        # Content-Length = fetch-time size; sha256 matches on unchanged file.
        self.assertEqual(int(response.headers["content-length"]), len(PAYLOAD))
        self.assertEqual(hashlib.sha256(response.content).hexdigest(),
                         issued["sha256"])
        events = [line["event"] for line in self.audit_lines()]
        self.assertIn("fetch_ok", events)

    def test_reuse_returns_404(self):
        issued = self.issue()
        with self.client() as c:
            self.assertEqual(c.get(self.url(issued["token"])).status_code, 200)
            self.assertEqual(c.get(self.url(issued["token"])).status_code, 404)

    def test_unknown_and_malformed_tokens_return_404(self):
        with self.client() as c:
            self.assertEqual(c.get(self.url("a" * 22)).status_code, 404)
            self.assertEqual(c.get(self.url("short")).status_code, 404)
            self.assertEqual(c.get(self.url("not a token!")).status_code, 404)

    def test_expired_within_grace_returns_410(self):
        issued = self.issue()
        # Direct store control: expiry 100 s ago, still inside grace (300 s).
        record = self.service.store._records[issued["token"]]
        record["expires_at"] = time.time() - 100
        with self.client() as c:
            self.assertEqual(c.get(self.url(issued["token"])).status_code, 410)
        events = {line["event"]: line for line in self.audit_lines()}
        self.assertEqual(events["expired"]["outcome"], "410")

    def test_parallel_fetch_single_winner(self):
        issued = self.issue()
        barrier = threading.Barrier(2)
        results = []

        def worker():
            with self.client() as c:
                barrier.wait()
                results.append(c.get(self.url(issued["token"])).status_code)

        threads = [threading.Thread(target=worker) for _ in range(2)]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join()
        # Atomic consume before any bytes: exactly one 200, the other 404.
        self.assertEqual(sorted(results), [200, 404])

    def test_third_concurrent_stream_returns_429_with_limit_event(self):
        # Two streams already active for binding b1 (REQ-007).
        self.assertTrue(self.service.limiter.acquire("b1"))
        self.assertTrue(self.service.limiter.acquire("b1"))
        issued = self.issue()
        with self.client() as c:
            response = c.get(self.url(issued["token"]))
        self.assertEqual(response.status_code, 429)
        limit = next(line for line in self.audit_lines()
                     if line["event"] == "limit")
        self.assertEqual(limit["outcome"], "429")
        self.assertEqual(limit["binding_id"], "b1")
        # After the active streams end, the binding serves again.
        self.service.limiter.release("b1")
        self.service.limiter.release("b1")
        issued = self.issue()
        with self.client() as c:
            self.assertEqual(c.get(self.url(issued["token"])).status_code, 200)

    def test_fetch_after_deletion_returns_403_and_deny_not_410(self):
        issued = self.issue()
        self.file.unlink()
        with self.client() as c:
            response = c.get(self.url(issued["token"]))
        # REQ-005: a fetch-time validation failure is 403 + deny, never 410.
        self.assertEqual(response.status_code, 403)
        deny = next(line for line in self.audit_lines()
                    if line["event"] == "deny")
        self.assertEqual(deny["outcome"], "path_missing")
        self.assertEqual(deny["binding_id"], "b1")

    def test_denied_path_on_fetch_returns_403_and_deny(self):
        alias = self.workspace / "docs" / "alias.bin"
        alias.write_bytes(b"initial")
        issued = self.issue(path=alias)
        # Symlink swap after issue: fetch-time revalidation hits the denylist.
        ssh = self.home / ".ssh"
        ssh.mkdir()
        (ssh / "id_rsa").write_text("secret")
        alias.unlink()
        alias.symlink_to(ssh / "id_rsa")
        with self.client() as c:
            response = c.get(self.url(issued["token"]))
        self.assertEqual(response.status_code, 403)
        deny = next(line for line in self.audit_lines()
                    if line["event"] == "deny")
        self.assertEqual(deny["outcome"], "denied_path")

    def test_content_length_is_fetch_time_size_after_mutation(self):
        issued = self.issue()  # issue-time snapshot of PAYLOAD
        appended = PAYLOAD + b"-appended-after-issue"
        self.file.write_bytes(appended)
        with self.client() as c:
            response = c.get(self.url(issued["token"]))
        self.assertEqual(response.status_code, 200)
        # Re-stat: Content-Length is the fetch-time size, not the issue-time one.
        self.assertEqual(int(response.headers["content-length"]), len(appended))
        self.assertEqual(response.content, appended)

    def test_full_token_never_leaks_into_test_data_root(self):
        issued = self.issue()
        self.file.unlink()
        with self.client() as c:
            c.get(self.url(issued["token"]))          # 403 path (deny event)
        self.file.write_bytes(PAYLOAD)                # restore for further issues
        issued = self.issue()
        with self.client() as c:
            c.get(self.url(issued["token"]))          # 200 (fetch_ok event)
        issued = self.issue()
        self.service.store._records[issued["token"]]["expires_at"] = time.time() - 100
        with self.client() as c:
            c.get(self.url(issued["token"]))          # 410 (expired event)
            c.get(self.url("a" * 22))                 # 404 (unknown event)
        token = issued["token"]
        # AC-005: scan every file under the test data root (logs, audit,
        # file-link.jsonl included): the full token must not appear.
        offenders = [path for path in self.data.rglob("*") if path.is_file()
                     and token.encode() in path.read_bytes()]
        self.assertEqual(offenders, [])
        self.assertTrue((self.data / "audit" / "file-link.jsonl").exists())

    def test_open_failure_emits_fetch_fail_without_fetch_ok(self):
        # fetch_ok is recorded only after the stream opens: an open() failure
        # must yield fetch_fail alone (token already consumed, never 200 bytes).
        issued = self.issue()
        status, record = self.service.store.consume(issued["token"])
        self.assertEqual(status, "ok")
        self.file.chmod(0o000)
        try:
            resolved = self.service.policy.validate(record["path"])
            response = file_link_route._stream(self.service, record, resolved,
                                               issued["token"],
                                               record["size_bytes"])

            async def drive():
                await response.body_iterator.__anext__()

            with self.assertRaises(OSError):
                asyncio.run(drive())
        finally:
            self.file.chmod(0o644)
        events = [line["event"] for line in self.audit_lines()]
        self.assertNotIn("fetch_ok", events)
        fail = next(line for line in self.audit_lines()
                    if line["event"] == "fetch_fail")
        self.assertEqual(fail["outcome"], "stream_error")
        self.assertEqual(fail["binding_id"], "b1")

    def test_stream_closed_mid_stream_emits_fetch_fail(self):
        # Client disconnect (GeneratorExit) before the stream ends ->
        # fetch_fail, and the stream slot is released.
        issued = self.issue()
        status, record = self.service.store.consume(issued["token"])
        self.assertEqual(status, "ok")
        self.assertTrue(self.service.limiter.acquire("b1"))  # handler acquires
        resolved = self.service.policy.validate(record["path"])
        response = file_link_route._stream(self.service, record, resolved,
                                           issued["token"],
                                           record["size_bytes"])

        async def drive():
            first = await response.body_iterator.__anext__()
            await response.body_iterator.aclose()  # client disconnect
            return first

        # StreamingResponse wraps the sync generator for threadpool delivery;
        # aclose() closes it, running the generator's finally (fetch_fail).
        self.assertEqual(asyncio.run(drive()), PAYLOAD)  # first chunk: fetch_ok
        lines = self.audit_lines()
        self.assertIn("fetch_ok", [line["event"] for line in lines])
        fail = next(line for line in lines if line["event"] == "fetch_fail")
        self.assertEqual(fail["outcome"], "stream_error")
        self.assertEqual(fail["binding_id"], "b1")
        # Abnormal close released the slot: two acquires must succeed again.
        self.assertTrue(self.service.limiter.acquire("b1"))
        self.assertTrue(self.service.limiter.acquire("b1"))


if __name__ == "__main__":
    unittest.main()