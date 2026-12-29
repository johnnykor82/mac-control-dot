"""Tool-level tests for file_link registration (SPEC-MACCONTROL-DOT-02, phase 02).

Covers: registration surfaces (schema, audit_context keyword-only, policy
annotations), the handler-level stdio gate (no auth -> clear tool error, no
link), AC-001 issue result fields, with_sha=false, and max_file_bytes
enforcement with the deny audit event.
"""
import asyncio
import hashlib
import json
import tempfile
import unittest
from datetime import datetime, timezone
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from fastmcp import FastMCP

from mac_control import file_link
from mac_control.file_link import FileLinkService
from mac_control.mandatory_audit_context import install_registration
from mac_control.tool_annotation_policy import TOOL_ANNOTATIONS, annotations_for

CTX = {"task_id": "DOT-TOOL-TEST",
       "action": "Issue a one-time file link on a fixture file",
       "authorization_basis": "Owner authorized isolated development tests"}
FAKE_TOKEN = SimpleNamespace(claims={"local_grant": "g" * 32}, client_id=None)
PUBLIC_URL = "https://files.example.test"


def make_server():
    server = FastMCP("fixture")
    install_registration(server, enforce_policy=True)
    file_link.register(server)
    return server


def call(server, arguments):
    return asyncio.run(server.call_tool("file_link", dict(arguments, audit_context=CTX)))


class RegistrationSurfaceTests(unittest.TestCase):
    def test_annotations_and_annotations_for(self):
        self.assertEqual(dict(TOOL_ANNOTATIONS["file_link"]),
                         {"readOnlyHint": False, "destructiveHint": False,
                          "idempotentHint": False, "openWorldHint": True})
        self.assertEqual(annotations_for("file_link")["readOnlyHint"], False)

    def test_schema_requires_path_and_audit_context(self):
        server = make_server()
        tools = {t.name: t for t in asyncio.run(server.list_tools(run_middleware=False))}
        self.assertIn("file_link", tools)
        parameters = tools["file_link"].parameters
        self.assertIn("path", parameters["required"])
        self.assertIn("audit_context", parameters["required"])
        self.assertIn("audit_context", parameters["properties"])
        self.assertEqual(sorted(parameters["properties"]),
                         ["audit_context", "path", "ttl_s", "with_sha"])


class StdioGateTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        root = Path(self.tmp.name).resolve()
        self.data = root / "data"
        self.data.mkdir()
        (root / "workspace").mkdir()
        (root / "home").mkdir()
        self.fixture = root / "fixture.bin"
        self.fixture.write_bytes(b"gate fixture")
        self.service = FileLinkService(data_root=self.data,
                                       workspace_root=root / "workspace",
                                       home=root / "home")
        self.server = make_server()

    def test_call_without_auth_is_refused_and_no_link_issued(self):
        with patch.object(file_link, "_service", self.service):
            with self.assertRaisesRegex(Exception, "authenticated remote session"):
                call(self.server, {"path": str(self.fixture)})
        self.assertEqual(self.service.store._records, {})
        self.assertFalse((self.data / "audit" / "file-link.jsonl").exists())

    def test_token_without_binding_identity_is_refused(self):
        bare = SimpleNamespace(claims={}, client_id=None)
        with patch.object(file_link, "get_access_token", return_value=bare), \
             patch.object(file_link, "_service", self.service):
            with self.assertRaisesRegex(Exception, "binding identity"):
                call(self.server, {"path": str(self.fixture)})
        self.assertEqual(self.service.store._records, {})


class IssueResultTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        root = Path(self.tmp.name).resolve()
        self.data = root / "data"
        self.data.mkdir()
        (root / "workspace").mkdir()
        (root / "home").mkdir()
        self.payload = b"hello world"
        self.fixture = root / "fixture.bin"
        self.fixture.write_bytes(self.payload)
        self.service = FileLinkService(data_root=self.data,
                                       workspace_root=root / "workspace",
                                       home=root / "home")
        self.server = make_server()

    def issue(self, **arguments):
        with patch.object(file_link, "get_access_token", return_value=FAKE_TOKEN), \
             patch.object(file_link, "load_config",
                          return_value={"public_url": PUBLIC_URL + "/"}), \
             patch.object(file_link, "_service", self.service):
            result = call(self.server, arguments)
        self.assertFalse(result.is_error)
        return json.loads(result.content[0].text)

    def test_ac001_issue_returns_url_expires_size_sha_prefix(self):
        data = self.issue(path=str(self.fixture), ttl_s=300)
        token = data["url"].removeprefix(PUBLIC_URL + "/files/")
        self.assertTrue(token)
        self.assertEqual(data["token_prefix8"], token[:8])
        self.assertEqual(data["size_bytes"], len(self.payload))
        self.assertEqual(data["sha256"], hashlib.sha256(self.payload).hexdigest())
        expires = datetime.fromisoformat(data["expires_at"])
        self.assertIsNotNone(expires.tzinfo)
        status, record = self.service.consume(token)
        self.assertEqual(status, "ok")
        self.assertEqual(record["binding_id"], "g" * 32)

    def test_with_sha_false_returns_null_hash(self):
        data = self.issue(path=str(self.fixture), with_sha=False)
        self.assertIsNone(data["sha256"])
        self.assertEqual(data["size_bytes"], len(self.payload))

    def test_default_ttl_is_used_when_omitted(self):
        before = datetime.now(timezone.utc)
        data = self.issue(path=str(self.fixture))
        expires = datetime.fromisoformat(data["expires_at"])
        delta = (expires - before).total_seconds()
        self.assertGreaterEqual(delta, file_link.DEFAULT_TTL_S - 30)
        self.assertLessEqual(delta, file_link.DEFAULT_TTL_S + 30)


class MaxFileBytesTests(unittest.TestCase):
    def test_oversize_file_is_denied_with_audit_event(self):
        with tempfile.TemporaryDirectory() as name:
            root = Path(name).resolve()
            data = root / "data"
            data.mkdir()
            (root / "workspace").mkdir()
            (root / "home").mkdir()
            (data / "file-link.json").write_text(json.dumps({"max_file_bytes": 4}))
            fixture = root / "big.bin"
            fixture.write_bytes(b"too much data")
            service = FileLinkService(data_root=data,
                                      workspace_root=root / "workspace",
                                      home=root / "home")
            server = make_server()
            with patch.object(file_link, "get_access_token", return_value=FAKE_TOKEN), \
                 patch.object(file_link, "load_config",
                              return_value={"public_url": PUBLIC_URL}), \
                 patch.object(file_link, "_service", service):
                with self.assertRaisesRegex(Exception, "max_file_bytes"):
                    call(server, {"path": str(fixture)})
            self.assertEqual(service.store._records, {})
            events = [json.loads(line) for line in
                      (data / "audit" / "file-link.jsonl").read_text().splitlines()]
            self.assertEqual([e["event"] for e in events], ["deny"])
            self.assertEqual(events[0]["outcome"], "file_too_large")
            self.assertNotIn("token", "".join(
                str(e.get("token_prefix8", "")) for e in events))


if __name__ == "__main__":
    unittest.main()