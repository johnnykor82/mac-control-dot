"""FR-025.2 ChatGPT stable account profile: no fallbacks or client-chosen IDs.

OpenAI profile contract (developers.openai.com/plugins/build/auth): the
profile tool accepts an empty argument object. Every other runtime tool
still requires audit_context — the exemption is exactly one tool.
"""
import asyncio
import hashlib
import json
import os
from pathlib import Path
from types import SimpleNamespace
import tempfile
import unittest
from unittest.mock import patch

from jsonschema import Draft202012Validator
from scripts.dev_mcp_server import make_server
from mac_control import account_profile


class AuthenticatedProfileTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.remote = make_server(include_mutations=True, auth=object())
        cls.anonymous = make_server(include_mutations=True)

    def test_declared_remote_only_profile_tool(self):
        remote = {t.name: t for t in asyncio.run(self.remote.list_tools())}
        local = {t.name for t in asyncio.run(self.anonymous.list_tools())}
        self.assertNotIn("get_profile", local)
        self.assertIn("get_profile", remote)
        tool = remote["get_profile"]
        # Empty argument object per the OpenAI profile contract; no
        # audit_context and no caller-supplied fields are accepted.
        self.assertEqual(tool.parameters["properties"], {})
        self.assertEqual(tool.parameters.get("required", []), [])
        self.assertFalse(tool.parameters.get("additionalProperties", True))
        self.assertEqual(tool.meta["openai/profile"], True)
        self.assertTrue(tool.annotations.read_only_hint)
        self.assertFalse(tool.annotations.destructive_hint)
        self.assertFalse(tool.annotations.open_world_hint)
        self.assertEqual(tool.output_schema["required"], ["id"])
        self.assertIs(tool.output_schema["additionalProperties"], False)
        Draft202012Validator.check_schema(tool.output_schema)
        Draft202012Validator.check_schema(tool.parameters)

    def test_empty_arguments_call_returns_verified_profile(self):
        for token_id,client in (("token1", "first"), ("token2", "reconnect"),
                                ("token3", "refreshed")):
            with self.subTest(client=client), patch.object(
                account_profile, "get_access_token",
                return_value=SimpleNamespace(subject="12345678", client_id=client, token=token_id)
            ), patch.object(
                account_profile, "load_config",
                return_value={"github_allowed_ids": ["12345678", "87654321"]}
            ):
                result = asyncio.run(self.remote.call_tool("get_profile", {}))
                self.assertEqual(result.structured_content["id"], "12345678")
                self.assertEqual(set(result.structured_content), {"id"})
                self.assertFalse(result.is_error)

    def test_two_allowed_subjects_have_different_profiles(self):
        for who in ("12345678", "87654321"):
            with patch.object(
                account_profile, "get_access_token",
                return_value=SimpleNamespace(subject=who)
            ), patch.object(
                account_profile, "load_config",
                return_value={"github_allowed_ids": ["12345678", "87654321"]}
            ):
                result = asyncio.run(self.remote.call_tool("get_profile", {}))
                self.assertEqual(result.structured_content["id"], who)

    def test_unauthorized_profiles_fail_closed(self):
        for token in (None, SimpleNamespace(subject=None),
                      SimpleNamespace(subject="name@email.invalid"),
                      SimpleNamespace(subject="99999999")):
            with self.subTest(token=str(getattr(token, "subject", None))), patch.object(
                account_profile, "get_access_token", return_value=token
            ), patch.object(
                account_profile, "load_config",
                return_value={"github_allowed_ids": ["12345678"]}
            ):
                with self.assertRaises(PermissionError):
                    account_profile.authenticated_profile()

    def test_caller_cannot_suggest_identity(self):
        schema = asyncio.run(self.remote.list_tools())
        schema = next(t.parameters for t in schema if t.name == "get_profile")
        errors = list(Draft202012Validator(schema).iter_errors({"user_id": "12345678"}))
        self.assertTrue(any(e.validator == "additionalProperties" for e in errors))
        with self.assertRaises(Exception):
            asyncio.run(self.remote.call_tool("get_profile", {"user_id": "12345678"}))

    def test_no_audit_context_backdoor_for_other_tools(self):
        # The exemption is exactly the profile tool: every other runtime tool
        # still rejects a call that omits the mandatory audit_context.
        for name in ("system_info", "chat_marker_issue", "fs_write"):
            with self.subTest(tool=name), self.assertRaises(Exception) as caught:
                asyncio.run(self.remote.call_tool(name, {}))
            self.assertIn("audit_context", str(caught.exception))

    def test_profile_verification_event_is_server_side_jsonl(self):
        with tempfile.TemporaryDirectory() as tmp:
            env = {"MAC_CONTROL_DATA_ROOT": tmp}
            with patch.dict(os.environ, env), patch.object(
                account_profile, "get_access_token",
                return_value=SimpleNamespace(subject="12345678")
            ), patch.object(
                account_profile, "load_config",
                return_value={"github_allowed_ids": ["12345678"]}
            ):
                self.assertEqual(account_profile.authenticated_profile(),
                                 {"id": "12345678"})
            with patch.dict(os.environ, env), patch.object(
                account_profile, "get_access_token",
                return_value=SimpleNamespace(subject="99999999")
            ), patch.object(
                account_profile, "load_config",
                return_value={"github_allowed_ids": ["12345678"]}
            ):
                with self.assertRaises(PermissionError):
                    account_profile.authenticated_profile()
            log = Path(tmp) / "logs" / "audit.jsonl"
            raw = log.read_text()
            events = [json.loads(line) for line in raw.splitlines()
                      if json.loads(line).get("event") == "profile_verification"]
            self.assertEqual([e["status"] for e in events], ["verified", "denied"])
            self.assertTrue(all(e["provider"] == "github" for e in events))
            self.assertEqual(
                events[0]["subject_hash"],
                hashlib.sha256(b"12345678").hexdigest()[:16])
            self.assertIs(events[0]["resource_match"], None)
            self.assertNotIn("12345678", raw)  # full subject never persisted
            self.assertTrue(all("audit_context" not in e for e in events))
            self.assertTrue(all("time_utc" in e for e in events))
            self.assertEqual(log.stat().st_mode & 0o077, 0)

    def test_verification_event_requires_explicit_data_root(self):
        # Without an owner-configured audit data root nothing is written.
        created = []
        with patch.dict(os.environ, {"MAC_CONTROL_DATA_ROOT": ""}), patch(
            "mac_control.audit_middleware._ensure_audit_logger",
            side_effect=lambda directory: created.append(directory)
        ), patch.object(
            account_profile, "get_access_token",
            return_value=SimpleNamespace(subject="12345678")
        ), patch.object(
            account_profile, "load_config",
            return_value={"github_allowed_ids": ["12345678"]}
        ):
            self.assertEqual(account_profile.authenticated_profile(),
                             {"id": "12345678"})
        self.assertEqual(created, [])


if __name__ == "__main__":
    unittest.main()