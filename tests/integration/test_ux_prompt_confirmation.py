"""Owner UX decisions (2026-12-26): safety prompts are case-insensitive,
Enter (empty input) confirms them, and the guided local OAuth step unlocks
the login keychain before the helper runs. Everything is mocked: no real
`security` command, installer run or network access happens here."""
from __future__ import annotations

import io
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest
from unittest.mock import patch

from scripts import (maccontrol_manager, setup_cli_commands, setup_github_oauth,
                     setup_local_oauth, setup_network)

from tests.integration.test_local_oauth_setup import SyntheticKeychain

ORIGIN = "https://local-oauth.example.test"
CLI = "/Applications/Tailscale.app/Contents/MacOS/Tailscale"
GRANT_ID = "a" * 32


def _owned_root(temp):
    root = Path(getattr(temp, "name", temp)).resolve()
    (root / ".mac-control-dot-installer-owned").write_text("synthetic")
    (root / "data").mkdir(mode=0o700)
    return root


class SafetyWordTests(unittest.TestCase):
    """Case-insensitive matching and Enter-confirms for the 8 prompts."""

    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)

    def test_local_prompt_accepts_any_case_and_enter(self):
        for answer in ("LOCAL", "local", "Local", ""):
            with self.subTest(answer=answer), tempfile.TemporaryDirectory() as temp:
                root = _owned_root(temp)
                SyntheticKeychain.keys.clear()
                SyntheticKeychain.failed = False
                def fake_build(stage):
                    stage.write_bytes(b"synthetic executable")
                    stage.chmod(0o700)
                with patch.object(setup_local_oauth, "_compile_helper", side_effect=fake_build), \
                     patch.object(setup_local_oauth, "NativeKeychain", SyntheticKeychain), \
                     patch.object(setup_local_oauth, "_unlock_login_keychain"), \
                     patch("sys.stdout", new_callable=io.StringIO):
                    result = setup_local_oauth.configure(root, ORIGIN,
                                                         interactive=True, input_fn=lambda _: answer)
                self.assertEqual(result["provider"], "local")

    def test_local_prompt_other_words_still_abort(self):
        root = _owned_root(self.temp)
        with patch.object(setup_local_oauth, "_compile_helper") as build, \
             patch.object(setup_local_oauth, "_unlock_login_keychain"):
            with self.assertRaises(RuntimeError):
                setup_local_oauth.configure(root, ORIGIN, interactive=True, input_fn=lambda _: "no")
        build.assert_not_called()
        self.assertFalse((root / "data/remote_auth.json").exists())

    def test_github_yes_prompt_accepts_any_case_and_enter(self):
        for answer in ("YES", "yes", ""):
            with self.subTest(answer=answer), tempfile.TemporaryDirectory() as temp:
                root = _owned_root(temp)
                answers = iter([answer, "Ov23abc00000test"])
                with patch.object(setup_github_oauth, "github_account",
                                  return_value=("fakeowner", "12500001", "authenticated_github_cli")), \
                     patch("sys.stdout", new_callable=io.StringIO):
                    result = setup_github_oauth.configure(root, "https://mac.example.test", None,
                                                          input_fn=lambda _: next(answers),
                                                          secret_fn=lambda _: "test-" + "F" * 50)
                self.assertEqual(result["status"], "configured")

    def test_github_yes_prompt_other_words_still_abort(self):
        root = _owned_root(self.temp)
        with patch.object(setup_github_oauth, "github_account",
                          return_value=("fakeowner", "12500001", "authenticated_github_cli")), \
             patch("sys.stdout", new_callable=io.StringIO):
            with self.assertRaises(RuntimeError):
                setup_github_oauth.configure(root, "https://mac.example.test", None,
                                             input_fn=lambda _: "nope",
                                             secret_fn=lambda _: "test-" + "F" * 50)
        self.assertFalse((root / "data/remote_auth.json").exists())

    def _fake_pair_store(self):
        class FakeStore:
            def __init__(self):
                self.approved = None
                self.revoked = None
            def approve(self, selector, confirm):
                record = {"display": selector, "redirect": "https://example.test/cb",
                          "resource": "https://example.test/mcp", "client": "chatgpt",
                          "scope": "mcp", "until": "2026-01-01T00:00:00Z"}
                self.approved = confirm(record, {"proof": "synthetic"})
                return self.approved
            def owner_revoke(self, which, approve_fn):
                self.revoked = which
                approve_fn({"revoke": which})
                return 1
        return FakeStore()

    def test_approve_prompt_accepts_any_case_and_enter(self):
        from types import SimpleNamespace
        for answer in ("APPROVE", "approve", ""):
            with self.subTest(answer=answer):
                store = self._fake_pair_store()
                key = SimpleNamespace(approve=lambda payload: "synthetic-signature")
                with patch.object(setup_local_oauth, "open_local",
                                  return_value=({"client_registration": "dcr"}, key, store)), \
                     patch("sys.stdout", new_callable=io.StringIO):
                    result = setup_local_oauth.cli(self.temp.name, "pair", "1234567890",
                                                   interactive=True, input_fn=lambda _: answer)
                self.assertEqual(result["status"], "approved")
                self.assertIsNotNone(store.approved)

    def test_revoke_reset_prompts_accept_case_and_enter(self):
        from types import SimpleNamespace
        cases = (("revoke", GRANT_ID, "REVOKE", GRANT_ID), ("reset", None, "RESET", "all"))
        for action, selector, word, which in cases:
            for answer in (word, word.lower(), ""):
                with self.subTest(action=action, answer=answer):
                    store = self._fake_pair_store()
                    key = SimpleNamespace(approve=lambda payload: "synthetic-signature")
                    with patch.object(setup_local_oauth, "open_local",
                                      return_value=({"client_registration": "dcr"}, key, store)), \
                         patch("sys.stdout", new_callable=io.StringIO):
                        result = setup_local_oauth.cli(self.temp.name, action, selector,
                                                       interactive=True, input_fn=lambda _: answer)
                    self.assertEqual(result["status"], "revoked")
                    self.assertEqual(store.revoked, which)

    def test_disabled_prompt_accepts_any_case_and_enter(self):
        for answer in ("DISABLED", "disabled", ""):
            with self.subTest(answer=answer), tempfile.TemporaryDirectory() as temp:
                root = _owned_root(temp)
                (root / "data/remote_auth.json").touch()
                with patch.object(setup_network, "check_oauth", return_value={
                        "public_url": "https://control.example.com"}), \
                     patch.object(setup_network.sys.stdin, "isatty", return_value=True), \
                     patch.object(setup_network, "run", side_effect=AssertionError("No mutation")), \
                     patch("sys.stdout", new_callable=io.StringIO):
                    report = setup_network.assert_public_route_safe_for_uninstall(
                        root, known_remote_service=True, input_fn=lambda _: answer)
                self.assertEqual(report["status"], "owner_confirmed_proxy_disabled")

    def test_disabled_prompt_other_words_still_abort(self):
        root = _owned_root(self.temp)
        (root / "data/remote_auth.json").touch()
        with patch.object(setup_network, "check_oauth", return_value={
                "public_url": "https://control.example.com"}), \
             patch.object(setup_network.sys.stdin, "isatty", return_value=True), \
             patch("sys.stdout", new_callable=io.StringIO):
            with self.assertRaises(RuntimeError):
                setup_network.assert_public_route_safe_for_uninstall(
                    root, known_remote_service=True, input_fn=lambda _: "no")

    def test_publish_prompt_accepts_any_case_and_enter(self):
        class Success:
            returncode = 0
            stdout = "No serve config"
        for answer in ("PUBLISH", "publish", "Publish", ""):
            with self.subTest(answer=answer):
                with patch.object(setup_network, "tailscale_cli", return_value=CLI), \
                     patch.object(setup_network, "tailscale_state", return_value={
                         "installed": True, "logged_in": True,
                         "device_dns_name": "laptop.example.ts.net", "cli_path": CLI}), \
                     patch.object(setup_network, "_oauth_guard", return_value={
                         "public_url": "https://laptop.example.ts.net",
                         "allowed_github_ids": ["12345"]}), \
                     patch.object(setup_network.sys.stdin, "isatty", return_value=True), \
                     patch.object(setup_network, "publication_state", side_effect=[
                         {"status": "empty"}, {"status": "empty"},
                         {"status": "existing_matching"}]), \
                     patch.object(setup_network, "run", return_value=Success()) as command, \
                     patch("sys.stdout", new_callable=io.StringIO):
                    outcome = setup_network.enable_funnel(Path("/example"),
                                                          input_fn=lambda _: answer)
                command.assert_called_once_with([CLI, "funnel", "--bg", "3211"], timeout=50)
                self.assertEqual(outcome["status"], "funnel_command_succeeded")

    def test_delete_prompt_accepts_any_case_and_enter(self):
        root = _owned_root(self.temp)
        for answer in ("DELETE", "delete", ""):
            with self.subTest(answer=answer):
                with patch.object(maccontrol_manager, "DEFAULT_ROOT", root), \
                     patch.object(maccontrol_manager.sys.stdin, "isatty", return_value=True), \
                     patch.object(maccontrol_manager, "installed", return_value={"status": "uninstalled"}) as purge, \
                     patch("builtins.input", return_value=answer):
                    result = maccontrol_manager.main(["--root", str(root), "uninstall", "--all"])
                self.assertEqual(result["status"], "uninstalled")
                purge.assert_called_with(root, "--purge", "--yes")

    def test_delete_prompt_other_words_still_abort(self):
        root = _owned_root(self.temp)
        with patch.object(maccontrol_manager, "DEFAULT_ROOT", root), \
             patch.object(maccontrol_manager.sys.stdin, "isatty", return_value=True), \
             patch.object(maccontrol_manager, "installed") as purge, \
             patch("builtins.input", return_value="no"):
            with self.assertRaises(RuntimeError):
                maccontrol_manager.main(["--root", str(root), "uninstall", "--all"])
        purge.assert_not_called()


class KeychainUnlockTests(unittest.TestCase):
    """The guided script unlocks the login keychain before the helper runs,
    never capturing or logging the password."""

    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)

    def test_unlock_commands_run_before_helper_and_never_capture_password(self):
        events = []
        keychain = str(Path.home() / "Library/Keychains/login.keychain-db")

        def fake_run(argv, **kwargs):
            events.append((tuple(argv), kwargs))
            return subprocess.CompletedProcess(argv, 0, "", "")

        SyntheticKeychain.failed = False

        class RecordingKeychain(SyntheticKeychain):
            def __init__(self, data, owner, checksum):
                events.append(("keychain",))
                super().__init__(data, owner, checksum)
            def initialize(self):
                events.append(("initialize",))

        def fake_build(stage):
            stage.write_bytes(b"synthetic executable")
            stage.chmod(0o700)

        root = _owned_root(self.temp)
        SyntheticKeychain.keys.clear()
        with patch.object(setup_local_oauth.subprocess, "run", side_effect=fake_run), \
             patch.object(setup_local_oauth, "_compile_helper", side_effect=fake_build), \
             patch.object(setup_local_oauth, "NativeKeychain", RecordingKeychain), \
             patch("sys.stdout", new_callable=io.StringIO) as stdout:
            setup_local_oauth.configure(root, ORIGIN, interactive=True, input_fn=lambda _: "")
        output = stdout.getvalue()

        self.assertIn("security unlock-keychain " + keychain, output)
        self.assertIn("security set-keychain-settings -t 36000 " + keychain, output)
        unlock = next(entry for entry in events if entry[0][1:2] == ("unlock-keychain",))
        settings = next(entry for entry in events if entry[0][1:2] == ("set-keychain-settings",))
        info = next(entry for entry in events if entry[0][1:2] == ("show-keychain-info",))
        # unlock-keychain inherits stdin/stdout: no DEVNULL stdin, no capture,
        # and no input= pipe that could carry the password through this process.
        self.assertNotIn("stdin", unlock[1])
        self.assertNotIn("capture_output", unlock[1])
        self.assertNotIn("input", unlock[1])
        self.assertTrue(settings[1].get("capture_output"))
        # The read-only state probe may capture; the mutating calls stay clean.
        self.assertEqual(info[0], ("security", "show-keychain-info", keychain))
        # Both keychain commands run before the helper is provisioned/invoked.
        self.assertLess(events.index(unlock), events.index(("keychain",)))
        self.assertLess(events.index(settings), events.index(("keychain",)))
        self.assertLess(events.index(unlock), events.index(("initialize",)))
        self.assertIn(("initialize",), events)

    def test_unlocked_keychain_is_reported_without_password_prompt(self):
        def fake_run(argv, **kwargs):
            return subprocess.CompletedProcess(argv, 0, "lock-timeout:0", "")
        with patch.object(setup_local_oauth.subprocess, "run", side_effect=fake_run), \
             patch("sys.stdout", new_callable=io.StringIO) as stdout:
            setup_local_oauth._unlock_login_keychain()
        self.assertIn("already unlocked", stdout.getvalue())


class GuidanceNewSessionNoteTests(unittest.TestCase):
    """The final guidance mentions opening a NEW Terminal session (both languages)."""

    def test_note_present_in_english_and_russian(self):
        status = {"path": "added_to_zprofile", "path_current": False,
                  "short_maccontrol": "registered", "short_mclog": "registered"}
        root = Path("/tmp/MacControlDot")
        english = "\n".join(setup_cli_commands.guidance(root, status, language="en"))
        russian = "\n".join(setup_cli_commands.guidance(root, status, language="ru"))
        self.assertIn("NEW Terminal session", english)
        self.assertIn("maccontrol-dot", english)
        self.assertIn("НОВУЮ сессию терминала", russian)
        self.assertIn("mclog-dot", russian)


if __name__ == "__main__":
    unittest.main()
