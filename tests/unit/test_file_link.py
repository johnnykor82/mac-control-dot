"""Unit tests for mac_control.file_link (SPEC-MACCONTROL-DOT-02, phase 01).

Covers: token store lifecycle/atomicity/retention/restart, path policy
(denylist groups, .., ~, case, symlinks, directory/missing/relative),
TTL clamp/auto-scale/priority, audit matrix + permissions + rotation +
fail-closed issue / fail-open, config defaults + max_file_bytes
enforcement, binding_id derivation across refresh, stream limiter.
"""
import hashlib
import json
import os
import tempfile
import threading
import time
import unittest
from datetime import datetime
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from mac_control import file_link
from mac_control.file_link import (
    FileLinkAuditor, FileLinkError, FileLinkService, PathPolicy,
    StreamLimiter, TokenStore, compute_ttl, binding_id_from_token,
    load_file_link_config, new_token,
)


def make_layout(root: Path):
    """Temporary production-shaped layout: <root>/install/data + workspace + home."""
    install = root / "install"
    data = install / "data"
    workspace = root / "workspace"
    home = root / "home"
    for folder in (install, data, workspace, home):
        folder.mkdir(parents=True)
    return install, data, workspace, home


def store_record(expires_at, **overrides):
    record = {"path": "/tmp/x", "realpath": "/tmp/x", "size_bytes": 1,
              "sha256": None, "binding_id": "b1", "issued_at": expires_at - 60,
              "expires_at": expires_at}
    record.update(overrides)
    return record


class TtlTests(unittest.TestCase):
    def test_default_ttl(self):
        self.assertEqual(compute_ttl(None, 1_000), 900)

    def test_auto_scale_boundary_and_formula(self):
        # Boundary: 90_000_000 is NOT > threshold -> default 900 (AC-008).
        self.assertEqual(compute_ttl(None, 90_000_000), 900)
        # Just above: size // 100_000 = 900 -> clamped base 900.
        self.assertEqual(compute_ttl(None, 90_000_001), 900)
        self.assertEqual(compute_ttl(None, 100_000_000), 1000)
        self.assertEqual(compute_ttl(None, 150_000_000), 1500)

    def test_auto_scale_clamps_max(self):
        self.assertEqual(compute_ttl(None, 10 ** 12), 86400)

    def test_explicit_ttl_clamped_and_wins_over_auto(self):
        self.assertEqual(compute_ttl(120, 1_000), 120)
        self.assertEqual(compute_ttl(5, 1_000), 60)          # clamp min
        self.assertEqual(compute_ttl(999_999, 1_000), 86400)  # clamp max
        # Explicit ttl_s has priority over auto-scaling (AC-008 / F-08).
        self.assertEqual(compute_ttl(120, 10 ** 12), 120)


class TokenStoreTests(unittest.TestCase):
    def setUp(self):
        self.store = TokenStore()

    def test_issue_consume_marks_used(self):
        token = new_token()
        self.store.add(token, store_record(time.time() + 900))
        status, record = self.store.consume(token)
        self.assertEqual(status, "ok")
        self.assertEqual(record["binding_id"], "b1")
        entry = self.store._records[token]
        self.assertTrue(entry["used"])
        self.assertIsNotNone(entry["consumed_at"])

    def test_token_is_128_bit_urlsafe(self):
        token = new_token()
        self.assertEqual(len(token), 22)  # token_urlsafe(16)
        self.assertNotEqual(token, new_token())

    def test_reuse_returns_missing(self):
        token = new_token()
        self.store.add(token, store_record(time.time() + 900))
        self.assertEqual(self.store.consume(token)[0], "ok")
        self.assertEqual(self.store.consume(token), ("missing", None))

    def test_expired_within_grace_returns_expired(self):
        token = new_token()
        now = time.time()
        self.store.add(token, store_record(now - 100))  # expired, grace 300
        status, record = self.store.consume(token, now=now)
        self.assertEqual(status, "expired")
        self.assertIsNotNone(record)

    def test_expired_beyond_grace_is_purged(self):
        token = new_token()
        now = time.time()
        self.store.add(token, store_record(now - 400))  # beyond grace
        self.assertEqual(self.store.consume(token, now=now), ("missing", None))

    def test_used_record_purged_after_expiry(self):
        token = new_token()
        now = time.time()
        self.store.add(token, store_record(now + 10))
        self.assertEqual(self.store.consume(token, now=now)[0], "ok")
        # Used record lives only until expires_at; after that -> missing (404).
        self.assertEqual(self.store.consume(token, now=now + 20), ("missing", None))
        self.assertNotIn(token, self.store._records)

    def test_lazy_cleanup_on_issue(self):
        stale = new_token()
        now = time.time()
        self.store.add(stale, store_record(now - 400))
        self.store.add(new_token(), store_record(now + 900))  # triggers cleanup
        self.assertNotIn(stale, self.store._records)

    def test_parallel_consume_single_winner(self):
        token = new_token()
        self.store.add(token, store_record(time.time() + 900))
        barrier = threading.Barrier(2)
        results = []

        def worker():
            barrier.wait()
            results.append(self.store.consume(token)[0])

        threads = [threading.Thread(target=worker) for _ in range(2)]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join()
        self.assertEqual(sorted(results), ["missing", "ok"])

    def test_restart_new_store_is_empty(self):
        token = new_token()
        self.store.add(token, store_record(time.time() + 900))
        restarted = TokenStore()  # models a service restart
        self.assertEqual(restarted.consume(token), ("missing", None))

    def test_malformed_token_is_missing(self):
        self.assertEqual(self.store.consume(""), ("missing", None))
        self.assertEqual(self.store.consume(None), ("missing", None))
        self.assertEqual(self.store.consume(b"bytes"), ("missing", None))


class PathPolicyTests(unittest.TestCase):
    def setUp(self):
        self._temp = tempfile.TemporaryDirectory()
        self.addCleanup(self._temp.cleanup)
        root = Path(self._temp.name)
        self.install, self.data, self.workspace, self.home = make_layout(root)
        self.policy = PathPolicy(workspace_root=self.workspace,
                                 data_root=self.data, home=self.home)
        allowed_dir = self.workspace / "docs"
        allowed_dir.mkdir()
        self.allowed = allowed_dir / "report.txt"
        self.allowed.write_bytes(b"hello")

    def denied(self, raw, code="denied_path"):
        with self.assertRaises(FileLinkError) as caught:
            self.policy.validate(raw)
        self.assertEqual(caught.exception.code, code)

    def test_allowed_file_returns_resolved_path(self):
        resolved = self.policy.validate(str(self.allowed))
        self.assertEqual(resolved, self.allowed.resolve())
        self.assertEqual(resolved.stat().st_size, 5)

    def test_denylist_group1_workspace_secrets(self):
        target = self.workspace / "secrets" / "token.txt"
        target.parent.mkdir()
        target.write_text("s")
        self.denied(str(target))

    def test_denylist_group2_ssh_gnupg(self):
        for name in (".ssh", ".gnupg"):
            target = self.home / name / "secret-key"
            target.parent.mkdir()
            target.write_text("s")
            self.denied(str(target))

    def test_denylist_group3_keychains(self):
        target = self.home / "Library" / "Keychains" / "login.keychain-db"
        target.parent.mkdir(parents=True)
        target.write_text("s")
        self.denied(str(target))

    def test_denylist_group4_browser_profiles_and_cookies(self):
        app_support = self.home / "Library" / "Application Support"
        relatives = (
            app_support / "Google" / "Chrome" / "Default" / "Cookies",
            app_support / "Chromium" / "Default" / "Cookies",
            app_support / "BraveSoftware" / "Brave-Browser" / "Cookies",
            app_support / "Mozilla" / "Firefox" / "cookies.sqlite",
            self.home / "Library" / "Cookies" / "Cookies.binarycookies",
            app_support / "com.apple.Safari" / "Webs.json",
        )
        for target in relatives:
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_text("s")
            self.denied(str(target))

    def test_denylist_group5_etc_passwd_shadow(self):
        # Denylist is checked before existence: denied even if absent/unreadable.
        self.denied("/etc/master.passwd")
        self.denied("/etc/shadow")

    def test_denylist_group6_install_data(self):
        target = self.data / "local.sqlite"
        target.write_text("s")
        self.denied(str(target))

    def test_dotdot_into_denylist(self):
        secrets_dir = self.workspace / "secrets"
        secrets_dir.mkdir()
        (secrets_dir / "token.txt").write_text("s")
        self.denied(str(self.workspace / "docs" / ".." / "secrets" / "token.txt"))

    def test_tilde_expansion_hits_denylist(self):
        ssh = self.home / ".ssh"
        ssh.mkdir()
        (ssh / "id_rsa").write_text("s")
        with patch.dict(os.environ, {"HOME": str(self.home)}):
            self.denied("~/.ssh/id_rsa")

    def test_casefold_denylist_match(self):
        # Component-boundary + casefold comparison (APFS case-insensitive).
        # Build from the resolved workspace (/var -> /private/var on macOS),
        # then flip case: only the casefold comparison can match it.
        folded_target = Path(
            str(self.workspace.resolve() / "secrets" / "token.txt").upper())
        self.assertTrue(self.policy.is_denied(folded_target))
        # Component boundary: a lookalike name is NOT denied.
        self.assertFalse(self.policy.is_denied(
            Path(str(self.workspace / "secretsbak" / "token.txt"))))

    def test_symlink_intermediate_component_into_denylist(self):
        real = self.home / ".ssh"
        real.mkdir()
        (real / "id_rsa").write_text("s")
        alias = self.workspace / "alias"
        alias.symlink_to(real, target_is_directory=True)
        self.denied(str(alias / "id_rsa"))

    def test_symlink_directly_into_denylist(self):
        real = self.home / ".gnupg"
        real.mkdir()
        (real / "sec.gpg").write_text("s")
        alias = self.workspace / "gnupg-link"
        alias.symlink_to(real, target_is_directory=True)
        self.denied(str(alias / "sec.gpg"))

    def test_symlink_to_allowed_file_is_accepted(self):
        alias = self.workspace / "docs" / "link.txt"
        alias.symlink_to(self.allowed)
        self.assertEqual(self.policy.validate(str(alias)), self.allowed.resolve())

    def test_directory_rejected(self):
        self.denied(str(self.workspace), code="not_regular_file")

    def test_missing_path_rejected(self):
        self.denied(str(self.workspace / "nope.txt"), code="path_missing")

    def test_relative_path_rejected(self):
        self.denied("docs/report.txt", code="relative_path")

    def test_non_string_rejected(self):
        self.denied(None, code="invalid_path")

    def test_env_file_is_not_denied(self):
        # Spec REQ-005: .env is intentionally NOT in the denylist (§7.1).
        env = self.workspace / ".env"
        env.write_text("X=1")
        self.assertEqual(self.policy.validate(str(env)), env.resolve())


class StreamLimiterTests(unittest.TestCase):
    def test_two_active_then_refused(self):
        limiter = StreamLimiter()
        self.assertTrue(limiter.acquire("b1"))
        self.assertTrue(limiter.acquire("b1"))
        self.assertFalse(limiter.acquire("b1"))  # third -> 429 upstream (REQ-007)
        limiter.release("b1")
        self.assertTrue(limiter.acquire("b1"))

    def test_bindings_are_independent(self):
        limiter = StreamLimiter()
        self.assertTrue(limiter.acquire("b1"))
        self.assertTrue(limiter.acquire("b1"))
        self.assertTrue(limiter.acquire("b2"))


class AuditTests(unittest.TestCase):
    def setUp(self):
        self._temp = tempfile.TemporaryDirectory()
        self.addCleanup(self._temp.cleanup)
        self.base = Path(self._temp.name)
        self.auditor = FileLinkAuditor(self.base / "audit")

    def read_lines(self):
        output = self.base / "audit" / "file-link.jsonl"
        return [json.loads(line) for line in
                output.read_text(encoding="utf-8").splitlines()]

    def test_ensure_creates_dir_0700_and_file_0600(self):
        self.auditor.ensure()
        audit_dir = self.base / "audit"
        self.assertEqual(audit_dir.stat().st_mode & 0o777, 0o700)
        self.auditor.record("issue", strict=True, binding_id="b1",
                            token_prefix8="abcd1234", outcome="issued")
        output = audit_dir / "file-link.jsonl"
        self.assertEqual(output.stat().st_mode & 0o777, 0o600)

    def test_event_matrix_and_fields(self):
        events = {
            "issue": {"binding_id": "b1", "token_prefix8": "abcd1234",
                      "path": "/x", "realpath": "/y", "size_bytes": 10,
                      "sha256": "ff" * 32, "outcome": "issued"},
            "fetch_ok": {"binding_id": "b1", "token_prefix8": "abcd1234",
                         "sha256": "ff" * 32, "outcome": "200"},
            "fetch_fail": {"binding_id": "b1", "token_prefix8": "abcd1234",
                           "outcome": "stream_error"},
            "deny": {"path": "/x", "outcome": "denied_path"},
            "unknown_token": {"token_prefix8": "deadbeef", "outcome": "404"},
            "expired": {"token_prefix8": "abcd1234", "outcome": "410"},
            "limit": {"binding_id": "b1", "outcome": "429"},
        }
        for event, fields in events.items():
            self.auditor.record(event, **fields)
        lines = self.read_lines()
        self.assertEqual(len(lines), 7)
        self.assertEqual({line["event"] for line in lines}, set(events))
        for line in lines:
            self.assertIn("ts", line)
            datetime.fromisoformat(line["ts"])  # valid ISO timestamp
        # unknown_token carries no binding_id (REQ-004).
        unknown = next(line for line in lines if line["event"] == "unknown_token")
        self.assertNotIn("binding_id", unknown)

    def test_restart_reopens_file_with_0600(self):
        self.auditor.record("issue", strict=True, token_prefix8="abcd1234")
        self.auditor.close()  # models service exit
        restarted = FileLinkAuditor(self.base / "audit")
        restarted.record("fetch_ok", token_prefix8="abcd1234")
        restarted.close()
        lines = self.read_lines()
        self.assertEqual([line["event"] for line in lines], ["issue", "fetch_ok"])
        output = self.base / "audit" / "file-link.jsonl"
        self.assertEqual(output.stat().st_mode & 0o777, 0o600)

    def test_rotation_daily_backup7_and_0600_inherited(self):
        self.auditor.record("issue", strict=True, token_prefix8="abcd1234")
        handler = self.auditor._handler
        self.assertEqual(handler.when.upper(), "MIDNIGHT")  # logging normalizes case
        self.assertEqual(handler.backupCount, 7)
        handler.doRollover()
        audit_dir = self.base / "audit"
        rotated = [p for p in audit_dir.iterdir()
                   if p.name != "file-link.jsonl"]
        self.assertEqual(len(rotated), 1)
        self.assertEqual(rotated[0].stat().st_mode & 0o777, 0o600)
        # Fresh active file after rollover is 0600 too (restart/rotation test).
        self.auditor.record("fetch_ok", token_prefix8="abcd1234")
        active = audit_dir / "file-link.jsonl"
        self.assertEqual(active.stat().st_mode & 0o777, 0o600)
        self.assertEqual(len(self.read_lines()), 1)
        self.auditor.close()

    def test_fail_open_by_default_fail_closed_when_strict(self):
        blocked = self.base / "blocked"
        blocked.mkdir()
        auditor = FileLinkAuditor(blocked / "audit")
        blocked.chmod(0o500)
        try:
            auditor.record("deny", outcome="denied_path")  # no raise (fail-open)
            with self.assertRaises(OSError):
                auditor.record("issue", strict=True)  # fail-closed for issue
        finally:
            blocked.chmod(0o700)

    def test_symlink_audit_dir_refused(self):
        real = self.base / "real-audit"
        real.mkdir()
        link = self.base / "audit"
        link.symlink_to(real, target_is_directory=True)
        auditor = FileLinkAuditor(link)
        with self.assertRaises(RuntimeError):
            auditor.ensure()

    def test_unknown_event_rejected(self):
        with self.assertRaises(ValueError):
            self.auditor.record("not_an_event")


class ConfigTests(unittest.TestCase):
    def setUp(self):
        self._temp = tempfile.TemporaryDirectory()
        self.addCleanup(self._temp.cleanup)
        self.data = Path(self._temp.name)

    def write_config(self, text):
        (self.data / "file-link.json").write_text(text, encoding="utf-8")

    def test_missing_file_defaults(self):
        self.assertEqual(load_file_link_config(self.data),
                         {"max_file_bytes": 0})

    def test_reads_max_file_bytes(self):
        self.write_config('{"max_file_bytes": 1000}')
        self.assertEqual(load_file_link_config(self.data)["max_file_bytes"], 1000)

    def test_default_when_key_absent(self):
        self.write_config("{}")
        self.assertEqual(load_file_link_config(self.data)["max_file_bytes"], 0)

    def test_invalid_configs_raise(self):
        for text in ('{"max_file_bytes": -1}', '{"max_file_bytes": "x"}',
                     '{"max_file_bytes": true}', '{"other": 1}',
                     "[1, 2]", "{not json"):
            self.write_config(text)
            # Invalid config is a stable FileLinkError code, not a bare
            # ValueError (symmetric with the other tool-visible failures).
            with self.assertRaises(FileLinkError) as caught:
                load_file_link_config(self.data)
            self.assertEqual(caught.exception.code, "invalid_config")

    def test_symlink_config_refused(self):
        real = self.data / "real.json"
        real.write_text("{}", encoding="utf-8")
        (self.data / "file-link.json").symlink_to(real)
        with self.assertRaises(PermissionError):
            load_file_link_config(self.data)


class BindingTests(unittest.TestCase):
    def test_local_grant_claim_is_binding(self):
        token = SimpleNamespace(claims={"local_grant": "g1"}, client_id="c1")
        self.assertEqual(binding_id_from_token(token), "g1")

    def test_client_id_fallback(self):
        self.assertEqual(
            binding_id_from_token(SimpleNamespace(claims={}, client_id="c1")), "c1")
        self.assertEqual(
            binding_id_from_token(SimpleNamespace(client_id="c1")), "c1")

    def test_no_identity_raises(self):
        with self.assertRaises(FileLinkError) as caught:
            binding_id_from_token(SimpleNamespace())
        self.assertEqual(caught.exception.code, "binding_unavailable")

    def test_binding_survives_token_refresh(self):
        # A refresh mints a new access token but keeps the same local grant id
        # (local_oauth.load_access_token embeds claims["local_grant"]).
        before = SimpleNamespace(token="old", client_id="c1",
                                 claims={"local_grant": "g1"})
        after = SimpleNamespace(token="new", client_id="c2",
                                claims={"local_grant": "g1"})
        self.assertEqual(binding_id_from_token(before),
                         binding_id_from_token(after))


class ServiceTests(unittest.TestCase):
    def setUp(self):
        self._temp = tempfile.TemporaryDirectory()
        self.addCleanup(self._temp.cleanup)
        root = Path(self._temp.name)
        self.install, self.data, self.workspace, self.home = make_layout(root)
        docs = self.workspace / "docs"
        docs.mkdir()
        self.file = docs / "report.bin"
        self.payload = b"x" * 1234
        self.file.write_bytes(self.payload)
        self.service = FileLinkService(data_root=self.data,
                                       workspace_root=self.workspace,
                                       home=self.home)

    def audit_lines(self):
        output = self.data / "audit" / "file-link.jsonl"
        if not output.exists():
            return []
        return [json.loads(line) for line in
                output.read_text(encoding="utf-8").splitlines()]

    def test_issue_happy_path_and_audit(self):
        result = self.service.issue(str(self.file), binding_id="b1")
        self.assertEqual(result["size_bytes"], len(self.payload))
        self.assertEqual(result["sha256"], hashlib.sha256(self.payload).hexdigest())
        self.assertEqual(result["token_prefix8"], result["token"][:8])
        self.assertAlmostEqual(result["expires_at"] - result["issued_at"], 900)
        datetime.fromisoformat(result["expires_at_iso"])  # valid ISO timestamp
        status, record = self.service.consume(result["token"])
        self.assertEqual(status, "ok")
        self.assertEqual(record["realpath"], str(self.file.resolve()))
        self.assertEqual(record["binding_id"], "b1")
        lines = self.audit_lines()
        self.assertEqual(lines[0]["event"], "issue")
        self.assertEqual(lines[0]["outcome"], "issued")
        self.assertEqual(lines[0]["sha256"], result["sha256"])
        # Full token never appears in the audit file (REQ-004 / AC-005).
        raw = (self.data / "audit" / "file-link.jsonl").read_text(encoding="utf-8")
        self.assertNotIn(result["token"], raw)
        self.assertIn(result["token_prefix8"], raw)

    def test_issue_with_sha_false(self):
        result = self.service.issue(str(self.file), binding_id="b1",
                                    with_sha=False)
        self.assertIsNone(result["sha256"])

    def test_issue_requires_binding_id(self):
        with self.assertRaises(FileLinkError):
            self.service.issue(str(self.file), binding_id="")

    def test_explicit_ttl_used(self):
        result = self.service.issue(str(self.file), binding_id="b1", ttl_s=120)
        self.assertEqual(result["ttl_s"], 120)

    def test_deny_event_on_denied_path(self):
        ssh = self.home / ".ssh"
        ssh.mkdir()
        secret = ssh / "id_rsa"
        secret.write_text("s")
        with self.assertRaises(FileLinkError):
            self.service.issue(str(secret), binding_id="b1")
        lines = self.audit_lines()
        self.assertEqual(lines[0]["event"], "deny")
        self.assertEqual(lines[0]["outcome"], "denied_path")
        # Issue-time deny carries the binding_id like every other audit field
        # set (REQ-004).
        self.assertEqual(lines[0]["binding_id"], "b1")

    def test_deny_event_on_relative_path(self):
        with self.assertRaises(FileLinkError):
            self.service.issue("docs/report.bin", binding_id="b1")
        self.assertEqual(self.audit_lines()[0]["outcome"], "relative_path")

    def test_max_file_bytes_enforcement_deny(self):
        (self.data / "file-link.json").write_text('{"max_file_bytes": 100}',
                                                  encoding="utf-8")
        with self.assertRaises(FileLinkError) as caught:
            self.service.issue(str(self.file), binding_id="b1")
        self.assertEqual(caught.exception.code, "file_too_large")
        lines = self.audit_lines()
        self.assertEqual(lines[0]["event"], "deny")
        self.assertEqual(lines[0]["outcome"], "file_too_large")
        self.assertEqual(lines[0]["size_bytes"], len(self.payload))
        # Nothing was issued: store stays empty.
        self.assertEqual(self.service.store._records, {})

    def test_max_file_bytes_default_zero_no_limit(self):
        result = self.service.issue(str(self.file), binding_id="b1")
        self.assertEqual(result["size_bytes"], len(self.payload))

    def test_invalid_config_fails_issue_closed(self):
        (self.data / "file-link.json").write_text('{"max_file_bytes": -5}',
                                                  encoding="utf-8")
        with self.assertRaises(FileLinkError) as caught:
            self.service.issue(str(self.file), binding_id="b1")
        self.assertEqual(caught.exception.code, "invalid_config")
        self.assertEqual(self.service.store._records, {})
        # Fail-closed config denial audits a deny event, symmetric with the
        # other issue-time denies.
        lines = self.audit_lines()
        self.assertEqual(lines[0]["event"], "deny")
        self.assertEqual(lines[0]["outcome"], "invalid_config")
        self.assertEqual(lines[0]["binding_id"], "b1")

    def test_issue_fail_closed_on_audit_error(self):
        with patch.object(self.service.auditor, "record",
                          side_effect=OSError("disk full")):
            with self.assertRaises(OSError):
                self.service.issue(str(self.file), binding_id="b1")
        # Fail-closed: no token exists after an audit write failure.
        self.assertEqual(self.service.store._records, {})

    def test_consume_audits_expired_and_unknown(self):
        now = time.time()
        self.service.store.add("expiredtoken", store_record(now - 100))
        status, _ = self.service.consume("expiredtoken", now=now)
        self.assertEqual(status, "expired")
        status, _ = self.service.consume("deadbeefXXXX", now=now)
        self.assertEqual(status, "missing")
        lines = self.audit_lines()
        events = {line["event"]: line for line in lines}
        self.assertEqual(events["expired"]["outcome"], "410")
        self.assertEqual(events["unknown_token"]["outcome"], "404")
        self.assertNotIn("binding_id", events["unknown_token"])

    def test_restart_kills_outstanding_token(self):
        result = self.service.issue(str(self.file), binding_id="b1")
        restarted = FileLinkService(data_root=self.data,
                                    workspace_root=self.workspace,
                                    home=self.home)  # fresh in-memory store
        status, _ = restarted.consume(result["token"])
        self.assertEqual(status, "missing")  # AC-009: restart -> 404 semantics


if __name__ == "__main__":
    unittest.main()