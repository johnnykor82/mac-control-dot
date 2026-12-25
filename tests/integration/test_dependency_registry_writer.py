"""Synthetic owner-only append writer tests; no real install or credentials."""
import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from scripts import dependency_registry as model, dependency_registry_writer as writer


ROOT = Path(__file__).resolve().parents[2]
KEY = model.DependencyKey("release_venv", "fixture", "release-fixture")


class DependencyRegistryWriterTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory(dir=ROOT)
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name).resolve()
        self.data = self.root / "data"
        self.data.mkdir(mode=0o700)
        self.path = self.data / "dependency-registry/events.jsonl"

    def new(self):
        value = writer.DependencyRegistryWriter(self.data)
        self.addCleanup(value.close)
        return value

    def rows(self):
        return [json.loads(line) for line in self.path.read_text().splitlines()]

    def test_owner_only_monotonic_complete_and_preserve(self):
        w = self.new()
        b = w.observe(KEY, "before", "absent", verified=True)
        r = w.receipt(KEY, "installed", verified=True, version="1.0")
        a = w.observe(KEY, "after", "present", verified=True, version="1.0")
        result = w.record(KEY, before=b, after=a, receipt=r)
        self.assertEqual(result["origin"], "installed_by_this_run")
        self.assertIs(result["cleanup_authorized"], False)
        self.assertEqual(result["disposition"], "preserve")
        self.assertTrue(w.finish(complete=True, expected_records=1))
        rows = self.rows()
        self.assertEqual([x["sequence"] for x in rows], list(range(1, 7)))
        self.assertEqual([x["type"] for x in rows],
                         ["run_started", "observation", "receipt", "observation", "record", "run_finished"])
        self.assertEqual(rows[-1]["status"], "completion_candidate")
        self.assertIs(rows[-1]["durable_completion_confirmed"], False)
        persisted = writer.classify_persisted_completion(self.path.read_bytes())
        self.assertEqual(persisted["status"], "incomplete")
        self.assertEqual(persisted["terminal_marker"], "candidate")
        self.assertIs(persisted["cleanup_authorized"], False)
        self.assertEqual(rows[-1]["record_count"], 1)
        self.assertEqual(self.path.stat().st_mode & 0o777, 0o600)
        self.assertEqual(self.path.parent.stat().st_mode & 0o777, 0o700)
        self.assertEqual(self.path.stat().st_nlink, 1)
        with self.assertRaises(writer.RegistryWriterError):
            w.observe(KEY, "before", "absent", verified=True)

    def test_existing_even_partial_history_is_never_reopened_or_repaired(self):
        w = self.new()
        w.observe(KEY, "before", "absent", verified=True)
        w.close()
        prior = self.path.read_bytes()
        with self.path.open("ab") as stream:
            stream.write(b'{"partial":')
        incomplete = self.path.read_bytes()
        with self.assertRaisesRegex(writer.RegistryWriterError, "^Dependency registry initialization failed$"):
            writer.DependencyRegistryWriter(self.data)
        self.assertEqual(self.path.read_bytes(), incomplete)
        self.assertTrue(incomplete.startswith(prior))

    def test_invalid_root_permissions_and_aliases_refused(self):
        self.data.chmod(0o755)
        with self.assertRaises(writer.RegistryWriterError):
            writer.DependencyRegistryWriter(self.data)
        self.assertFalse(self.path.exists())
        self.data.chmod(0o700)
        other = self.root / "other"
        other.mkdir(mode=0o700)
        linked = self.root / "linked"
        linked.symlink_to(other, target_is_directory=True)
        (other / "data").mkdir(mode=0o700)
        with self.assertRaises(writer.RegistryWriterError):
            writer.DependencyRegistryWriter(linked / "data")
        self.assertFalse((other / "data/dependency-registry").exists())
        sentinel = other / "events.jsonl"
        sentinel.write_text("synthetic sentinel")
        self.path.parent.symlink_to(other, target_is_directory=True)
        with self.assertRaises(writer.RegistryWriterError):
            writer.DependencyRegistryWriter(self.data)
        self.assertEqual(sentinel.read_text(), "synthetic sentinel")

    def test_duplicate_and_foreign_receipts_are_rejected_without_append(self):
        w = self.new()
        b = w.observe(KEY, "before", "absent", verified=True)
        prior = self.path.read_bytes()
        with self.assertRaises(writer.RegistryWriterError):
            w.observe(KEY, "before", "present", verified=True, version="1.0")
        foreign = model.InstallReceipt(KEY, w.run_id, "installed", "foreign", True, 2, "1.0")
        with self.assertRaisesRegex(writer.RegistryWriterError, "^Dependency evidence not recorded in this run$"):
            w.record(KEY, before=b, receipt=foreign)
        self.assertEqual(self.path.read_bytes(), prior)

    def test_short_write_is_not_retried_and_history_stays_incomplete(self):
        w = self.new()
        prior = self.path.read_bytes()
        real_write = os.write

        def short(fd, payload):
            return real_write(fd, payload[:7])

        with patch.object(writer.os, "write", side_effect=short) as attempted:
            with self.assertRaisesRegex(writer.RegistryWriterError, "^Dependency registry append failed$"):
                w.observe(KEY, "before", "absent", verified=True)
        self.assertEqual(attempted.call_count, 1)
        partial = self.path.read_bytes()
        self.assertTrue(partial.startswith(prior))
        self.assertEqual(len(partial), len(prior) + 7)
        with self.assertRaises(writer.RegistryWriterError):
            w.finish(complete=True, expected_records=1)
        self.assertEqual(self.path.read_bytes(), partial)

    def test_fsync_failure_does_not_retry_or_claim_complete(self):
        w = self.new()
        with patch.object(writer.os, "fsync", side_effect=OSError("SYNTHETIC_PRIVATE_MARKER")):
            with self.assertRaisesRegex(writer.RegistryWriterError, "^Dependency registry append failed$"):
                w.observe(KEY, "before", "absent", verified=True)
        prior = self.path.read_bytes()
        self.assertNotIn(b"SYNTHETIC_PRIVATE_MARKER", prior)
        self.assertNotIn(b"run_finished", prior)
        with self.assertRaises(writer.RegistryWriterError):
            w.finish(complete=True, expected_records=1)
        self.assertEqual(prior, self.path.read_bytes())

    def test_final_fsync_failure_leaves_readable_candidate_not_complete(self):
        w = self.new()
        b = w.observe(KEY, "before", "absent", verified=True)
        r = w.receipt(KEY, "installed", verified=True, version="1.0")
        a = w.observe(KEY, "after", "present", verified=True, version="1.0")
        w.record(KEY, before=b, after=a, receipt=r)
        prior = self.path.read_bytes()
        with patch.object(writer.os, "fsync", side_effect=OSError("SYNTHETIC_PRIVATE_MARKER")) as sync:
            with self.assertRaisesRegex(writer.RegistryWriterError, "^Dependency registry append failed$"):
                w.finish(complete=True, expected_records=1)
        self.assertEqual(sync.call_count, 1)
        readable = self.path.read_bytes()
        self.assertTrue(readable.startswith(prior))
        last = self.rows()[-1]
        self.assertEqual(last["type"], "run_finished")
        self.assertEqual(last["status"], "completion_candidate")
        self.assertIs(last["durable_completion_confirmed"], False)
        self.assertNotIn(b"SYNTHETIC_PRIVATE_MARKER", readable)
        persisted = writer.classify_persisted_completion(readable)
        self.assertEqual(persisted["status"], "incomplete")
        self.assertEqual(persisted["terminal_marker"], "candidate")
        self.assertIs(persisted["cleanup_authorized"], False)
        with self.assertRaises(writer.RegistryWriterError):
            w.finish(complete=True, expected_records=1)
        self.assertEqual(self.path.read_bytes(), readable)

    def test_final_keyboard_interrupt_preserves_original_and_never_retries(self):
        w = self.new()
        b = w.observe(KEY, "before", "absent", verified=True)
        r = w.receipt(KEY, "installed", verified=True, version="1.0")
        a = w.observe(KEY, "after", "present", verified=True, version="1.0")
        w.record(KEY, before=b, after=a, receipt=r)
        interruption = KeyboardInterrupt("synthetic Ctrl+C")
        with patch.object(writer.os, "fsync", side_effect=interruption) as sync:
            with self.assertRaises(KeyboardInterrupt) as raised:
                w.finish(complete=True, expected_records=1)
        self.assertIs(raised.exception, interruption)
        self.assertEqual(sync.call_count, 1)
        readable = self.path.read_bytes()
        terminals = [row for row in self.rows() if row["type"] == "run_finished"]
        self.assertEqual(len(terminals), 1)
        self.assertEqual(terminals[0]["status"], "completion_candidate")
        self.assertIs(terminals[0]["durable_completion_confirmed"], False)
        persisted = writer.classify_persisted_completion(readable)
        self.assertEqual(persisted["status"], "incomplete")
        self.assertIs(persisted["cleanup_authorized"], False)
        with self.assertRaises(writer.RegistryWriterError):
            w.finish(complete=True, expected_records=1)
        with self.assertRaises(writer.RegistryWriterError):
            w.observe(model.DependencyKey("release_venv", "other", "release-fixture"),
                      "before", "absent", verified=True)
        self.assertEqual(self.path.read_bytes(), readable)

    def test_interrupt_after_append_return_still_reserves_one_terminal_attempt(self):
        w = self.new()
        b = w.observe(KEY, "before", "present", verified=True, version="1.0")
        w.record(KEY, before=b)
        append = w._append
        interruption = KeyboardInterrupt("synthetic boundary interruption")
        def boundary(event, payload):
            append(event, payload)
            raise interruption
        with patch.object(w, "_append", side_effect=boundary) as mocked:
            with self.assertRaises(KeyboardInterrupt) as raised:
                w.finish(complete=False, expected_records=1)
        self.assertIs(raised.exception, interruption)
        self.assertEqual(mocked.call_count, 1)
        prior = self.path.read_bytes()
        self.assertEqual(sum(row["type"] == "run_finished" for row in self.rows()), 1)
        with self.assertRaises(writer.RegistryWriterError):
            w.finish(complete=False, expected_records=1)
        self.assertEqual(self.path.read_bytes(), prior)

    def test_interrupted_invalid_legacy_and_forged_marker_are_incomplete(self):
        w = self.new()
        w.observe(KEY, "before", "absent", verified=True)
        partial = self.path.read_bytes()
        self.assertEqual(writer.classify_persisted_completion(partial)["terminal_marker"], "missing")
        identity = w.run_id
        legacy = {"schema_version": 1, "type": "run_finished", "run_id": identity,
                  "sequence": 3, "status": "complete"}
        def line(value):
            return json.dumps(value).encode("ascii") + b"\n"
        forged = dict(legacy, status="completion_candidate", durable_completion_confirmed=True)
        candidate = dict(legacy, status="completion_candidate", durable_completion_confirmed=False)
        cases = (
            (b"", "missing"), (partial + b'{"partial":', "invalid"),
            (partial + line(legacy), "legacy_ambiguous"),
            (partial + line(forged), "invalid"),
            (partial + line(candidate) + line(candidate), "invalid"),
            (partial + line(dict(candidate, sequence=99)), "invalid"),
            (partial + line(dict(candidate, run_id="a" * 32 if identity != "a" * 32 else "b" * 32)), "invalid"),
            (partial + b'{"SYNTHETIC_PRIVATE_MARKER":1,"SYNTHETIC_PRIVATE_MARKER":2}\n', "invalid"),
            ("not bytes", "invalid"),
        )
        for contents, marker in cases:
            with self.subTest(marker=marker):
                result = writer.classify_persisted_completion(contents)
                self.assertEqual(result["status"], "incomplete")
                self.assertEqual(result["terminal_marker"], marker)
                self.assertEqual(result["disposition"], "preserve")
                self.assertIs(result["cleanup_authorized"], False)
                self.assertNotIn("SYNTHETIC_PRIVATE_MARKER", json.dumps(result))

    def test_incomplete_or_unknown_cannot_be_marked_complete(self):
        w = self.new()
        record = w.record(KEY)
        self.assertEqual(record["origin"], "unknown")
        self.assertFalse(w.finish(complete=True, expected_records=1))
        self.assertEqual(self.rows()[-1]["status"], "incomplete")

    def test_preexisting_without_after_or_receipt_is_incomplete_even_with_expected_count(self):
        w = self.new()
        b = w.observe(KEY, "before", "present", verified=True, version="1.0")
        result = w.record(KEY, before=b)
        self.assertEqual(result["origin"], "preexisting")
        self.assertIs(result["cleanup_authorized"], False)
        self.assertFalse(w.finish(complete=True, expected_records=1))
        self.assertEqual(self.rows()[-1]["status"], "incomplete")

    def test_wrong_expected_count_cannot_be_marked_complete(self):
        w = self.new()
        b = w.observe(KEY, "before", "present", verified=True, version="1.0")
        w.record(KEY, before=b)
        self.assertFalse(w.finish(complete=True, expected_records=2))
        self.assertEqual(self.rows()[-1]["status"], "incomplete")


if __name__ == "__main__":
    unittest.main()
