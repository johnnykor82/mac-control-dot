"""Pure dependency-ledger tests: no package managers, real files or auth."""
from dataclasses import replace
from itertools import product
import json
import unittest

from scripts import dependency_registry as registry


KEY = registry.DependencyKey("release_venv", "fastmcp", "release-fixture")
RUN = "run-fixture"
BEFORE = registry.Observation(KEY, RUN, "before", "absent", "before-fixture", True, 1)
AFTER = registry.Observation(KEY, RUN, "after", "present", "after-fixture", True, 3, "4.1.1")
RECEIPT = registry.InstallReceipt(KEY, RUN, "installed", "receipt-fixture", True, 2, "4.1.1")
UNUSED = registry.UsageEvidence(KEY, RUN, "private_unused", "usage-fixture", True, 4)


class DependencyRegistryTests(unittest.TestCase):
    def assert_preserved(self, record):
        self.assertEqual(record["disposition"], "preserve")
        self.assertIs(record["cleanup_authorized"], False)

    def test_preexisting_is_preserved_even_if_receipt_claims_added(self):
        before = replace(BEFORE, presence="present", version="4.0.0")
        for after in (None, AFTER, replace(AFTER, presence="absent", version=None)):
            record = registry.compose_record(RUN, KEY, before=before, after=after,
                                             receipt=RECEIPT, usage=UNUSED)
            self.assertEqual(record["origin"], "preexisting")
            self.assertEqual(record["origin_reason"], "baseline_present")
            self.assert_preserved(record)

    def test_ordered_verified_addition_is_only_provenance(self):
        record = registry.compose_record(RUN, KEY, before=BEFORE, after=AFTER,
                                         receipt=RECEIPT, usage=UNUSED)
        self.assertEqual(record["origin"], "installed_by_this_run")
        self.assertEqual(record["origin_reason"], "verified_addition")
        self.assertEqual(record["usage"], "private_unused")
        self.assertEqual(record["usage_sequence"], 4)
        self.assert_preserved(record)

    def test_unproven_or_mismatched_evidence_is_unknown(self):
        foreign = registry.DependencyKey("release_venv", "foreign", "release-other")
        cases = (
            ({"before": None}, "baseline_absence_unproven"),
            ({"before": replace(BEFORE, verified=False)}, "baseline_absence_unproven"),
            ({"before": replace(BEFORE, phase="after")}, "baseline_absence_unproven"),
            ({"before": replace(BEFORE, key=foreign)}, "baseline_absence_unproven"),
            ({"before": replace(BEFORE, run_id="run-other")}, "baseline_absence_unproven"),
            ({"after": None}, "post_install_presence_unproven"),
            ({"after": replace(AFTER, verified=False)}, "post_install_presence_unproven"),
            ({"after": replace(AFTER, phase="before")}, "post_install_presence_unproven"),
            ({"after": replace(AFTER, run_id="run-other")}, "post_install_presence_unproven"),
            ({"after": replace(AFTER, presence="unknown", version=None)}, "post_install_presence_unproven"),
            ({"receipt": None}, "installer_addition_unproven"),
            ({"receipt": replace(RECEIPT, verified=False)}, "installer_addition_unproven"),
            ({"receipt": replace(RECEIPT, key=foreign)}, "installer_addition_unproven"),
            ({"receipt": replace(RECEIPT, run_id="run-other")}, "installer_addition_unproven"),
            ({"receipt": replace(RECEIPT, result="failed")}, "installer_addition_unproven"),
            ({"receipt": replace(RECEIPT, result="reused")}, "installer_addition_unproven"),
            ({"after": replace(AFTER, evidence_id=BEFORE.evidence_id)}, "evidence_reused"),
            ({"receipt": replace(RECEIPT, evidence_id=AFTER.evidence_id)}, "evidence_reused"),
            ({"receipt": replace(RECEIPT, sequence=1)}, "evidence_order_unproven"),
            ({"after": replace(AFTER, sequence=2)}, "evidence_order_unproven"),
            ({"receipt": replace(RECEIPT, sequence=4)}, "evidence_order_unproven"),
            ({"receipt": replace(RECEIPT, version="4.1.2")}, "installed_version_unproven"),
            ({"after": replace(AFTER, version=None)}, "installed_version_unproven"),
            ({"receipt": replace(RECEIPT, version=None)}, "installed_version_unproven"),
        )
        for changes, reason in cases:
            with self.subTest(reason=reason, changed=list(changes)):
                args = {"before": BEFORE, "after": AFTER, "receipt": RECEIPT}
                args.update(changes)
                record = registry.compose_record(RUN, KEY, **args)
                self.assertEqual(record["origin"], "unknown")
                self.assertEqual(record["origin_reason"], reason)
                self.assert_preserved(record)

    def test_unknown_manager_cannot_claim_addition(self):
        unknown = registry.DependencyKey("other", "unidentified", "fixture")
        record = registry.compose_record(RUN, unknown,
                                         before=replace(BEFORE, key=unknown),
                                         after=replace(AFTER, key=unknown),
                                         receipt=replace(RECEIPT, key=unknown))
        self.assertEqual(record["origin"], "unknown")
        self.assertEqual(record["origin_reason"], "manager_unknown")
        self.assert_preserved(record)

    def test_usage_is_independent_and_unknown_unless_verified(self):
        for state in ("shared", "in_use", "private_unused"):
            record = registry.compose_record(RUN, KEY, before=BEFORE, after=AFTER,
                                             receipt=RECEIPT, usage=replace(UNUSED, usage=state))
            self.assertEqual(record["usage"], state)
            self.assert_preserved(record)
        for evidence in (
                None, replace(UNUSED, verified=False),
                replace(UNUSED, evidence_id=AFTER.evidence_id),
                replace(UNUSED, run_id="run-other"),
                replace(UNUSED, usage="unknown"),
                replace(UNUSED, sequence=AFTER.sequence)):
            record = registry.compose_record(RUN, KEY, before=BEFORE, after=AFTER,
                                             receipt=RECEIPT, usage=evidence)
            self.assertEqual(record["usage"], "unknown")
            self.assertIsNone(record["usage_evidence_id"])
            self.assert_preserved(record)
        self.assertEqual(registry.compose_record(RUN, KEY, usage=UNUSED)["usage"], "unknown")

    def test_foreign_or_unverified_evidence_is_not_serialized(self):
        foreign = registry.DependencyKey("release_venv", "foreign-fixture", "release-other")
        hidden_id = "FOREIGN-RECEIPT-FIXTURE"
        encoded = registry.encode_record(
            RUN, KEY, before=replace(BEFORE, key=foreign, evidence_id=hidden_id),
            after=replace(AFTER, run_id="run-other", evidence_id=hidden_id),
            receipt=replace(RECEIPT, verified=False, evidence_id=hidden_id),
            usage=replace(UNUSED, run_id="run-other", evidence_id=hidden_id))
        self.assertNotIn(hidden_id, encoded)
        self.assertNotIn("foreign-fixture", encoded)
        self.assertNotIn("run-other", encoded)
        self.assert_preserved(json.loads(encoded))

    def test_safe_identifier_validation_rejects_raw_data_with_fixed_message(self):
        for invalid in ("", "has space", "https://example.test/x", "/tmp/file",
                        "SYNTHETIC\nPRIVATE", "x" * 129, True, None):
            with self.subTest(value_type=type(invalid).__name__):
                with self.assertRaisesRegex(ValueError, "^Invalid registry identifier$"):
                    registry.DependencyKey("homebrew_formula", invalid, "system")
        for invalid in (False, 0, -1, 1 << 63):
            with self.assertRaisesRegex(ValueError, "^Invalid registry evidence sequence$"):
                replace(BEFORE, sequence=invalid)
        with self.assertRaisesRegex(ValueError, "^Invalid evidence verification flag$"):
            replace(BEFORE, verified=1)
        with self.assertRaisesRegex(ValueError, "^Invalid observation version$"):
            replace(BEFORE, version="4.1.1")
        with self.assertRaisesRegex(ValueError, "^Invalid dependency evidence$"):
            registry.compose_record(RUN, KEY, before={"cleanup_authorized": True})

    def test_canonical_json_never_accepts_caller_removal_flag(self):
        one = registry.encode_record(RUN, KEY, before=BEFORE, after=AFTER, receipt=RECEIPT)
        two = registry.encode_record(RUN, KEY, before=BEFORE, after=AFTER, receipt=RECEIPT)
        self.assertEqual(one, two)
        self.assertTrue(one.endswith("\n"))
        self.assertEqual(one.count("\n"), 1)
        self.assert_preserved(json.loads(one))
        with self.assertRaises(TypeError):
            registry.encode_record(RUN, KEY, cleanup_authorized=True)

    def test_small_exhaustive_state_matrix_never_authorizes_cleanup(self):
        count = 0
        for b_presence, a_presence, b_verified, a_verified, result, r_verified, use, u_verified in product(
                ("absent", "present", "unknown"), ("absent", "present", "unknown"),
                (False, True), (False, True),
                ("installed", "reused", "failed", "not_attempted", "unknown"),
                (False, True), ("shared", "in_use", "private_unused", "unknown"), (False, True)):
            b = replace(BEFORE, presence=b_presence, verified=b_verified,
                        version="4.1.1" if b_presence == "present" else None)
            a = replace(AFTER, presence=a_presence, verified=a_verified,
                        version="4.1.1" if a_presence == "present" else None)
            r = replace(RECEIPT, result=result, verified=r_verified)
            u = replace(UNUSED, usage=use, verified=u_verified)
            record = registry.compose_record(RUN, KEY, before=b, after=a, receipt=r, usage=u)
            self.assert_preserved(record)
            if b_verified and b_presence == "present":
                self.assertEqual(record["origin"], "preexisting")
            elif b_verified and b_presence == "absent" and a_verified and a_presence == "present" and r_verified and result == "installed":
                self.assertEqual(record["origin"], "installed_by_this_run")
            else:
                self.assertEqual(record["origin"], "unknown")
            if not u_verified:
                self.assertEqual(record["usage"], "unknown")
            count += 1
        self.assertEqual(count, 2880)


if __name__ == "__main__":
    unittest.main()
