"""`upgrade_drill_compare`: what fails the upgrade drill. Run: python3 -m unittest test_upgrade_drill_compare"""

import contextlib
import io
import os
import tempfile
import unittest

from upgrade_drill_compare import verdict

BEFORE = {
    "repositories": [{"id": 1, "name": "upgrade-drill", "branch": "main", "tier": "TIER_1"}],
    "settings": {"items": [{"key": "eol_warn_days", "value": "45"}]},
}


def run(before, after, lines=(), origin="v2.0.0"):
    with tempfile.NamedTemporaryFile("w", suffix=".txt", delete=False) as f:
        f.write("# a comment\n\n")
        f.writelines(lines)
        path = f.name
    try:
        with contextlib.redirect_stdout(io.StringIO()):
            return verdict(before, after, path, origin)
    finally:
        os.unlink(path)


def copy(value):
    import json

    return json.loads(json.dumps(value))


class Verdict(unittest.TestCase):
    def test_the_same_data_passes(self):
        v = run(BEFORE, copy(BEFORE))
        self.assertEqual(v.problems, [])
        self.assertEqual(v.compared, 6)

    def test_a_changed_value_fails_naming_its_path(self):
        after = copy(BEFORE)
        after["repositories"][0]["branch"] = "trunk"
        self.assertEqual(run(BEFORE, after).problems, ["repositories[1].branch: 'main' became 'trunk'"])

    def test_a_member_or_an_element_the_new_release_adds_is_not_a_difference(self):
        after = copy(BEFORE)
        after["repositories"][0]["subPath"] = None
        after["repositories"].append({"id": 2, "name": "seeded"})
        self.assertEqual(run(BEFORE, after).problems, [])

    def test_a_member_or_an_element_that_disappeared_fails(self):
        after = copy(BEFORE)
        del after["repositories"][0]["tier"]
        after["settings"]["items"] = []
        problems = run(BEFORE, after).problems
        self.assertEqual(len(problems), 2)
        self.assertTrue(problems[0].startswith("repositories[1].tier:"))
        self.assertTrue(problems[1].startswith("settings.items[eol_warn_days]:"))

    def test_lists_are_matched_by_identity_not_position(self):
        before = {"r": [{"id": 1, "v": "a"}, {"id": 2, "v": "b"}]}
        self.assertEqual(run(before, {"r": [{"id": 2, "v": "b"}, {"id": 1, "v": "a"}]}).problems, [])

    def test_an_entry_without_an_id_is_matched_by_its_issue(self):
        # The exceptions register: one entry per issue, no `id`. A member added is allowed, a value changed is not.
        before = {"exceptions": {"entries": [{"issueId": 3, "decision": "not_affected", "actor": "operator"}]}}
        after = copy(before)
        after["exceptions"]["entries"][0]["approval"] = "legacy"
        self.assertEqual(run(before, after).problems, [])
        after["exceptions"]["entries"][0]["actor"] = "somebody"
        self.assertEqual(run(before, after).problems, ["exceptions.entries[3].actor: 'operator' became 'somebody'"])

    def test_a_volatile_member_is_not_compared(self):
        before = {"k": [{"id": "x", "isExpired": False}]}
        self.assertEqual(run(before, {"k": [{"id": "x", "isExpired": True}]}).problems, [])

    def test_a_declared_rewrite_passes_and_is_reported(self):
        after = copy(BEFORE)
        after["repositories"][0]["branch"] = "trunk"
        v = run(BEFORE, after, ["v2.0.0 | repositories[1].branch | V7 | renamed on purpose\n"])
        self.assertEqual(v.problems, [])
        self.assertEqual(len(v.accepted), 1)

    def test_a_rewrite_that_did_not_happen_fails(self):
        v = run(BEFORE, copy(BEFORE), ["v2.0.0 | repositories[1].branch | V7 | renamed on purpose\n"])
        self.assertEqual(len(v.problems), 1)
        self.assertIn("which did not happen", v.problems[0])

    def test_a_rewrite_declared_for_another_starting_point_fails(self):
        after = copy(BEFORE)
        after["repositories"][0]["branch"] = "trunk"
        v = run(BEFORE, after, ["v2.0.0 | repositories[1].branch | V7 | renamed on purpose\n"], origin="v2.1.0")
        self.assertEqual(len(v.problems), 2)
        self.assertIn("accepted against v2.0.0", v.problems[0])

    def test_a_malformed_line_fails(self):
        v = run(BEFORE, copy(BEFORE), ["v2.0.0 | repositories[1].branch | V7\n"])
        self.assertEqual(len(v.problems), 1)
        self.assertIn("expected", v.problems[0])

    def test_a_section_missing_after_fails(self):
        self.assertEqual(run(BEFORE, {"repositories": copy(BEFORE["repositories"])}).problems,
                         ["settings: read before the upgrade, not after"])


if __name__ == "__main__":
    unittest.main()
