"""`api_compat_verdict`: which breaks fail `api-compat.sh`. Run: python3 -m unittest test_api_compat_verdict"""

import unittest

from api_compat_verdict import verdict

BREAK = {
    "id": "response-required-property-removed",
    "level": 3,
    "operation": "GET",
    "path": "/api/v1/scans/{id}",
    "text": "removed the required property `scan` from the response with the `200` status",
}
LINE = (
    "v2.0.0 | response-required-property-removed | GET /api/v1/scans/{id} | "
    "removed the required property `scan` from the response with the `200` status | renamed in 2.1, announced\n"
)


class Verdict(unittest.TestCase):
    def test_a_break_no_line_accepts_fails(self):
        unaccepted, problems = verdict([BREAK], ["# a comment\n", "\n"], "v2.0.0")
        self.assertEqual(unaccepted, [BREAK])
        self.assertEqual(problems, [])

    def test_a_break_accepted_against_the_base_passes(self):
        self.assertEqual(verdict([BREAK], [LINE], "v2.0.0"), ([], []))

    def test_a_warning_or_an_info_never_fails(self):
        for level in (1, 2):
            self.assertEqual(verdict([dict(BREAK, level=level)], [], "v2.0.0"), ([], []))

    def test_a_line_against_another_tag_is_refused_and_accepts_nothing(self):
        unaccepted, problems = verdict([BREAK], [LINE], "v2.1.0")
        self.assertEqual(unaccepted, [BREAK])
        self.assertEqual(len(problems), 1)
        self.assertIn("the base is now v2.1.0", problems[0])

    def test_a_line_matching_no_break_is_refused(self):
        unaccepted, problems = verdict([], [LINE], "v2.0.0")
        self.assertEqual(unaccepted, [])
        self.assertEqual(len(problems), 1)
        self.assertIn("no longer happens", problems[0])

    def test_a_line_without_its_reason_is_refused(self):
        unaccepted, problems = verdict([BREAK], [LINE.rsplit(" | ", 1)[0] + " | \n"], "v2.0.0")
        self.assertEqual(unaccepted, [BREAK])
        self.assertIn("five non-empty fields", problems[0])

    def test_the_text_must_be_oasdiffs_exactly(self):
        other = dict(BREAK, text=BREAK["text"].replace("scan", "scans"))
        unaccepted, problems = verdict([other], [LINE], "v2.0.0")
        self.assertEqual(unaccepted, [other])
        self.assertEqual(len(problems), 1)


if __name__ == "__main__":
    unittest.main()
