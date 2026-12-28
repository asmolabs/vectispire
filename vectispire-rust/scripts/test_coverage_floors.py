"""`coverage_floors` and `coverage-summary.py`: a crate below its floor fails the job, and a floor only rises unless
its line says why. Run: python3 -m unittest test_coverage_floors"""

import contextlib
import importlib.util
import io
import json
import os
import tempfile
import unittest

from coverage_floors import FloorsError, below, per_crate, ratchet, read_floors

HERE = os.path.dirname(os.path.abspath(__file__))
_spec = importlib.util.spec_from_file_location("coverage_summary", os.path.join(HERE, "coverage-summary.py"))
coverage_summary = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(coverage_summary)


def entry(path, covered, count, functions=(1, 1)):
    return {
        "filename": path,
        "summary": {
            "lines": {"covered": covered, "count": count},
            "functions": {"covered": functions[0], "count": functions[1]},
        },
    }


FILES = [
    entry("/w/vectispire-rust/crates/vectispire-kernel/src/lib.rs", 90, 100),
    entry("/w/vectispire-rust/crates/vectispire-kernel/src/instant.rs", 95, 100),
    entry("/w/vectispire-rust/crates/vectispire-ui/src/app.rs", 40, 100, (3, 10)),
]
FLOORS = ["# the floors\n", "\n", "vectispire-kernel 92.0\n", "vectispire-ui  40.0  # the screens' render tests\n"]


def crates():
    return per_crate(FILES)


class PerCrate(unittest.TestCase):
    def test_files_are_summed_under_their_crate(self):
        self.assertEqual(
            crates(),
            {
                "vectispire-kernel": {"lines": [185, 200], "functions": [2, 2]},
                "vectispire-ui": {"lines": [40, 100], "functions": [3, 10]},
            },
        )

    def test_a_file_under_no_crate_is_other(self):
        self.assertIn("other", per_crate([entry("/w/build.rs", 1, 2)]))


class ReadFloors(unittest.TestCase):
    def test_floors_comments_and_retired_crates_are_read(self):
        floors, retired = read_floors(FLOORS + ["# retired: vectispire-domain split in two (2027-01-10)\n"])
        self.assertEqual(floors, {"vectispire-kernel": (92.0, ""), "vectispire-ui": (40.0, "the screens' render tests")})
        self.assertEqual(retired, {"vectispire-domain": "split in two (2027-01-10)"})

    def test_a_malformed_line_is_refused_with_its_number(self):
        for bad in ["vectispire-ui forty\n", "vectispire-ui 40.25\n", "vectispire-ui\n", "Vectispire-UI 40\n"]:
            with self.assertRaises(FloorsError) as refused:
                read_floors(["# head\n", bad])
            self.assertIn("line 2", str(refused.exception))

    def test_a_crate_twice_or_a_floor_over_100_is_refused(self):
        with self.assertRaises(FloorsError):
            read_floors(["vectispire-ui 40\n", "vectispire-ui 41\n"])
        with self.assertRaises(FloorsError):
            read_floors(["vectispire-ui 100.5\n"])

    def test_a_retired_line_without_its_reason_is_refused(self):
        with self.assertRaises(FloorsError):
            read_floors(["# retired: vectispire-domain\n"])


class Below(unittest.TestCase):
    def test_every_crate_at_or_over_its_floor_passes(self):
        floors, _ = read_floors(FLOORS)
        self.assertEqual(below(crates(), floors), [])

    def test_the_floor_itself_passes_and_a_tenth_under_it_fails(self):
        floors, _ = read_floors(["vectispire-kernel 92.5\n", "vectispire-ui 40.0\n"])
        self.assertEqual(below(crates(), floors), [])
        floors, _ = read_floors(["vectispire-kernel 92.6\n", "vectispire-ui 40.0\n"])
        self.assertEqual(
            below(crates(), floors), ["vectispire-kernel: 92.5 % of lines covered, below its floor of 92.6 %"]
        )

    def test_a_measured_crate_without_a_floor_fails(self):
        floors, _ = read_floors(["vectispire-kernel 92.0\n"])
        problems = below(crates(), floors)
        self.assertEqual(len(problems), 1)
        self.assertIn("vectispire-ui: measured 40.0 % but has no floor", problems[0])

    def test_a_floor_of_a_crate_not_measured_fails(self):
        floors, _ = read_floors(FLOORS + ["vectispire-verify 80.0\n"])
        self.assertEqual(
            below(crates(), floors), ["vectispire-verify: has a floor of 80.0 % but nothing of it was measured"]
        )

    def test_a_crate_with_no_line_fails_against_its_floor(self):
        measured = per_crate([entry("/w/crates/vectispire-kernel/src/lib.rs", 0, 0)])
        floors, _ = read_floors(["vectispire-kernel 92.0\n"])
        self.assertEqual(below(measured, floors), ["vectispire-kernel: no line measured, against a floor of 92.0 %"])

    def test_files_outside_the_crates_need_no_floor(self):
        measured = per_crate(FILES + [entry("/w/build.rs", 0, 10)])
        floors, _ = read_floors(FLOORS)
        self.assertEqual(below(measured, floors), [])


class Ratchet(unittest.TestCase):
    def test_a_floor_kept_or_raised_passes(self):
        self.assertEqual(ratchet(FLOORS, FLOORS), [])
        self.assertEqual(ratchet(["vectispire-kernel 93.5\n", "vectispire-ui 40.0\n"], FLOORS), [])

    def test_a_floor_lowered_without_a_reason_fails(self):
        problems = ratchet(["vectispire-kernel 91.0\n", "vectispire-ui 40.0  # the screens' render tests\n"], FLOORS)
        self.assertEqual(len(problems), 1)
        self.assertIn("vectispire-kernel: its floor went from 92.0 % down to 91.0 %", problems[0])

    def test_a_floor_lowered_with_its_reason_passes(self):
        lowered = ["vectispire-kernel 91.0  # lowered: the clock moved to vectispire-time (2027-01-04)\n", FLOORS[3]]
        self.assertEqual(ratchet(lowered, FLOORS), [])

    def test_a_comment_that_is_not_a_reason_does_not_lower(self):
        for comment in ["# because", "# lowered:", "# lowered:   ", "# Lowered because"]:
            problems = ratchet([f"vectispire-kernel 91.0  {comment}\n", FLOORS[3]], FLOORS)
            self.assertEqual(len(problems), 1, comment)

    def test_a_reason_left_from_an_earlier_lowering_does_not_excuse_another(self):
        before = ["vectispire-kernel 91.0  # lowered: the clock moved (2027-01-04)\n", FLOORS[3]]
        again = ["vectispire-kernel 89.0  # lowered: the clock moved (2027-01-04)\n", FLOORS[3]]
        self.assertEqual(len(ratchet(again, before)), 1)
        anew = ["vectispire-kernel 89.0  # lowered: the parser moved too (2027-02-01)\n", FLOORS[3]]
        self.assertEqual(ratchet(anew, before), [])

    def test_a_floor_removed_needs_its_retired_line(self):
        problems = ratchet(["vectispire-ui 40.0\n"], FLOORS)
        self.assertEqual(len(problems), 1)
        self.assertIn("vectispire-kernel: its floor of 92.0 % was removed", problems[0])
        retired = ["vectispire-ui 40.0\n", "# retired: vectispire-kernel merged into vectispire-domain\n"]
        self.assertEqual(ratchet(retired, FLOORS), [])

    def test_a_new_crate_needs_no_reason(self):
        self.assertEqual(ratchet(FLOORS + ["vectispire-verify 80.0\n"], FLOORS), [])


class Command(unittest.TestCase):
    """`coverage-summary.py` as the job runs it: its table, its verdict, its exit."""

    def setUp(self):
        self.dir = tempfile.TemporaryDirectory()
        self.addCleanup(self.dir.cleanup)

    def write(self, name, text):
        path = os.path.join(self.dir.name, name)
        with open(path, "w", encoding="utf-8") as out:
            out.write(text)
        return path

    def run_with(self, *args):
        out = io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(io.StringIO()):
            code = coverage_summary.main(list(args))
        return code, out.getvalue()

    def summary(self):
        return self.write("summary.json", json.dumps({"data": [{"files": FILES}]}))

    def test_without_floors_it_prints_the_table_and_judges_nothing(self):
        code, out = self.run_with(self.summary())
        self.assertEqual(code, 0)
        self.assertIn("| `vectispire-kernel` | 200 | 185 | 92.5 % | 100.0 % |", out)
        self.assertIn("| **all** | 300 | 225 | **75.0 %** | 41.7 % |", out)

    def test_floors_kept_pass_and_are_shown_beside_each_crate(self):
        code, out = self.run_with(self.summary(), "--floors", self.write("floors.txt", "".join(FLOORS)))
        self.assertEqual(code, 0, out)
        self.assertIn("| `vectispire-ui` | 100 | 40 | 40.0 % | 30.0 % | 40.0 % |", out)
        self.assertIn("Every floor kept (2 crates).", out)

    def test_a_crate_below_its_floor_fails_the_job(self):
        floors = self.write("floors.txt", "vectispire-kernel 92.0\nvectispire-ui 40.1\n")
        code, out = self.run_with(self.summary(), "--floors", floors)
        self.assertEqual(code, 1)
        self.assertIn("- vectispire-ui: 40.0 % of lines covered, below its floor of 40.1 %", out)

    def test_a_lowered_floor_fails_against_the_previous_file(self):
        previous = self.write("previous.txt", "".join(FLOORS))
        lowered = self.write("floors.txt", "vectispire-kernel 92.0\nvectispire-ui 39.0\n")
        code, out = self.run_with("--floors", lowered, "--previous", previous)
        self.assertEqual(code, 1)
        self.assertIn("vectispire-ui: its floor went from 40.0 % down to 39.0 %", out)
        reasoned = self.write("reasoned.txt", "vectispire-kernel 92.0\nvectispire-ui 39.0  # lowered: x moved out\n")
        self.assertEqual(self.run_with("--floors", reasoned, "--previous", previous)[0], 0)

    def test_what_it_cannot_read_is_an_error_never_a_pass(self):
        self.assertEqual(self.run_with(self.write("summary.json", "{}"))[0], 2)
        self.assertEqual(self.run_with(self.write("summary.json", json.dumps({"data": [{"files": []}]})))[0], 2)
        self.assertEqual(self.run_with(self.summary(), "--floors", self.write("f.txt", "vectispire-ui x\n"))[0], 2)
        self.assertEqual(self.run_with(self.summary(), "--floors", os.path.join(self.dir.name, "missing"))[0], 2)
        self.assertEqual(self.run_with()[0], 2)
        self.assertEqual(self.run_with("--previous", self.write("p.txt", ""))[0], 2)


if __name__ == "__main__":
    unittest.main()
