"""gate.py's own tests: python3 -m unittest -v test_gate (from vectispire-rust/zap/). Run by zap-rust.yml before the
scan, so a gate that lets everything through is found before a night of scanning is believed."""

import json
import os
import tempfile
import unittest
from contextlib import redirect_stdout
from io import StringIO

import gate

GOOD_SEEN = {
    'urls': [f'http://p:3180/api/v1/r{i}' for i in range(400)] + [f'http://p:3180/a{i}.js' for i in range(15)],
    'apiStatuses': {'200': 260, '404': 40},
    'activeRules': [{'id': 40018, 'name': 'SQL Injection', 'status': 'Complete', 'seconds': 60, 'requests': 480000,
                     'alerts': 0}],
    'activeRequests': 480000, 'activeMinutes': 40, 'activeBudgetMinutes': 120,
}


def alert(plugin, risk, path, name='X'):
    return {'pluginId': str(plugin), 'alert': name, 'risk': risk, 'url': 'http://p:3180' + path, 'method': 'GET'}


class GateTest(unittest.TestCase):
    def run_gate(self, alerts, seen=None, accepted=''):
        with tempfile.TemporaryDirectory() as d:
            paths = []
            for name, content in (('a.json', json.dumps(alerts)), ('s.json', json.dumps(seen or GOOD_SEEN)),
                                  ('acc.txt', accepted)):
                paths.append(os.path.join(d, name))
                with open(paths[-1], 'w') as f:
                    f.write(content)
            out = StringIO()
            with redirect_stdout(out):
                code = gate.main(*paths)
            return code, out.getvalue()

    def test_a_clean_run_that_saw_enough_passes(self):
        self.assertEqual(self.run_gate([alert(10021, 'Low', '/x')])[0], 0)

    def test_a_medium_alert_fails_unless_accepted_on_its_path(self):
        self.assertEqual(self.run_gate([alert(40018, 'Medium', '/api/v1/a')])[0], 1)
        accepted = '40018 | /api/v1/a | X | a reason\n'
        self.assertEqual(self.run_gate([alert(40018, 'Medium', '/api/v1/a')], accepted=accepted)[0], 0)
        # The same alert on another path is new.
        self.assertEqual(self.run_gate([alert(40018, 'High', '/api/v1/b')], accepted=accepted)[0], 1)

    def test_a_run_whose_session_was_refused_fails(self):
        seen = dict(GOOD_SEEN, apiStatuses={'401': 240, '200': 9})
        code, out = self.run_gate([], seen)
        self.assertEqual(code, 1)
        self.assertIn('session refused', out)

    def test_an_active_scan_that_never_ran_or_ran_out_of_budget_fails(self):
        self.assertEqual(self.run_gate([], {k: v for k, v in GOOD_SEEN.items() if k != 'activeRules'})[0], 1)
        self.assertEqual(self.run_gate([], dict(GOOD_SEEN, activeMinutes=120))[0], 1)
        self.assertEqual(self.run_gate([], dict(GOOD_SEEN, activeRequests=10))[0], 1)

    def test_a_rule_cut_short_is_said(self):
        rules = [dict(GOOD_SEEN['activeRules'][0], status='Skipped, rule exceeded max time')]
        code, out = self.run_gate([], dict(GOOD_SEEN, activeRules=rules))
        self.assertEqual(code, 0)
        self.assertIn('::warning::active rule 40018', out)

    def test_a_malformed_acceptance_is_refused(self):
        with self.assertRaises(SystemExit):
            self.run_gate([], accepted='40018 | /x | no reason\n')


if __name__ == '__main__':
    unittest.main()
