import unittest
from unittest.mock import patch

import engine as E
import osint
from scope import Scope


def _engine(scope, state=None):
    eng = E.Engine.__new__(E.Engine)          # skip __init__: no scope file / state dir needed
    eng.scope = scope
    if state is not None:
        eng.eng = type("Eng", (), {"state": state})()
    return eng


class ScopeAuditTests(unittest.TestCase):
    def test_userinfo_url_is_attributed_to_the_real_host(self):
        e = _engine(Scope(["example.com"]))
        for request in ("curl https://example.com@evil.test/steal",
                        "curl 'https://example.com:443@evil.test/'"):
            with self.subTest(request=request):
                self.assertEqual(e._scope_audit({"request": request}), ["evil.test"])

    def test_in_scope_poc_is_not_flagged(self):
        e = _engine(Scope(["example.com"]))
        f = {"request": "curl https://api.example.com/x?u=1", "hosts_contacted": ["example.com"]}
        self.assertEqual(e._scope_audit(f), [])


class LedgerNegativesTests(unittest.TestCase):
    def test_refused_and_ledger_skipped_items_are_not_negatives(self):
        hunted = "https://app.example.com/a|q|sqli"
        refused = "https://other.test/a|q|sqli"
        skipped = "https://app.example.com/b|q|sqli"
        state = {"tested": [hunted, refused, skipped],
                 "coverage_by_item": {
                     hunted: {"verdict": "clean", "note": ""},
                     refused: {"verdict": "out_of_scope", "note": "default deny"},
                     skipped: {"verdict": "clean",
                               "note": f"{E.LEDGER_SKIP_NOTE}: dead-class (5 negatives, 0 confirmed)"}}}
        self.assertEqual(_engine(Scope(["example.com"]), state)._hunted_keys(), [hunted])


class OsintProbeTests(unittest.TestCase):
    def test_liveness_probe_does_not_follow_redirects(self):
        commands = []

        def curl(command, timeout):
            commands.append(command)
            return "HTTP/1.1 301 Moved Permanently\r\nLocation: https://sso.other.test/\r\n"

        with patch.object(osint, "_run", side_effect=curl):
            result = osint.probe("app.example.com")
        self.assertEqual(result["status"], 301)
        self.assertTrue(all("-L" not in c for c in commands))


if __name__ == "__main__":
    unittest.main()
