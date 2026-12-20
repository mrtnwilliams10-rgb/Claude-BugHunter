"""Recon must never follow a redirect off scope, and must not read a login
redirect as a broken-auth finding.

Two real local HTTP servers stand in for an in-scope host ("localhost") and an
out-of-scope one ("127.0.0.1"): same machine, different hosts as far as scope
is concerned.
"""
import json
import os
import threading
import unittest
from http.server import BaseHTTPRequestHandler, HTTPServer
from unittest.mock import Mock, patch

import recon
from scope import Scope

_NO_PROXY = {"no_proxy": "localhost,127.0.0.1", "NO_PROXY": "localhost,127.0.0.1"}


def _server(routes, hits):
    """routes: path -> (status, headers, body). Every request path is appended to hits."""
    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):
            hits.append(self.path)
            status, headers, body = routes.get(self.path.split("?")[0], (404, {}, ""))
            self.send_response(status)
            for k, v in headers.items():
                self.send_header(k, v)
            data = body.encode()
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

        def log_message(self, *args):
            pass

    srv = HTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv


class ScopedRedirectTests(unittest.TestCase):
    def setUp(self):
        self.oos_hits, self.in_hits = [], []
        self.oos = _server({"/": (200, {}, "<title>third party</title>")}, self.oos_hits)
        oos_url = f"http://127.0.0.1:{self.oos.server_port}/"
        self.ins = _server({
            "/offsite": (302, {"Location": oos_url}, ""),
            "/onsite": (302, {"Location": "/landing"}, ""),
            "/landing": (200, {}, "landed"),
        }, self.in_hits)
        self.base = f"http://localhost:{self.ins.server_port}"
        self.scope = Scope(["localhost"], seeds=[self.base + "/"])
        env = patch.dict(os.environ, _NO_PROXY)
        env.start()
        self.addCleanup(env.stop)

    def tearDown(self):
        for s in (self.ins, self.oos):
            s.shutdown()
            s.server_close()

    def test_get_follows_in_scope_redirects_only(self):
        body, final, _ = recon._get(self.base + "/onsite", timeout=5, scope=self.scope)
        self.assertEqual((body, final), ("landed", self.base + "/landing"))
        _, final, _ = recon._get(self.base + "/offsite", timeout=5, scope=self.scope)
        self.assertEqual(final, self.base + "/offsite")
        self.assertEqual(self.oos_hits, [])

    def test_probe_follows_in_scope_redirects_only(self):
        code, body = recon._probe(self.base + "/onsite", timeout=5, scope=self.scope)
        self.assertEqual((code, body.strip()), (200, "landed"))
        code, _ = recon._probe(self.base + "/offsite", timeout=5, scope=self.scope)
        self.assertEqual(code, 302)
        self.assertEqual(self.oos_hits, [])

    def test_no_scope_means_no_redirects(self):
        code, _ = recon._probe(self.base + "/onsite", timeout=5)
        self.assertEqual(code, 302)
        self.assertNotIn("/landing", self.in_hits)


class AuthSweepRedirectTests(unittest.TestCase):
    def test_login_redirect_is_enforcement_not_a_finding(self):
        hits = []
        srv = _server({"/api/me": (302, {"Location": "/login"}, ""),
                       "/login": (200, {}, "<form>sign in</form>")}, hits)
        try:
            with patch.dict(os.environ, _NO_PROXY):
                spec = {"security": [{"cookie": []}], "paths": {"/api/me": {"get": {}}}}
                broken = recon.auth_enforcement_sweep(
                    spec, f"http://localhost:{srv.server_port}", log=Mock())
        finally:
            srv.shutdown()
            srv.server_close()
        self.assertEqual(broken, [])
        self.assertEqual(hits, ["/api/me"])

    def test_spec_path_cannot_retarget_the_sweep(self):
        scope = Scope(["example.test"])
        spec = {"security": [{"k": []}], "paths": {"@evil.test/x": {"get": {}}}}
        with patch.object(recon, "_urlopen_noredirect", return_value=Mock(status=200)) as req:
            broken = recon.auth_enforcement_sweep(spec, "https://example.test", log=Mock(),
                                                  scope=scope)
        self.assertEqual((broken, req.call_count), ([], 0))


class PlatformReconScopeTests(unittest.TestCase):
    def test_oauth_endpoints_on_other_hosts_are_not_surfaced(self):
        meta = {"issuer": "https://login.idp.test",
                "authorization_endpoint": "https://login.idp.test/authorize",
                "token_endpoint": "https://app.example.test/oauth/token"}

        def probe(url, timeout=12, scope=None):
            return (200, json.dumps(meta)) if "openid-configuration" in url else (404, "")

        scope = Scope(["example.test"], seeds=["https://app.example.test/"])
        with patch.object(recon, "_probe", side_effect=probe):
            items = recon.platform_recon(scope, log=Mock())
        urls = [i["url"] for i in items if i["vuln_class"] == "oauth"]
        self.assertEqual(urls, ["https://app.example.test/oauth/token"])


if __name__ == "__main__":
    unittest.main()
