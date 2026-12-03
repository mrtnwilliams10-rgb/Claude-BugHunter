"""Wiring spa_recon's find-step into `cbh recon`.

`cbh recon` only did a one-GET-per-host liveness probe, so against an SPA (or a
Cloudflare-walled host) its ranked surface came back as "no class match" — the real
endpoints live in the JS bundles. These lock in the integration: the manifest now
carries SPA-mined endpoints and client-side secrets, the find-step reports honestly
when a seed is WAF-blocked instead of counting sitemap spam as a successful mine, and
build_manifest stays back-compat for callers that pass neither.
"""
import sys
import unittest
from pathlib import Path
from unittest.mock import patch

from cbh import cli

# engine/ modules import flat (same as the repo's own tests); put it on the path.
ENGINE_DIR = str(Path(cli.REPO_ROOT) / "engine")
if ENGINE_DIR not in sys.path:
    sys.path.insert(0, ENGINE_DIR)


class SeedBlockedGuardTests(unittest.TestCase):
    def test_empty_body_is_blocked(self):
        import recon
        self.assertTrue(recon._seed_blocked("", {"server": "cloudflare"}))
        self.assertTrue(recon._seed_blocked("   \n ", {"server": "cloudflare"}))

    def test_cloudflare_challenge_is_blocked(self):
        import recon
        html = "<title>Attention Required! | Cloudflare</title>"
        self.assertTrue(recon._seed_blocked(html, {"server": "cloudflare"}))

    def test_real_page_is_not_blocked(self):
        import recon
        html = "<html><head><title>App</title></head><body>...</body></html>"
        self.assertFalse(recon._seed_blocked(html, {"server": "nginx"}))


class PathPriorityTests(unittest.TestCase):
    def test_api_and_auth_paths_are_p1(self):
        for url in ("https://x.example.test/api/v2/users",
                    "https://x.example.test/login",
                    "https://x.example.test/oauth/token",
                    "https://x.example.test/v3/orders"):
            with self.subTest(url=url):
                self.assertEqual(cli._path_priority(url), "P1")

    def test_marketing_paths_are_p2(self):
        for url in ("https://x.example.test/blog/post",
                    "https://x.example.test/pricing"):
            with self.subTest(url=url):
                self.assertEqual(cli._path_priority(url), "P2")


class SecretMappingTests(unittest.TestCase):
    def test_spa_secret_maps_to_manifest_shape(self):
        item = {"url": "https://x.example.test/app.js", "source": "secret",
                "vuln_class": "info-leak", "note": "AWS access key exposed in client-side JS",
                "evidence": "AWS access key = AKIA12…wxyz (in ...)"}
        out = cli._secret_to_manifest(item)
        self.assertEqual(out["pattern"], "AWS access key")
        self.assertEqual(out["source"], "https://x.example.test/app.js")
        self.assertEqual(set(out.keys()), {"pattern", "severity", "category", "source"})


class BuildManifestMergeTests(unittest.TestCase):
    def test_extra_ranked_and_secrets_fold_in(self):
        live = [{"host": "www.example.test", "url": "https://www.example.test/",
                 "code": 200, "server": "nginx", "title": "", "blocked": False}]
        resolved = {"www.example.test": ["203.0.113.1"]}
        extra = [{"url": "https://api.example.test/v2/orders", "host": "api.example.test",
                  "bug_classes": ["hunt-idor"], "priority": "P1",
                  "rationale": "mined endpoint (SPA JS/HTML find-step)"}]
        secrets = [{"pattern": "JWT", "severity": "high",
                    "category": "client-side-secret", "source": "https://x/app.js"}]
        m = cli.build_manifest("example.test", set(resolved), resolved, live,
                               extra_ranked=extra, secrets=secrets)
        urls = [r["url"] for r in m["ranked_surface"]]
        self.assertIn("https://api.example.test/v2/orders", urls)
        self.assertEqual(m["ranked_surface"][0]["priority"], "P1")   # P1 sorts first
        self.assertEqual(m["secrets"], secrets)

    def test_backcompat_without_new_args(self):
        m = cli.build_manifest("example.test", set(), {}, [])
        self.assertEqual(m["secrets"], [])
        self.assertEqual(m["ranked_surface"], [])


class ReconSpaFindTests(unittest.TestCase):
    def test_shapes_endpoints_and_secrets(self):
        mined = (
            [{"url": "https://api.example.test/v2/orders", "param": "", "source": "js/html"},
             {"url": "https://api.example.test/app.js", "source": "secret",
              "vuln_class": "info-leak", "note": "JWT exposed in client-side JS",
              "evidence": "JWT = eyJ…abcd (in ...)"}],
            [],  # oos
        )
        with patch("recon.spa_recon", return_value=mined):
            extra_ranked, secrets = cli.recon_spa_find(
                "example.test", ["https://api.example.test/"])
        self.assertEqual(len(extra_ranked), 1)
        self.assertEqual(extra_ranked[0]["url"], "https://api.example.test/v2/orders")
        self.assertEqual(extra_ranked[0]["priority"], "P1")
        self.assertTrue(extra_ranked[0]["bug_classes"])
        self.assertEqual(len(secrets), 1)
        self.assertEqual(secrets[0]["pattern"], "JWT")

    def test_failure_is_swallowed(self):
        with patch("recon.spa_recon", side_effect=RuntimeError("boom")):
            extra_ranked, secrets = cli.recon_spa_find(
                "example.test", ["https://api.example.test/"])
        self.assertEqual((extra_ranked, secrets), ([], []))


if __name__ == "__main__":
    unittest.main()
