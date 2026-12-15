import threading
import time
import unittest
import os
import sys
from unittest.mock import patch

sys.path.insert(0, os.path.dirname(__file__))
import recon


class ReconParallelTests(unittest.TestCase):
    def test_parallel_get_fetches_distinct_urls_concurrently(self):
        lock = threading.Lock()
        active = 0
        peak = 0

        def slow_get(url, timeout=20):
            nonlocal active, peak
            with lock:
                active += 1
                peak = max(peak, active)
            time.sleep(0.08)
            with lock:
                active -= 1
            return f"body:{url}", url, {}

        urls = ["https://example.test/a.js", "https://example.test/b.js",
                "https://example.test/c.js", "https://example.test/a.js"]

        started = time.monotonic()
        with patch.object(recon, "_get", side_effect=slow_get):
            fetched = recon._parallel_get(urls, max_workers=4)
        elapsed = time.monotonic() - started

        self.assertGreaterEqual(peak, 2)
        self.assertLess(elapsed, 0.28)
        self.assertEqual([row[0] for row in fetched], [
            "https://example.test/a.js",
            "https://example.test/b.js",
            "https://example.test/c.js",
        ])
