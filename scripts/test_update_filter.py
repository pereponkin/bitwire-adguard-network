"""Fault-injection tests; no real network or published files are touched."""
import io
import ipaddress
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch
from urllib.error import HTTPError

import update_filter as m


class ResilientUpdateTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        root = Path(self.temp.name)
        self.filters = root / "filters"
        self.cache = root / "cache"
        self.ips = [str(ipaddress.ip_address(int(ipaddress.ip_address("192.0.2.0")) + i))
                    for i in range(1024)]
        self.categories = {
            "alpha": ("Alpha", ("https://example.test/a", "https://example.test/b")),
            "beta": ("Beta", ("https://example.test/c",)),
        }
        patcher = patch.object(m, "CATEGORIES", self.categories)
        patcher.start()
        self.addCleanup(patcher.stop)
        self.a, self.b = self.categories["alpha"][1]
        self.c = self.categories["beta"][1][0]
        self.feeds = {m.SOURCE: "\n".join(self.ips), self.a: self.ips[0],
                      self.b: self.ips[1], self.c: self.ips[2]}

    def download(self, url):
        data = self.feeds[url]
        if isinstance(data, Exception):
            raise data
        return data

    def run_update(self, downloader=None):
        return m.update_filters(self.filters, self.cache, downloader or self.download)

    def rules(self, name):
        return {line for line in (self.filters / f"{name}.txt").read_text().splitlines()
                if line.endswith("$network")}

    def assert_rules(self, name, *indices):
        self.assertEqual(self.rules(name), {f"{self.ips[i]}$network" for i in indices})

    def test_normal_and_one_source_503_with_warm_cache(self):
        self.assertEqual(self.run_update()["alpha"], "updated")
        self.assert_rules("alpha", 0, 1)
        self.feeds[self.b] = self.ips[3]
        self.feeds[self.c] = self.ips[4]
        calls = []

        def urlopen(url, timeout):
            if url == self.a:
                calls.append(url)
                raise HTTPError(url, 503, "injected outage", {}, None)
            return io.BytesIO(self.feeds[url].encode())

        with patch.object(m, "urlopen", side_effect=urlopen), patch.object(m.time, "sleep") as sleep:
            result = self.run_update(m.fetch)
        self.assertEqual(len(calls), 4)
        self.assertEqual([x.args[0] for x in sleep.call_args_list], [5, 15, 45])
        self.assertEqual(result["alpha"], "degraded")
        self.assertEqual(result["beta"], "updated")
        self.assert_rules("alpha", 0, 3)
        self.assert_rules("beta", 4)
        self.assertEqual(m.cache_path(self.cache, self.a).read_text(), self.ips[0])
        self.assertEqual(m.cache_path(self.cache, self.b).read_text(), self.ips[3])

    def test_cold_cache_one_source_down_publishes_partial(self):
        self.feeds[self.a] = RuntimeError("503")
        result = self.run_update()
        self.assertEqual(result["alpha"], "degraded")
        self.assert_rules("alpha", 1)
        self.assert_rules("beta", 2)
        self.assertFalse(m.cache_path(self.cache, self.a).exists())

    def test_all_category_sources_down_keeps_previous_and_updates_others(self):
        self.run_update()
        before = (self.filters / "alpha.txt").read_bytes()
        self.feeds[self.a] = self.feeds[self.b] = RuntimeError("503")
        self.feeds[self.c] = self.ips[5]
        for url in (self.a, self.b):
            m.cache_path(self.cache, url).unlink()
        result = self.run_update()
        self.assertEqual(result["alpha"], "preserved")
        self.assertEqual((self.filters / "alpha.txt").read_bytes(), before)
        self.assert_rules("beta", 5)

    def test_preserved_category_respects_new_full_exclusions(self):
        self.run_update()
        self.feeds[self.a] = self.feeds[self.b] = RuntimeError("503")
        self.feeds[m.SOURCE] = "\n".join(self.ips[1:])
        self.assertEqual(self.run_update()["alpha"], "preserved")
        self.assert_rules("alpha", 1)

    def test_corrupt_source_does_not_replace_cache(self):
        self.run_update()
        self.feeds[self.a] = "<html>error</html>"
        self.feeds[self.b] = self.ips[6]
        self.assertEqual(self.run_update()["alpha"], "degraded")
        self.assert_rules("alpha", 0, 6)
        self.assertEqual(m.cache_path(self.cache, self.a).read_text(), self.ips[0])

    def test_corrupt_cache_ignored_and_repaired(self):
        self.run_update()
        path = m.cache_path(self.cache, self.a)
        path.write_text("invalid")
        self.feeds[self.a] = RuntimeError("503")
        self.assertEqual(self.run_update()["alpha"], "degraded")
        self.assert_rules("alpha", 1)
        self.feeds[self.a] = self.ips[7]
        self.assertEqual(self.run_update()["alpha"], "updated")
        self.assertEqual(path.read_text(), self.ips[7])

    def test_full_source_outage_preserves_published_baseline(self):
        self.run_update()
        before = (self.filters / "bitwire-outbound.txt").read_bytes()
        m.cache_path(self.cache, m.SOURCE).unlink()
        self.feeds[m.SOURCE] = RuntimeError("503")
        self.feeds[self.c] = self.ips[8]
        self.assertEqual(self.run_update()["full"], "published")
        self.assertEqual((self.filters / "bitwire-outbound.txt").read_bytes(), before)
        self.assert_rules("beta", 8)

    def test_full_source_uses_cache_if_no_published_file(self):
        self.run_update()
        (self.filters / "bitwire-outbound.txt").unlink()
        self.feeds[m.SOURCE] = RuntimeError("503")
        self.assertEqual(self.run_update()["full"], "cached")
        self.assertEqual(len(self.rules("bitwire-outbound")), 1024)

    def test_no_full_baseline_fails_without_writing_filters(self):
        self.feeds[m.SOURCE] = RuntimeError("503")
        with self.assertRaisesRegex(RuntimeError, "No valid outbound list"):
            self.run_update()
        self.assertFalse(self.filters.exists())

    def test_category_without_any_data_skipped_not_empty(self):
        self.feeds[self.c] = RuntimeError("503")
        self.assertEqual(self.run_update()["beta"], "skipped")
        self.assertFalse((self.filters / "beta.txt").exists())
        self.assert_rules("alpha", 0, 1)

    def test_empty_intersection_keeps_previous(self):
        self.run_update()
        self.feeds[self.a] = self.feeds[self.b] = "203.0.113.1"
        self.assertEqual(self.run_update()["alpha"], "preserved")
        self.assert_rules("alpha", 0, 1)


if __name__ == "__main__":
    unittest.main(verbosity=2)
