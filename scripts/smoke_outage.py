"""Replay a real validated feed snapshot with one configured source unavailable.

Only temporary copies are modified. No upstream network traffic is generated.
"""
import argparse
import shutil
import tempfile
from pathlib import Path
from urllib.error import HTTPError

import update_filter as m


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--cache-dir", type=Path, required=True)
    args = parser.parse_args()
    urls = [m.SOURCE] + [url for _, sources in m.CATEGORIES.values() for url in sources]
    missing = [url for url in urls if not m.cache_path(args.cache_dir, url).is_file()]
    if missing:
        print(f"SKIPPED real snapshot smoke: incomplete cache ({missing})")
        return
    failed = m.CATEGORIES["c2"][1][0]
    with tempfile.TemporaryDirectory() as directory:
        root = Path(directory)
        cache = root / "cache"
        filters = root / "filters"
        shutil.copytree(args.cache_dir, cache)
        shutil.copytree(m.FILTERS, filters)

        def replay(url):
            if url == failed:
                raise HTTPError(url, 503, "simulated outage", {}, None)
            return m.read_bounded(m.cache_path(args.cache_dir, url))

        print(f"SIMULATED HTTP 503: {failed}")
        normal = m.update_filters(filters, cache, lambda url: m.read_bounded(m.cache_path(args.cache_dir, url)))
        assert all(normal[name] == "updated" for name in m.CATEGORIES), normal
        baseline = {path.name: path.read_bytes() for path in filters.glob("*.txt")}
        warm = m.update_filters(filters, cache, replay)
        assert warm["full"] == "fresh" and warm["c2"] == "degraded", warm
        assert all(warm[name] == "updated" for name in m.CATEGORIES if name != "c2"), warm
        assert all((filters / name).read_bytes() == data for name, data in baseline.items()), \
            "Warm-cache simulation changed a filter despite identical source data"
        print("PASS actual-source outage with warm cache; every rule retained, other categories updated")

        # Cold-cache test: no failed-feed copy, other real snapshots still available.
        m.cache_path(cache, failed).unlink()
        cold = m.update_filters(filters, cache, replay)
        assert cold["c2"] == "degraded", cold
        assert all(cold[name] == "updated" for name in m.CATEGORIES if name != "c2"), cold
        full = m.outbound_addresses(m.read_bounded(m.cache_path(args.cache_dir, m.SOURCE)))
        remaining = set()
        for url in m.CATEGORIES["c2"][1][1:]:
            remaining.update(m.category_addresses(m.read_bounded(m.cache_path(args.cache_dir, url)), url))
        expected = remaining & full
        assert expected, "No addresses from the surviving real C2 feeds"
        actual = m.published_addresses(filters / "c2.txt", m.category_header(*m.CATEGORIES["c2"]))
        assert actual == expected, "Cold-cache output does not equal the surviving sources"
        print(f"PASS actual-source outage without cache; published {len(actual)} rules from surviving feeds in temporary snapshot")


if __name__ == "__main__":
    main()
