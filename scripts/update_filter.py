"""Convert bitwire's outbound IP list into AdGuard network rules."""

import argparse
import hashlib
import ipaddress
import sys
import tempfile
import time
from http.client import IncompleteRead
from pathlib import Path
from urllib.error import HTTPError, URLError
from urllib.request import urlopen


SOURCE = "https://raw.githubusercontent.com/bitwire-it/ipblocklist/main/outbound.txt"
FILTERS = Path(__file__).resolve().parents[1] / "filters"
MAX_SOURCE_BYTES = 20_000_000
MAX_ADDRESSES = 500_000
HEADER = """! Title: bitwire outbound IP blocklist for AdGuard
! Description: Network rules derived from bitwire-it/ipblocklist outbound.txt.
! Homepage: https://github.com/bitwire-it/ipblocklist
! Source: https://raw.githubusercontent.com/bitwire-it/ipblocklist/main/outbound.txt
! License: CC BY-NC-SA 4.0 (https://creativecommons.org/licenses/by-nc-sa/4.0/)
! Expires: 2 hours
! Requires AdGuard for Windows, Mac, or Android; add as a content-blocking filter.
"""
CATEGORIES = {
    "tor-exits": (
        "Tor exit nodes",
        (
            "https://raw.githubusercontent.com/CriticalPathSecurity/Public-Intelligence-Feeds/refs/heads/master/tor-exit.txt",
            "https://raw.githubusercontent.com/SecOps-Institute/Tor-IP-Addresses/master/tor-exit-nodes.lst",
            "https://secureupdates.checkpoint.com/IP-list/TOR.txt",
            "https://raw.githubusercontent.com/borestad/firehol-mirror/refs/heads/main/tor_exits.ipset",
            "https://raw.githubusercontent.com/borestad/firehol-mirror/refs/heads/main/iblocklist_onion_router.netset",
        ),
    ),
    "c2": (
        "Possible command-and-control servers",
        (
            "https://raw.githubusercontent.com/CriticalPathSecurity/Public-Intelligence-Feeds/refs/heads/master/cps_cobaltstrike_ip.txt",
            "https://raw.githubusercontent.com/drb-ra/C2IntelFeeds/refs/heads/master/feeds/IPC2s.csv",
            "https://raw.githubusercontent.com/drb-ra/C2IntelFeeds/refs/heads/master/feeds/IPC2s-90day.csv",
        ),
    ),
    "compromised": (
        "Reported compromised hosts",
        (
            "https://raw.githubusercontent.com/borestad/firehol-mirror/refs/heads/main/et_compromised.ipset",
            "https://rules.emergingthreats.net/open/suricata/rules/compromised-ips.txt",
        ),
    ),
    "tunnels": (
        "Tunnels and proxies",
        ("https://raw.githubusercontent.com/ShadowWhisperer/IPs/master/Lists/Tunnels",),
    ),
}


def fetch(url: str) -> str:
    """Download a bounded UTF-8 source list, retrying transient failures."""
    delays = (5, 15, 45)
    for attempt in range(len(delays) + 1):
        try:
            with urlopen(url, timeout=60) as response:
                data = response.read(MAX_SOURCE_BYTES + 1)
            break
        except HTTPError as error:
            status = error.code
            error.close()
            if status not in {408, 429, 500, 502, 503, 504}:
                raise RuntimeError(f"Download failed: {url}: {error}") from error
            failure = error
        except (URLError, TimeoutError, ConnectionError, IncompleteRead) as error:
            failure = error

        if attempt == len(delays):
            raise RuntimeError(f"Download failed after {attempt + 1} attempts: {url}: {failure}") from failure
        delay = delays[attempt]
        print(f"Download attempt {attempt + 1} failed: {url}: {failure}; retrying in {delay}s", file=sys.stderr, flush=True)
        time.sleep(delay)

    if len(data) > MAX_SOURCE_BYTES:
        raise ValueError(f"Source exceeds download size limit: {url}")
    return data.decode("utf-8")


def outbound_addresses(source: str) -> set[ipaddress.IPv4Address | ipaddress.IPv6Address]:
    """Validate and expand the upstream aggregate list."""
    networks = []
    address_count = 0
    for line_number, raw_line in enumerate(source.splitlines(), start=1):
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        try:
            network = ipaddress.ip_network(line, strict=True)
        except ValueError as error:
            raise ValueError(f"Invalid source line {line_number}: {line}") from error
        address_count += network.num_addresses
        if address_count > MAX_ADDRESSES:
            raise ValueError(f"Source expands to more than {MAX_ADDRESSES} addresses")
        networks.append(network)

    if len(networks) < 1_000:
        raise ValueError(f"Source has only {len(networks)} entries; refusing to publish")

    addresses = set()
    for network in networks:
        addresses.update(network)
    return addresses


def category_addresses(source: str, url: str) -> set[ipaddress.IPv4Address | ipaddress.IPv6Address]:
    """Read addresses from a selected original source."""
    addresses = set()
    for line_number, raw_line in enumerate(source.splitlines(), start=1):
        line = raw_line.split("#", 1)[0].strip()
        if not line:
            continue
        tokens = [line.split(",", 1)[0]] if url.endswith(".csv") else line.split()
        for token in tokens:
            address = token.replace("[", "", 1).replace("]", "", 1) if token.startswith("[") else token
            try:
                network = ipaddress.ip_network(address, strict=False)
            except ValueError as error:
                raise ValueError(f"Invalid {url} line {line_number}: {token}") from error
            if network.num_addresses > MAX_ADDRESSES:
                raise ValueError(f"Network too large in {url} line {line_number}: {token}")
            addresses.update(network)
            if len(addresses) > MAX_ADDRESSES:
                raise ValueError(f"Category source has more than {MAX_ADDRESSES} addresses: {url}")
    if not addresses:
        raise ValueError(f"Category source is empty: {url}")
    return addresses


def render(addresses: set[ipaddress.IPv4Address | ipaddress.IPv6Address], header: str) -> str:
    """Format exact addresses as AdGuard network rules."""
    rules = (
        f"[{address.compressed}]$network" if address.version == 6 else f"{address}$network"
        for address in sorted(addresses, key=lambda address: (address.version, int(address)))
    )
    return header + "\n".join(rules) + "\n"


def write_filter(path: Path, content: str) -> None:
    """Write a filter only when its contents change."""
    path.parent.mkdir(parents=True, exist_ok=True)
    if not path.exists() or path.read_text(encoding="utf-8") != content:
        atomic_write(path, content)


def convert(source: str) -> str:
    """Validate and expand the source into deterministic AdGuard rules."""
    return render(outbound_addresses(source), HEADER)


def atomic_write(path: Path, content: str) -> None:
    """Replace a file atomically, so a failed write cannot corrupt its old contents."""
    path.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.NamedTemporaryFile(mode="w", encoding="utf-8", newline="\n",
                                     dir=path.parent, delete=False) as handle:
        temporary = Path(handle.name)
        try:
            handle.write(content)
            handle.close()
            temporary.replace(path)
        finally:
            temporary.unlink(missing_ok=True)


def cache_path(cache_dir: Path, url: str) -> Path:
    return cache_dir / (hashlib.sha256(url.encode("utf-8")).hexdigest() + ".txt")


def read_bounded(path: Path) -> str:
    with path.open("rb") as handle:
        data = handle.read(MAX_SOURCE_BYTES + 1)
    if len(data) > MAX_SOURCE_BYTES:
        raise ValueError(f"Cached source exceeds size limit: {path}")
    return data.decode("utf-8")


def load_source(url, parser, cache_dir, downloader):
    """Return validated addresses and provenance: fresh, cached, or missing."""
    path = cache_path(cache_dir, url)
    try:
        raw = downloader(url)
        addresses = parser(raw)
    except (RuntimeError, ValueError, OSError, IncompleteRead) as error:
        print(f"WARNING source failed: {url}: {error}", flush=True)
    else:
        try:
            if not path.exists() or read_bounded(path) != raw:
                atomic_write(path, raw)
        except (OSError, ValueError) as error:
            # An invalid existing cache can be replaced by the validated response.
            try:
                atomic_write(path, raw)
            except OSError as write_error:
                print(f"WARNING cache write failed: {url}: {write_error}", flush=True)
        print(f"FRESH {url}: {len(addresses)} addresses", flush=True)
        return addresses, "fresh"

    try:
        addresses = parser(read_bounded(path))
    except (OSError, ValueError) as error:
        print(f"MISSING {url}: no valid cache ({error})", flush=True)
        return set(), "missing"
    print(f"CACHED {url}: {len(addresses)} addresses", flush=True)
    return addresses, "cached"


def published_addresses(path: Path, header: str, minimum: int = 0):
    """Load only our own exact-IP rule format for last-published fallback."""
    try:
        raw = read_bounded(path)
        if not raw.startswith(header):
            raise ValueError("unexpected filter header")
        addresses = set()
        for line in raw[len(header):].splitlines():
            if not line:
                continue
            if not line.endswith("$network"):
                raise ValueError(f"invalid published rule: {line}")
            value = line.removesuffix("$network")
            if value.startswith("[") and value.endswith("]"):
                value = value[1:-1]
            addresses.add(ipaddress.ip_address(value))
            if len(addresses) > MAX_ADDRESSES:
                raise ValueError("too many published rules")
        if len(addresses) < minimum:
            raise ValueError("too few published rules")
        return addresses
    except (OSError, ValueError) as error:
        print(f"WARNING no valid published fallback: {path}: {error}", flush=True)
        return None


def category_header(title, urls):
    return (
        f"! Title: bitwire outbound — {title}\n"
        f"! Description: Source-based subset of bitwire-it/ipblocklist outbound.txt.\n"
        f"! Homepage: https://github.com/bitwire-it/ipblocklist\n"
        f"! Source: {SOURCE}\n"
        + "".join(f"! Category source: {url}\n" for url in urls)
        + "! License: CC BY-NC-SA 4.0 (https://creativecommons.org/licenses/by-nc-sa/4.0/)\n"
        + "! Expires: 2 hours\n"
    )


def update_filters(filters: Path, cache_dir: Path, downloader=fetch):
    """Update independent categories; never publish an unvalidated feed."""
    full_path = filters / "bitwire-outbound.txt"
    full, full_status = load_source(SOURCE, outbound_addresses, cache_dir, downloader)
    if full_status != "fresh":
        # The published full list can be newer than a restored Actions cache.
        previous = published_addresses(full_path, HEADER, minimum=1000)
        if previous is not None:
            full = previous
            full_status = "published"
        elif not full:
            raise RuntimeError("No valid outbound list (live, cached or published); cannot apply exclusions")
    write_filter(full_path, render(full, HEADER))
    print(f"Full filter: {len(full)} network rules ({full_status})", flush=True)

    result = {}
    for name, (title, urls) in CATEGORIES.items():
        addresses = set()
        states = []
        for url in urls:
            source, status = load_source(
                url, lambda raw: category_addresses(raw, url), cache_dir, downloader
            )
            addresses.update(source)
            states.append(status)
        addresses.intersection_update(full)
        path = filters / f"{name}.txt"
        header = category_header(title, urls)
        counts = ", ".join(f"{state}={states.count(state)}" for state in ("fresh", "cached", "missing"))
        if "fresh" not in states:
            previous = published_addresses(path, header)
            if previous is not None:
                # Preserve prior coverage except IPs now excluded by the aggregate.
                addresses = previous & full
                write_filter(path, render(addresses, header))
                result[name] = "preserved"
                print(f"PRESERVED {title}: {len(addresses)} network rules ({counts}); applied current exclusions", flush=True)
                continue
        if not addresses:
            # An empty intersection is not evidence that a failing feed has no IPs.
            previous = published_addresses(path, header)
            if previous is not None:
                addresses = previous & full
                write_filter(path, render(addresses, header))
                result[name] = "preserved"
                print(f"PRESERVED {title}: {len(addresses)} network rules ({counts}); empty intersection", flush=True)
            else:
                result[name] = "skipped"
                print(f"SKIPPED {title}: no usable addresses or valid previous filter ({counts})", flush=True)
            continue
        write_filter(path, render(addresses, header))
        result[name] = "updated" if all(state == "fresh" for state in states) else "degraded"
        print(f"{title}: {len(addresses)} network rules ({counts}; {result[name]})", flush=True)
    return {"full": full_status, **result}


def main() -> None:
    """Fetch the current sources and update the generated filters."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--input", type=Path, help="Local source file for validation")
    parser.add_argument("--cache-dir", type=Path, default=FILTERS.parent / ".source-cache",
                        help="Directory holding the last validated response per source")
    args = parser.parse_args()
    if args.input:
        full = outbound_addresses(args.input.read_text(encoding="utf-8"))
        write_filter(FILTERS / "bitwire-outbound.txt", render(full, HEADER))
        print(f"Full filter: {len(full)} network rules")
        return
    update_filters(FILTERS, args.cache_dir)


if __name__ == "__main__":
    main()
