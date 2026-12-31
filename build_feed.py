#!/usr/bin/env python3
"""Builds feed.json for the Patchwise app.

1. Downloads the CISA Known Exploited Vulnerabilities (KEV) catalog.
2. Keeps KEV entries that may concern the curated Windows programs in products.json.
3. Looks up each CVE's affected version ranges in the NVD API (cached between runs),
   because KEV itself lists no version ranges.
4. Refuses to publish when a CVE could not be looked up, or when the result lost far more than the
   published feed: an incomplete feed makes the app tell people at risk that nothing was found.
5. Writes one JSON file the app downloads. Only public data goes in; nothing comes from users.

Standard library only, so it runs on a plain GitHub Actions runner.
"""
from __future__ import annotations

import argparse
import datetime as dt
import json
import os
import re
import sys
import time
import urllib.error
import urllib.request

KEV_URLS = [
    "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json",
    "https://raw.githubusercontent.com/cisagov/kev-data/develop/known_exploited_vulnerabilities.json",
]
NVD_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0?cveId={cve}"
USER_AGENT = "patchwise-feed-builder/1.0"
CACHE_MAX_AGE_DAYS = 14
CACHE_SCHEMA = 3  # bump when extract_ranges changes so cached ranges are rebuilt
# The app only checks Windows programs. NVD lists phone and Mac editions under the same product name.
OTHER_PLATFORMS = {"android", "iphone_os", "ipados", "macos", "mac_os_x", "linux", "linux_kernel", "tizen", "windows_phone"}
# Compared with the published feed, for products that are in both. Day to day only a few entries change.
MAX_TOTAL_LOSS = 0.10
MAX_PRODUCT_LOSS = 0.50
MIN_PRODUCT_ENTRIES = 5  # below this, one corrected CVE is already half of a product
MIN_KEV_ENTRIES = 1000  # sanity check: the real catalog has well over this many


class FeedError(Exception):
    pass


def http_get_json(url: str, headers: dict | None = None, tries: int = 4, backoff: float = 8.0):
    last = None
    for attempt in range(tries):
        req = urllib.request.Request(url, headers={"User-Agent": USER_AGENT, **(headers or {})})
        try:
            with urllib.request.urlopen(req, timeout=60) as resp:
                return json.loads(resp.read().decode("utf-8"))
        except urllib.error.HTTPError as e:
            last = e
            if e.code not in (403, 429, 500, 502, 503, 504):
                raise
        except (urllib.error.URLError, TimeoutError, json.JSONDecodeError) as e:
            last = e
        time.sleep(backoff * (attempt + 1))
    raise FeedError(f"GET failed after {tries} tries: {url}: {last}")


def load_kev(fetch=http_get_json) -> dict:
    errors = []
    for url in KEV_URLS:
        try:
            data = fetch(url)
            if len(data.get("vulnerabilities", [])) < MIN_KEV_ENTRIES:
                raise FeedError(f"KEV from {url} looks truncated")
            return data
        except Exception as e:  # try the mirror
            errors.append(f"{url}: {e}")
    raise FeedError("Could not download KEV: " + " | ".join(errors))


def kev_candidates(kev: dict, products: list[dict]) -> dict[str, dict]:
    """CVE id -> KEV entry, for entries matching any product's kev rule."""
    out = {}
    for entry in kev.get("vulnerabilities", []):
        vendor = entry.get("vendorProject", "")
        product = entry.get("product", "")
        for p in products:
            for rule in p.get("kev", []):
                if re.search(rule["vendor"], vendor, re.I) and re.search(rule.get("product", ""), product, re.I):
                    out[entry["cveID"]] = entry
    return out


def split_cpe(criteria: str) -> list[str]:
    """Splits a CPE 2.3 formatted string on unescaped colons and removes escapes."""
    parts, cur, esc = [], [], False
    for ch in criteria:
        if esc:
            cur.append(ch)
            esc = False
        elif ch == "\\":
            esc = True
        elif ch == ":":
            parts.append("".join(cur))
            cur = []
        else:
            cur.append(ch)
    parts.append("".join(cur))
    return parts


def extract_ranges(nvd_item: dict) -> list[dict]:
    """Vulnerable CPE matches as {'cpe': 'vendor:product', range fields...}."""
    ranges = []
    for config in nvd_item.get("configurations", []) or []:
        for node in config.get("nodes", []) or []:
            for m in node.get("cpeMatch", []) or []:
                if not m.get("vulnerable"):
                    continue
                parts = split_cpe(m.get("criteria", ""))
                if len(parts) < 6 or parts[2] != "a":
                    continue
                edition, platform = (parts[9:11] + ["*", "*"])[:2]
                if platform.lower() in OTHER_PLATFORMS:
                    continue
                r = {"cpe": f"{parts[3]}:{parts[4]}".lower()}
                if edition not in ("*", "-", ""):
                    r["edition"] = edition.lower()
                for src, dst in (("versionStartIncluding", "startIncluding"), ("versionStartExcluding", "startExcluding"),
                                 ("versionEndIncluding", "endIncluding"), ("versionEndExcluding", "endExcluding")):
                    if m.get(src):
                        r[dst] = m[src]
                version = parts[5]
                if not any(k in r for k in ("startIncluding", "startExcluding", "endIncluding", "endExcluding")):
                    if version in ("*", "-", ""):
                        continue  # "all versions": can't judge an install, skip rather than flag everything
                    update = parts[6] if len(parts) > 6 else "*"
                    if update not in ("*", "-", ""):
                        continue  # e.g. jre:1.8.0:update_381 - Windows shows other version numbers; skip
                    r["exact"] = version
                ranges.append(r)
    return ranges


def matches_cpe(r: dict, cpes: set[str]) -> bool:
    """'vendor:product' takes every edition; 'vendor:product#esr' takes only that edition's ranges."""
    return r["cpe"] in cpes or ("edition" in r and f"{r['cpe']}#{r['edition']}" in cpes)


def usable_cache(hit: dict | None) -> bool:
    """Older builders also cached empty NVD replies, so an empty list only counts with the "found" mark."""
    return bool(hit) and hit.get("schema") == CACHE_SCHEMA and bool(hit.get("ranges") or hit.get("found"))


def nvd_ranges(cve: str, cache: dict, api_key: str | None, now: dt.datetime, fetch=http_get_json, sleep=time.sleep):
    hit = cache.get(cve)
    if usable_cache(hit):
        fetched = dt.datetime.fromisoformat(hit["fetchedAt"])
        if now - fetched < dt.timedelta(days=CACHE_MAX_AGE_DAYS):
            return hit["ranges"], False
    headers = {"apiKey": api_key} if api_key else {}
    data = fetch(NVD_URL.format(cve=cve), headers)
    sleep(0.8 if api_key else 6.5)  # NVD public rate limits
    item = next((v["cve"] for v in data.get("vulnerabilities") or [] if v.get("cve", {}).get("id") == cve), None)
    if item is None:
        raise FeedError("NVD answered without this CVE")
    ranges = extract_ranges(item)
    cache[cve] = {"fetchedAt": now.isoformat(), "schema": CACHE_SCHEMA, "found": True, "ranges": ranges}
    return ranges, True


def build(products_doc: dict, kev: dict, cache: dict, api_key: str | None, now: dt.datetime,
          fetch=http_get_json, sleep=time.sleep) -> tuple[dict, dict]:
    products = products_doc["products"]
    candidates = kev_candidates(kev, products)
    failures, missing, fetched = [], [], 0
    ranges_by_cve = {}
    for cve in sorted(candidates):
        try:
            ranges, was_fetched = nvd_ranges(cve, cache, api_key, now, fetch, sleep)
            fetched += was_fetched
            ranges_by_cve[cve] = ranges
        except Exception as e:
            failures.append(f"{cve}: {e}")
            if usable_cache(cache.get(cve)):  # stale cache beats nothing
                ranges_by_cve[cve] = cache[cve]["ranges"]
            else:
                missing.append(cve)

    attempted = len(candidates)
    if attempted and len(failures) > max(5, attempted // 2):
        raise FeedError(f"NVD lookups failed for {len(failures)} of {attempted} CVEs: {failures[:5]}")
    if missing:
        raise FeedError(f"No version data for {len(missing)} of {attempted} CVEs, not even in the cache: {missing[:10]}; {failures[:5]}")

    out_products = []
    unresolved = 0
    for p in products:
        cpes = {c.lower().replace("\\", "") for c in p.get("cpe", [])}
        vulns = []
        for cve, entry in candidates.items():
            affected = [{k: v for k, v in r.items() if k not in ("cpe", "edition")}
                        for r in ranges_by_cve.get(cve, []) if matches_cpe(r, cpes)]
            if not affected:
                continue
            vulns.append({
                "cve": cve,
                "title": entry.get("vulnerabilityName"),
                "description": entry.get("shortDescription"),
                "requiredAction": entry.get("requiredAction"),
                "dateAdded": entry.get("dateAdded"),
                "ransomware": str(entry.get("knownRansomwareCampaignUse", "")).lower() == "known",
                "affected": affected,
            })
        vulns.sort(key=lambda v: v["cve"])
        out_products.append({
            "id": p["id"],
            "name": p["name"],
            "displayNamePatterns": p["displayNamePatterns"],
            "excludePatterns": p.get("excludePatterns", []),
            "wingetId": p.get("wingetId"),
            "vulnerabilities": vulns,
        })
    for cve in candidates:
        if not ranges_by_cve.get(cve):
            unresolved += 1

    feed = {
        "schemaVersion": 1,
        "generatedAt": now.strftime("%Y-%m-%dT%H:%M:%SZ"),
        "kevCatalogVersion": kev.get("catalogVersion"),
        "source": "CISA KEV (CC0) + NVD CPE version ranges",
        "products": out_products,
    }
    stats = {
        "kevEntries": len(kev.get("vulnerabilities", [])),
        "candidates": attempted,
        "nvdFetched": fetched,
        "nvdFailures": len(failures),
        "withoutVersionRanges": unresolved,
        "productsWithFindings": sum(1 for p in out_products if p["vulnerabilities"]),
        "vulnerabilityEntries": sum(len(p["vulnerabilities"]) for p in out_products),
    }
    return feed, stats


def validate(feed: dict, now: dt.datetime, max_age_hours: float) -> list[str]:
    problems = []
    if feed.get("schemaVersion") != 1:
        problems.append("schemaVersion must be 1")
    try:
        gen = dt.datetime.strptime(feed["generatedAt"], "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=dt.timezone.utc)
        if now - gen > dt.timedelta(hours=max_age_hours):
            problems.append(f"feed is older than {max_age_hours} hours")
    except (KeyError, ValueError):
        problems.append("generatedAt missing or malformed")
    ids = set()
    for p in feed.get("products", []):
        if not p.get("id") or p["id"] in ids:
            problems.append(f"bad or duplicate product id {p.get('id')!r}")
        ids.add(p.get("id"))
        for pat in p.get("displayNamePatterns", []) + p.get("excludePatterns", []):
            try:
                re.compile(pat)
            except re.error:
                problems.append(f"{p['id']}: bad pattern {pat!r}")
        wid = p.get("wingetId")
        if wid is not None and not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9.\-_+]{0,127}", wid):
            problems.append(f"{p['id']}: bad wingetId {wid!r}")
        for v in p.get("vulnerabilities", []):
            if not re.fullmatch(r"CVE-\d{4}-\d{4,}", v.get("cve", "")):
                problems.append(f"{p['id']}: bad CVE id {v.get('cve')!r}")
            if not v.get("affected"):
                problems.append(f"{p['id']} {v.get('cve')}: no affected ranges")
    if not feed.get("products"):
        problems.append("no products")
    return problems


def losses(feed: dict, previous: dict | None, allow_drop: bool = False) -> list[str]:
    """Why this feed must not replace the published one. allow_drop accepts a smaller feed, never an empty one."""
    def counts(f):
        return {p["id"]: len(p["vulnerabilities"]) for p in f["products"]}

    new = counts(feed)
    if not sum(new.values()):
        return ["no vulnerabilities at all"]
    if allow_drop:
        return []
    if not previous:
        return ["the published feed could not be read, so there is nothing to compare with"]

    old = {i: n for i, n in counts(previous).items() if i in new}  # a product taken off the list is not a loss
    problems = []
    before, after = sum(old.values()), sum(new[i] for i in old)
    if after < before * (1 - MAX_TOTAL_LOSS):
        problems.append(f"vulnerabilities fell from {before} to {after}")
    for i, n in old.items():
        if n >= MIN_PRODUCT_ENTRIES and new[i] < n * (1 - MAX_PRODUCT_LOSS):
            problems.append(f"{i}: vulnerabilities fell from {n} to {new[i]}")
    return problems


def read_feed(path: str) -> dict | None:
    try:
        with open(path, encoding="utf-8") as f:
            feed = json.load(f)
        return feed if feed.get("products") else None
    except (OSError, ValueError, AttributeError):
        return None


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--products", required=True)
    ap.add_argument("--cache", required=True, help="NVD range cache (JSON), read and updated")
    ap.add_argument("--out", required=True)
    ap.add_argument("--previous", required=True, help="the feed that is published now, to notice lost data")
    ap.add_argument("--allow-drop", action="store_true", help="accept a much smaller feed on purpose (never an empty one)")
    ap.add_argument("--stats", help="optional stats JSON output")
    args = ap.parse_args(argv)

    now = dt.datetime.now(dt.timezone.utc).replace(microsecond=0)
    with open(args.products, encoding="utf-8") as f:
        products_doc = json.load(f)
    cache = {}
    if os.path.exists(args.cache):
        with open(args.cache, encoding="utf-8") as f:
            cache = json.load(f)

    try:
        kev = load_kev()
        feed, stats = build(products_doc, kev, cache, os.environ.get("NVD_API_KEY") or None, now)
    finally:
        os.makedirs(os.path.dirname(os.path.abspath(args.cache)), exist_ok=True)
        with open(args.cache, "w", encoding="utf-8") as f:
            json.dump(cache, f, indent=1, sort_keys=True)

    problems = validate(feed, now, max_age_hours=2) + losses(feed, read_feed(args.previous), args.allow_drop)
    if problems:
        print("Feed validation failed:\n- " + "\n- ".join(problems), file=sys.stderr)
        return 1

    os.makedirs(os.path.dirname(os.path.abspath(args.out)), exist_ok=True)
    with open(args.out, "w", encoding="utf-8") as f:
        json.dump(feed, f, indent=1, ensure_ascii=False)
    if args.stats:
        with open(args.stats, "w", encoding="utf-8") as f:
            json.dump(stats, f, indent=1)
    print(json.dumps(stats, indent=1))
    return 0


if __name__ == "__main__":
    sys.exit(main())
