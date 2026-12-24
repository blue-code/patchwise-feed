import datetime as dt
import json
import os
import sys
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
import build_feed as bf  # noqa: E402

NOW = dt.datetime(2026, 12, 23, 0, 0, tzinfo=dt.timezone.utc)


def kev(entries):
    filler = [{"cveID": f"CVE-2000-{i:04d}", "vendorProject": "Other", "product": "Thing"} for i in range(1000, 2100)]
    return {"catalogVersion": "2026.12.22", "vulnerabilities": entries + filler}


CHROME_KEV = {"cveID": "CVE-2025-1111", "vendorProject": "Google", "product": "Chromium V8",
              "vulnerabilityName": "Google Chromium V8 Type Confusion", "shortDescription": "desc",
              "requiredAction": "Apply updates", "dateAdded": "2025-03-01", "knownRansomwareCampaignUse": "Known"}
SEVENZIP_KEV = {"cveID": "CVE-2025-2222", "vendorProject": "7-Zip", "product": "7-Zip",
                "vulnerabilityName": "7-Zip MotW Bypass", "dateAdded": "2025-02-01", "knownRansomwareCampaignUse": "Unknown"}


def nvd(cve, matches):
    return {"vulnerabilities": [{"cve": {"id": cve, "configurations": [{"nodes": [{"cpeMatch": matches}]}]}}]}


NVD = {
    "CVE-2025-1111": nvd("CVE-2025-1111", [
        {"vulnerable": True, "criteria": "cpe:2.3:a:google:chrome:*:*:*:*:*:*:*:*", "versionEndExcluding": "134.0.6998.177"},
        {"vulnerable": False, "criteria": "cpe:2.3:o:microsoft:windows:-:*:*:*:*:*:*:*"},
    ]),
    "CVE-2025-2222": nvd("CVE-2025-2222", [
        {"vulnerable": True, "criteria": "cpe:2.3:a:7-zip:7-zip:*:*:*:*:*:*:*:*"},  # no bounds -> skipped
        {"vulnerable": True, "criteria": "cpe:2.3:a:7-zip:7-zip:24.07:*:*:*:*:*:*:*"},
    ]),
}


def fake_fetch(url, headers=None):
    for cve, body in NVD.items():
        if cve in url:
            return body
    raise AssertionError(url)


PRODUCTS = json.load(open(os.path.join(os.path.dirname(__file__), "..", "products.json")))


class BuildFeedTests(unittest.TestCase):
    def test_split_cpe_handles_escapes(self):
        parts = bf.split_cpe(r"cpe:2.3:a:notepad-plus-plus:notepad\+\+:8.1:*:*:*:*:*:*:*")
        self.assertEqual(parts[3:6], ["notepad-plus-plus", "notepad++", "8.1"])

    def test_exact_versions_with_update_field_are_skipped(self):
        item = {"configurations": [{"nodes": [{"cpeMatch": [
            {"vulnerable": True, "criteria": "cpe:2.3:a:oracle:jre:1.8.0:update_381:*:*:*:*:*:*"},
            {"vulnerable": True, "criteria": "cpe:2.3:a:oracle:jre:1.7.0:-:*:*:*:*:*:*"},
        ]}]}]}
        self.assertEqual(bf.extract_ranges(item), [{"cpe": "oracle:jre", "exact": "1.7.0"}])

    def test_build_maps_kev_to_products_with_ranges(self):
        cache = {}
        feed, stats = bf.build(PRODUCTS, kev([CHROME_KEV, SEVENZIP_KEV]), cache, None, NOW, fake_fetch, lambda s: None)
        by_id = {p["id"]: p for p in feed["products"]}
        chrome = by_id["google-chrome"]["vulnerabilities"]
        self.assertEqual([v["cve"] for v in chrome], ["CVE-2025-1111"])
        self.assertEqual(chrome[0]["affected"], [{"endExcluding": "134.0.6998.177"}])
        self.assertTrue(chrome[0]["ransomware"])
        seven = by_id["7zip"]["vulnerabilities"]
        self.assertEqual(seven[0]["affected"], [{"exact": "24.07"}])
        self.assertFalse(seven[0]["ransomware"])
        self.assertEqual(by_id["microsoft-edge"]["vulnerabilities"], [])  # Chrome CPE doesn't count for Edge
        self.assertEqual(stats["candidates"], 2)
        self.assertEqual(stats["nvdFetched"], 2)
        self.assertEqual(bf.validate(feed, NOW, 2), [])

    def test_cache_is_reused_until_old(self):
        cache = {}
        calls = []

        def counting(url, headers=None):
            calls.append(url)
            return fake_fetch(url, headers)

        bf.build(PRODUCTS, kev([CHROME_KEV]), cache, None, NOW, counting, lambda s: None)
        bf.build(PRODUCTS, kev([CHROME_KEV]), cache, None, NOW + dt.timedelta(days=1), counting, lambda s: None)
        self.assertEqual(len(calls), 1)
        bf.build(PRODUCTS, kev([CHROME_KEV]), cache, None, NOW + dt.timedelta(days=20), counting, lambda s: None)
        self.assertEqual(len(calls), 2)

    def test_mass_nvd_failure_fails_the_build(self):
        many = [dict(CHROME_KEV, cveID=f"CVE-2025-{9000 + i}") for i in range(12)]

        def broken(url, headers=None):
            raise bf.FeedError("down")

        with self.assertRaises(bf.FeedError):
            bf.build(PRODUCTS, kev(many), {}, None, NOW, broken, lambda s: None)

    def test_truncated_kev_is_rejected(self):
        with self.assertRaises(bf.FeedError):
            bf.load_kev(fetch=lambda url: {"vulnerabilities": [CHROME_KEV]})

    def test_validate_catches_stale_and_bad_ids(self):
        feed = {"schemaVersion": 1, "generatedAt": "2026-12-20T00:00:00Z",
                "products": [{"id": "x", "displayNamePatterns": ["("], "wingetId": "a b",
                              "vulnerabilities": [{"cve": "nope", "affected": []}]}]}
        problems = bf.validate(feed, NOW, 2)
        self.assertTrue(any("older" in p for p in problems))
        self.assertTrue(any("bad pattern" in p for p in problems))
        self.assertTrue(any("wingetId" in p for p in problems))
        self.assertTrue(any("CVE id" in p for p in problems))

    def test_products_file_is_valid(self):
        ids = [p["id"] for p in PRODUCTS["products"]]
        self.assertEqual(len(ids), len(set(ids)))
        for p in PRODUCTS["products"]:
            self.assertTrue(p["kev"] and p["cpe"] and p["displayNamePatterns"], p["id"])


if __name__ == "__main__":
    unittest.main()
