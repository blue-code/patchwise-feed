import datetime as dt
import json
import os
import sys
import tempfile
import unittest
from unittest import mock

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


PRODUCTS = json.load(open(os.path.join(os.path.dirname(__file__), "..", "products.json"), encoding="utf-8"))


class BuildFeedTests(unittest.TestCase):
    def test_split_cpe_handles_escapes(self):
        parts = bf.split_cpe(r"cpe:2.3:a:notepad-plus-plus:notepad\+\+:8.1:*:*:*:*:*:*:*")
        self.assertEqual(parts[3:6], ["notepad-plus-plus", "notepad++", "8.1"])

    def test_other_platforms_are_dropped_and_editions_are_kept(self):
        item = {"configurations": [{"nodes": [{"cpeMatch": [
            {"vulnerable": True, "criteria": "cpe:2.3:a:mozilla:firefox:*:*:*:*:*:android:*:*", "versionEndExcluding": "118.1"},
            {"vulnerable": True, "criteria": "cpe:2.3:a:mozilla:firefox:*:*:*:*:-:*:*:*", "versionEndExcluding": "118.0.1"},
            {"vulnerable": True, "criteria": "cpe:2.3:a:mozilla:firefox:*:*:*:*:esr:*:*:*", "versionEndExcluding": "115.3.1"},
            {"vulnerable": True, "criteria": "cpe:2.3:a:trueconf:trueconf:*:*:*:*:*:windows:*:*", "versionEndExcluding": "8.5.3"},
        ]}]}]}
        self.assertEqual(bf.extract_ranges(item), [
            {"cpe": "mozilla:firefox", "endExcluding": "118.0.1"},
            {"cpe": "mozilla:firefox", "edition": "esr", "endExcluding": "115.3.1"},
            {"cpe": "trueconf:trueconf", "endExcluding": "8.5.3"},
        ])

    def test_an_edition_rule_takes_only_that_edition(self):
        release = {"cpe": "mozilla:firefox", "endExcluding": "118.0.1"}
        esr = {"cpe": "mozilla:firefox", "edition": "esr", "endExcluding": "115.3.1"}
        self.assertEqual([r for r in (release, esr) if bf.matches_cpe(r, {"mozilla:firefox#esr"})], [esr])
        self.assertEqual([r for r in (release, esr) if bf.matches_cpe(r, {"mozilla:firefox"})], [release, esr])

    def test_feed_never_shows_builder_only_fields(self):
        firefox = {"cveID": "CVE-2025-3333", "vendorProject": "Mozilla", "product": "Firefox"}
        body = nvd("CVE-2025-3333", [{"vulnerable": True, "criteria": "cpe:2.3:a:mozilla:firefox:*:*:*:*:esr:*:*:*",
                                      "versionEndExcluding": "115.3.1"}])
        feed, _ = bf.build(PRODUCTS, kev([firefox]), {}, None, NOW, lambda url, headers=None: body, lambda s: None)
        esr = next(p for p in feed["products"] if p["id"] == "mozilla-firefox-esr")
        self.assertEqual(esr["vulnerabilities"][0]["affected"], [{"endExcluding": "115.3.1"}])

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

    def test_risky_updates_are_left_to_the_user(self):
        by_id = {p["id"]: p for p in PRODUCTS["products"]}
        self.assertIsNone(by_id["nodejs"]["wingetId"])
        self.assertIsNone(by_id["docker-desktop"]["wingetId"])
        self.assertNotIn("teamviewer", by_id)

    def test_docker_rule_takes_desktop_but_not_the_engine(self):
        docker = [p for p in PRODUCTS["products"] if p["id"] == "docker-desktop"]
        entries = [{"cveID": f"CVE-2025-000{i}", "vendorProject": "Docker", "product": name}
                   for i, name in enumerate(["Desktop Community Edition", "Docker Desktop", "Engine", "Docker", "Moby"])]
        self.assertEqual(sorted(bf.kev_candidates({"vulnerabilities": entries}, docker)), ["CVE-2025-0000", "CVE-2025-0001"])


class IncompleteDataTests(unittest.TestCase):
    """독립 검토가 재현한 네 가지와 그 주변. 모자란 피드를 게시하면 앱이 위험한 PC에도 0개라고 말한다."""

    CVES = [f"CVE-2025-{9000 + i}" for i in range(206)]
    KEV = kev([dict(CHROME_KEV, cveID=c) for c in CVES])

    @staticmethod
    def answer(url, headers=None):
        cve = url.split("=")[-1]
        return nvd(cve, [{"vulnerable": True, "criteria": "cpe:2.3:a:google:chrome:*:*:*:*:*:*:*:*", "versionEndExcluding": "130.0"}])

    @staticmethod
    def empty(url, headers=None):
        return {"resultsPerPage": 0, "totalResults": 0, "vulnerabilities": []}

    def half(self, url, headers=None):
        if int(url[-1]) % 2:
            raise bf.FeedError("down")
        return self.answer(url)

    @staticmethod
    def down(url, headers=None):
        raise bf.FeedError("down")

    def build(self, cache, fetch, now=NOW):
        return bf.build(PRODUCTS, self.KEV, cache, None, now, fetch, lambda s: None)

    def cached(self, cves, **changes):
        entry = {"fetchedAt": (NOW - dt.timedelta(days=20)).isoformat(), "schema": bf.CACHE_SCHEMA, "found": True,
                 "ranges": [{"cpe": "google:chrome", "endExcluding": "130.0"}]}
        return {c: {**entry, **changes} for c in cves}

    def test_half_failed_without_a_cache_is_not_published(self):
        with self.assertRaisesRegex(bf.FeedError, "No version data for 103 of 206"):
            self.build({}, self.half)

    def test_half_failed_with_a_cache_that_misses_a_new_cve_is_not_published(self):
        with self.assertRaisesRegex(bf.FeedError, "No version data for 1 of 206.*CVE-2025-9205"):
            self.build(self.cached(self.CVES[:-1]), self.half)

    def test_half_failed_with_a_full_cache_loses_nothing(self):
        _, stats = self.build(self.cached(self.CVES), self.half)
        self.assertEqual((stats["nvdFailures"], stats["vulnerabilityEntries"]), (103, 206))

    def test_all_empty_replies_are_failures_and_are_not_cached(self):
        for cache in ({}, self.cached(self.CVES)):
            before = json.dumps(cache)
            with self.assertRaises(bf.FeedError):
                self.build(cache, self.empty)
            self.assertEqual(json.dumps(cache), before)

    def test_everything_failed_is_not_published(self):
        with self.assertRaises(bf.FeedError):
            self.build(self.cached(self.CVES), self.down)

    def test_a_single_empty_reply_stops_a_new_cve_from_being_dropped_silently(self):
        def one_empty(url, headers=None):
            return self.empty(url) if url.endswith("9100") else self.answer(url)

        cache = {}
        with self.assertRaisesRegex(bf.FeedError, "CVE-2025-9100"):
            self.build(cache, one_empty)
        self.assertEqual(len(cache), 205)  # the next run only has to ask for the missing one

    def test_a_reply_about_another_cve_is_a_failure(self):
        with self.assertRaises(bf.FeedError):
            self.build({}, lambda url, headers=None: self.answer("x=CVE-2000-1000"))

    def test_an_empty_reply_cached_by_an_older_builder_is_asked_again(self):
        poisoned = self.cached(self.CVES, fetchedAt=NOW.isoformat(), ranges=[])
        for entry in poisoned.values():
            del entry["found"]
        _, stats = self.build(poisoned, self.answer)
        self.assertEqual((stats["nvdFetched"], stats["vulnerabilityEntries"]), (206, 206))

        for entry in poisoned.values():
            entry.update(ranges=[])
            entry.pop("found")
        with self.assertRaises(bf.FeedError):
            self.build(poisoned, self.half)

    def test_a_cve_that_really_has_no_ranges_is_cached(self):
        calls = []

        def no_ranges(url, headers=None):
            calls.append(url)
            return nvd(url.split("=")[-1], [])

        cache = {}
        self.build(cache, no_ranges)
        self.build(cache, no_ranges, NOW + dt.timedelta(days=1))
        self.assertEqual(len(calls), 206)

    def test_a_cache_in_another_format_does_not_fill_gaps(self):
        with self.assertRaises(bf.FeedError):
            self.build(self.cached(self.CVES, schema=bf.CACHE_SCHEMA - 1), self.half)


def feed_of(**counts):
    return {"products": [{"id": i, "vulnerabilities": [{}] * n} for i, n in counts.items()]}


class LossTests(unittest.TestCase):
    def test_small_changes_and_growth_are_fine(self):
        self.assertEqual(bf.losses(feed_of(a=91, b=2), feed_of(a=100, b=3)), [])
        self.assertEqual(bf.losses(feed_of(a=150, b=9, c=3), feed_of(a=100, b=3)), [])

    def test_a_large_total_drop_is_stopped(self):
        self.assertEqual(bf.losses(feed_of(a=72), feed_of(a=155)), ["vulnerabilities fell from 155 to 72", "a: vulnerabilities fell from 155 to 72"])
        self.assertTrue(bf.losses(feed_of(a=89), feed_of(a=100)))

    def test_new_products_do_not_hide_a_drop(self):
        self.assertTrue(bf.losses(feed_of(a=80, new=50), feed_of(a=100)))

    def test_one_product_losing_most_of_its_entries_is_stopped(self):
        self.assertEqual(bf.losses(feed_of(a=145, b=0), feed_of(a=145, b=10)), ["b: vulnerabilities fell from 10 to 0"])

    def test_a_product_taken_off_the_list_is_not_a_loss(self):
        self.assertEqual(bf.losses(feed_of(a=50), feed_of(a=50, gone=100)), [])

    def test_a_drop_on_purpose_is_possible_but_never_an_empty_feed(self):
        self.assertEqual(bf.losses(feed_of(a=10), feed_of(a=100), allow_drop=True), [])
        self.assertTrue(bf.losses(feed_of(a=0), feed_of(a=100), allow_drop=True))
        self.assertTrue(bf.losses(feed_of(a=0), feed_of(a=0)))

    def test_an_unreadable_published_feed_is_not_ignored(self):
        self.assertTrue(bf.losses(feed_of(a=10), None))


class MainTests(unittest.TestCase):
    """명령으로 돌렸을 때도 막힌 피드는 파일로 남지 않고 실패로 끝나야 한다."""

    def run_main(self, previous, *extra):
        with tempfile.TemporaryDirectory() as d:
            paths = {n: os.path.join(d, n) for n in ("products", "cache", "out", "previous")}
            for name, body in (("products", PRODUCTS), ("previous", previous)):
                with open(paths[name], "w", encoding="utf-8") as f:
                    json.dump(body, f)
            args = [a for n, p in paths.items() for a in (f"--{n}", p)]
            with mock.patch.object(bf, "load_kev", lambda: kev([CHROME_KEV])), mock.patch.object(bf.time, "sleep"), \
                    mock.patch.object(bf, "nvd_ranges", lambda *a, **k: ([{"cpe": "google:chrome", "endExcluding": "130.0"}], True)), \
                    mock.patch("sys.stdout"), mock.patch("sys.stderr"):
                return bf.main(args + list(extra)), os.path.exists(paths["out"])

    def test_a_blocked_feed_is_not_written(self):
        big = {"products": [{"id": "google-chrome", "vulnerabilities": [{}] * 73}]}
        self.assertEqual(self.run_main(big), (1, False))
        self.assertEqual(self.run_main(big, "--allow-drop"), (0, True))

    def test_a_normal_feed_is_written(self):
        self.assertEqual(self.run_main({"products": [{"id": "google-chrome", "vulnerabilities": [{}]}]}), (0, True))


if __name__ == "__main__":
    unittest.main()
