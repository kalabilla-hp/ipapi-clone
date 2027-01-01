#!/usr/bin/env python3
"""Unit tests for the ipapi-clone pipelines (standard library unittest)."""
from __future__ import annotations

import json
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "pipelines"))

import common  # noqa: E402
import rdnsz  # noqa: E402
from rdns_classify import classify_hostname  # noqa: E402
from textclass import classify_text, extract_text  # noqa: E402
from abuser_score import overlap_total  # noqa: E402
from geo_benchmark import (  # noqa: E402
    clean_samples, compute_metrics, haversine_km, median_ci, wilson_interval,
    solar_time_diff_hours, has_gt_three_decimals, is_devtools_preset,
)
from hosting_detect import build_url_candidates, filter_bad_domains  # noqa: E402
from signup_analysis import analyze  # noqa: E402


class TestAbuserScore(unittest.TestCase):
    def test_labels_match_blog(self):
        self.assertEqual(common.label_abuser_score(0.4883), "Very High")
        self.assertEqual(common.label_abuser_score(0.2959), "Very High")
        self.assertEqual(common.label_abuser_score(0.20), "High")
        self.assertEqual(common.label_abuser_score(0.03), "High")
        self.assertEqual(common.label_abuser_score(0.029), "Elevated")
        self.assertEqual(common.label_abuser_score(0.0085), "Elevated")
        self.assertEqual(common.label_abuser_score(0.008), "Low")
        self.assertEqual(common.label_abuser_score(0.0005), "Low")
        self.assertEqual(common.label_abuser_score(0.0004), "Very Low")
        self.assertEqual(common.format_abuser_score(0.4883), "0.4883 (Very High)")

    def test_overlap(self):
        starts = [10, 100]
        ends = [20, 110]
        srcs = [2, 1]
        total, src_sum = overlap_total(starts, ends, srcs, 15, 105)
        # 15..20 = 6 addresses x2 sources; 100..105 = 6 x1
        self.assertEqual(total, 12)
        self.assertEqual(src_sum, 18)


class TestHostnameClassification(unittest.TestCase):
    def test_curated_suffix(self):
        r = classify_hostname("ec2-3-137-190-186.us-east-2.compute.amazonaws.com")
        self.assertEqual(r["category"], "cloud")
        self.assertEqual(r["provider"], "AWS EC2")
        r = classify_hostname("pool-100-34-2-29.phlapa.fios.verizon.net")
        self.assertEqual(r["category"], "residential")
        r = classify_hostname("static.88-198-1-1.clients.your-server.de")
        self.assertEqual(r["category"], "hosting")
        self.assertEqual(r["provider"], "Hetzner")

    def test_weak_hosting_keyword_guarded(self):
        # "server" must not flip a DSL line into a datacenter verdict
        r = classify_hostname("static-server-3.dsl.someisp.net")
        self.assertEqual(r["category"], "residential")
        r = classify_hostname("node-h2l.pool-1-0.dynamic.nt-isp.net")
        self.assertEqual(r["category"], "residential")
        self.assertEqual(r["connection"], "dynamic")
        r = classify_hostname("vps123.hosting-provider.example")
        self.assertEqual(r["category"], "hosting")

    def test_mobile(self):
        r = classify_hostname("lte-123-45.carrier.example")
        self.assertEqual(r["category"], "mobile")
        # no keyword rule for vpn/tor: tor in "cust-tor-..." is a customer in Toronto
        r = classify_hostname("cust-tor-98-49.isp.net")
        self.assertNotIn("proxy", r["category"])
        self.assertEqual(r["category"], "residential")


class TestTextClassifier(unittest.TestCase):
    def test_hosting_site(self):
        html = "<html><body><h1>Cloud VPS Hosting</h1><p>Deploy a virtual private server. Dedicated servers, colocation and cloud infrastructure.</p></body></html>"
        res = classify_text(extract_text(html))
        self.assertTrue(res["is_hosting"])
        self.assertGreaterEqual(res["score"], 4.0)

    def test_not_hosting(self):
        res = classify_text("Welcome to the City of Springfield official website. Pay your water bill online.")
        self.assertFalse(res["is_hosting"])
        self.assertFalse(res["review"])

    def test_review_on_weak_score(self):
        res = classify_text("We discuss cloud servers in our weekly podcast.")
        self.assertTrue(res["review"])
        self.assertFalse(res["is_hosting"])

    def test_negative_phrase(self):
        res = classify_text("Our cloud security platform protects your cloud servers and cloud infrastructure from threats. " * 2)
        self.assertFalse(res["is_hosting"])


class TestHostingSteps(unittest.TestCase):
    def test_bad_domains(self):
        ds = filter_bad_domains(["gmail.com", "example.org", "acme-hosting.com", "abuse@foo.net", "foo.net"])
        self.assertIn("acme-hosting.com", ds)
        self.assertIn("foo.net", ds)
        self.assertNotIn("gmail.com", ds)

    def test_url_candidates_similarity(self):
        urls, ranked = build_url_candidates("Fly.io, Inc.", "abuse@fly.io", "fly.io", "abuse@fly.io")
        self.assertTrue(any(u["url"] == "https://fly.io" for u in urls))
        urls, _ = build_url_candidates("Acme Widgets Ltd", "abuse@gmail.com", "", "abuse@gmail.com")
        self.assertEqual(urls, [])


class TestRdnsz(unittest.TestCase):
    def test_roundtrip_python(self):
        recs = [
            (common.ip_to_int("100.34.2.29"), rdnsz.STATUS_CODES["has_ptr"], "pool-100-34-2-29.phlapa.fios.verizon.net", True),
            (common.ip_to_int("100.34.2.30"), rdnsz.STATUS_CODES["nxdomain"], "", False),
            (common.ip_to_int("100.34.2.31"), rdnsz.STATUS_CODES["timeout"], "", False),
        ]
        data = rdnsz.encode_records(recs)
        got = list(rdnsz.iter_records(data))
        self.assertEqual(got[0][2], "pool-100-34-2-29.phlapa.fios.verizon.net")
        self.assertTrue(got[0][3])
        self.assertEqual(got[1][1], "nxdomain")
        self.assertEqual(got[2][1], "timeout")

    def test_templates(self):
        ip = common.ip_to_int("188.156.235.137")
        t, k = rdnsz.apply_template("BC9CEB89.catv.pool.telekom.hu", ip)
        self.assertEqual(k, 3)
        self.assertEqual(rdnsz.reconstruct(t, k, ip), "BC9CEB89.catv.pool.telekom.hu")


class TestGeoBenchmark(unittest.TestCase):
    def test_haversine(self):
        d = haversine_km(48.8566, 2.3522, 51.5074, -0.1278)  # Paris-London ~343 km
        self.assertTrue(335 < d < 350)

    def test_wilson(self):
        lo, hi = wilson_interval(5, 10)
        self.assertTrue(lo < 0.5 < hi)

    def test_median_ci(self):
        med, lo, hi = median_ci(list(range(1, 21)))
        self.assertEqual(med, 10.5)
        self.assertLessEqual(lo, med)
        self.assertGreaterEqual(hi, med)

    def test_spoof_checks(self):
        self.assertTrue(is_devtools_preset(35.6895, 139.6917))
        self.assertFalse(is_devtools_preset(48.123456, 11.123456))
        self.assertTrue(has_gt_three_decimals(48.123456))
        self.assertFalse(has_gt_three_decimals(48.12))
        self.assertLess(solar_time_diff_hours(11.5, 60), 1.0)
        self.assertGreater(solar_time_diff_hours(-74.0, 540), 3.5)

    def test_cleaning_funnel_order(self):
        base = {
            "ip": "1.2.3.4", "lat": 48.123456, "lon": 11.123456, "accuracy_m": 30,
            "country": "DE", "utc_offset_minutes": 60, "bot_human": True, "challenge_ok": True,
            "cdp": False, "providers": {"ipapi.is": {"lat": 48.1, "lon": 11.1, "country": "DE"}},
            "device_fp": "d1", "ipv4": "1.2.3.4", "timestamp": "2026-10-01 10:00:00",
        }
        s_bad_bot = dict(base, ip="1.2.3.5", ipv4="1.2.3.5", bot_human=False)
        s_bad_acc = dict(base, ip="1.2.3.6", ipv4="1.2.3.6", accuracy_m=800)
        s_preset = dict(base, ip="1.2.3.7", ipv4="1.2.3.7", lat=35.6895, lon=139.6917, utc_offset_minutes=540)
        s_anon = dict(base, ip="1.2.3.8", ipv4="1.2.3.8", providers={
            "ipapi.is": {"lat": 48.1, "lon": 11.1, "country": "DE"},
            "a": {"lat": 48.1, "lon": 11.1, "country": "DE", "vpn": True},
            "b": {"lat": 48.1, "lon": 11.1, "country": "DE", "hosting": True}})
        s_ok = dict(base)
        s_dup = dict(base)  # same address/household as s_ok -> excluded
        accepted, funnel = clean_samples([s_bad_bot, s_bad_acc, s_preset, s_anon, s_ok, s_dup], "benchmark")
        self.assertEqual(funnel["submitted"], 6)
        self.assertEqual(funnel["human"], 1)
        self.assertEqual(funnel["accurate"], 1)
        self.assertEqual(funnel["not_spoofed"], 1)
        self.assertEqual(funnel["no_known_anonymizer"], 1)
        self.assertEqual(funnel["first_of_household"], 1)
        self.assertEqual(funnel["included"], 1)

    def test_metrics_missing_position_is_infinite(self):
        samples = []
        for i in range(12):
            samples.append({"ip": f"10.0.0.{i}", "lat": 48.0, "lon": 11.0, "country": "DE",
                            "providers": {"p1": {"lat": 48.0, "lon": 11.0, "country": "DE"},
                                          "p2": {"lat": None, "lon": None, "no_position": True}}})
        m = compute_metrics(samples, ["p1", "p2"])
        self.assertEqual(m["p1"]["median_km"], 0.0)
        self.assertIsNone(m["p2"]["median_km"])
        self.assertEqual(m["p2"]["shares"]["within_10km"]["share"], 0.0)


class TestSignupAnalysis(unittest.TestCase):
    def test_patterns(self):
        rows = [
            {"date_utc": "2026-09-22 18:00:00", "ip": "1.1.1.1", "email": "a@outlook.com", "attack": "1", "outcome": "refused"},
            {"date_utc": "2026-09-22 18:00:05", "ip": "1.1.1.1", "email": "b@outlook.com", "attack": "1", "outcome": "refused"},
            {"date_utc": "2026-09-22 18:00:10", "ip": "2.2.2.2", "email": "c@outlook.com", "attack": "1", "outcome": "created"},
        ]
        st = analyze(rows)
        self.assertEqual(st["attempts"], 3)
        self.assertEqual(st["unique_ips"], 2)
        self.assertEqual(st["ips_used_with_2plus_mailboxes"], 1)
        self.assertEqual(st["attempts_from_those_ips"], 2)
        self.assertEqual(st["accounts_created"], 1)
        self.assertEqual(st["emails_used_from_2plus_ips"], 0)


if __name__ == "__main__":
    unittest.main()
