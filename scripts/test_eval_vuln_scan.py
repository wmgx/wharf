from datetime import date, timedelta
import importlib.util
from pathlib import Path
import unittest

spec = importlib.util.spec_from_file_location("scan", Path(__file__).with_name("eval-vuln-scan.py"))
scan = importlib.util.module_from_spec(spec)
spec.loader.exec_module(scan)


def report(score, vid="GHSA-old", aliases=(), version="1", path="Cargo.lock", ecosystem="crates.io"):
    return {"results": [{
        "source": {"path": path, "type": "lockfile"},
        "packages": [{
            "package": {"name": "example", "version": version, "ecosystem": ecosystem},
            "groups": [{"ids": [vid], "max_severity": score, "aliases": list(aliases)}],
        }],
    }]}


class ScanTests(unittest.TestCase):
    def test_cvss_and_fallback(self):
        for score, severity in [(9.0, "critical"), (8.9, "high"), (7.0, "high"),
                                (6.9, "moderate"), (4.0, "moderate"), (3.9, "low")]:
            self.assertEqual(scan.classify_group_severity({"max_severity": str(score)}, {}),
                             (severity, score))
        group = {"ids": ["a", "b"], "max_severity": ""}
        vulns = {"a": {"database_specific": {"severity": "HIGH"}},
                 "b": {"database_specific": {"severity": "MEDIUM"}}}
        self.assertEqual(scan.classify_group_severity(group, vulns), ("high", None))
        self.assertEqual(scan.classify_group_severity(group, {}), ("unknown", None))

    def test_existing_critical(self):
        result = scan.evaluate(report("9.8"), report("9.8"), "high")
        self.assertTrue(result["passed"])
        self.assertEqual(result["preexisting_count"], 1)

    def test_new_high_blocks_and_moderate_warns(self):
        base = report("9.8")
        high = scan.evaluate(report("7.5", "GHSA-new"), base, "high")
        self.assertFalse(high["passed"])
        self.assertEqual(len(high["blocking"]), 1)
        moderate = scan.evaluate(report("5.3", "GHSA-new"), base, "high")
        self.assertTrue(moderate["passed"])
        self.assertEqual(len(moderate["warnings"]), 1)

    def test_alias_survives_update(self):
        base = report("7.5", "GHSA-1", aliases=["CVE-2026-0001"])
        head = report("7.5", "CVE-2026-0001", version="2")
        self.assertEqual(scan.evaluate(head, base, "high")["preexisting_count"], 1)

    def test_full_scan(self):
        self.assertFalse(scan.evaluate(report("7.0"), None, "high")["passed"])
        self.assertTrue(scan.evaluate(report("7.0"), None, "critical")["passed"])
        self.assertFalse(scan.evaluate(report("9.1"), None, "critical")["passed"])
        self.assertTrue(scan.evaluate(report("9.1"), None, "none")["passed"])

    def test_repository_paths(self):
        for path, ecosystem in [("Cargo.lock", "crates.io"), ("web/package-lock.json", "npm"),
                                ("deploy/caddy/sso/go.mod", "Go")]:
            head = report("8.0", path="./" + path, ecosystem=ecosystem)
            base = report("8.0", path="/tmp/base-locks/" + path, ecosystem=ecosystem)
            self.assertEqual(scan.extract_findings(base)[0]["source"], path)
            self.assertTrue(scan.evaluate(head, base, "high")["passed"])

    def test_temporary_ignore(self):
        today = date(2026, 12, 27)
        rule = {"id": "GHSA-old", "reason": "等待上游更新", "effectiveUntil": today + timedelta(days=90)}
        scan.check_ignores({"IgnoredVulns": [rule]}, today)
        rule["effectiveUntil"] += timedelta(days=1)
        with self.assertRaises(ValueError):
            scan.check_ignores({"IgnoredVulns": [rule]}, today)

    def test_package_overrides_rejected(self):
        with self.assertRaisesRegex(ValueError, "PackageOverrides"):
            scan.check_ignores({"PackageOverrides": [{"ignore": True}]}, date.today())

    def test_deprecated_ignore_until_rejected(self):
        today = date(2026, 12, 27)
        rule = {"id": "GHSA-old", "reason": "等待上游更新", "effectiveUntil": today, "ignoreUntil": today}
        with self.assertRaisesRegex(ValueError, "ignoreUntil"):
            scan.check_ignores({"IgnoredVulns": [rule]}, today)
