import contextlib
from datetime import datetime, timedelta, timezone
import importlib.util
import io
from pathlib import Path
import unittest
from unittest.mock import patch

spec = importlib.util.spec_from_file_location("prune", Path(__file__).with_name("prune-build-releases.py"))
prune = importlib.util.module_from_spec(spec)
spec.loader.exec_module(prune)
NOW = datetime(2026, 12, 27, tzinfo=timezone.utc)


def builds(count=40, days=10):
    return [
        {"id": i, "tag_name": f"build-{i:07x}", "target_commitish": f"{i:07x}" + "0" * 33,
         "name": "", "body": "", "draft": False, "prerelease": True,
         "published_at": (NOW - timedelta(days=days, minutes=i)).isoformat()}
        for i in range(count)
    ]


def plan(rows, **overrides):
    args = dict(formal_tag_commits={}, pinned_tags=set(), current_build=None,
                keep=30, min_age_days=7, now=NOW, max_deletes=50)
    return prune.plan_prune(rows, **(args | overrides))


def tags(items):
    return [item["tag_name"] for item in items]


class PruneTests(unittest.TestCase):
    def test_recent_window(self):
        rows = builds()
        result = plan(rows[::-1])
        self.assertEqual(tags(result["kept"]), tags(rows[:30]))
        self.assertEqual(tags(result["to_delete"]), tags(rows[30:])[::-1])

    def test_min_age(self):
        result = plan(builds(days=3))
        self.assertEqual(len(result["kept"]), 40)
        self.assertEqual(result["to_delete"], [])

    def test_formal_commit_does_not_use_a_slot(self):
        rows = builds(35)
        sha = "97a680e" + "0" * 33
        rows[-1].update(tag_name="build-97a680e", target_commitish=sha)
        with patch.object(prune, "read_command", return_value=f"v0.1.0 {sha} {'f'*40}\n"):
            formal = prune.formal_commits()
        result = plan(rows, formal_tag_commits=formal)
        self.assertEqual(len(result["kept"]), 31)
        self.assertEqual(len(result["to_delete"]), 4)
        self.assertEqual(result["protected"][0]["reasons"], ["formal_release:v0.1.0"])
        rows[-1]["published_at"] = NOW.isoformat()
        self.assertEqual(len(plan(rows, formal_tag_commits=formal)["kept"]), 31)

    def test_pins_and_current_build(self):
        rows = builds(35)
        rows[-3]["name"] = "[Pin]"
        rows[-4]["body"] = "保留 [PIN]"
        warnings = []
        pins = prune.parse_pinned_list(" 0000022, BUILD-0000021;\ninvalid", warnings)
        self.assertEqual(len(warnings), 1)
        result = plan(rows, pinned_tags=pins, current_build="000001e")
        self.assertEqual(tags(result["protected"]), tags(rows[30:]))
        self.assertFalse(result["to_delete"])
        with contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit) as exc:
            prune.main(["--repo", "test/repo", "--pinned", "invalid", "--apply"])
        self.assertEqual(exc.exception.code, 2)

    def test_ignored(self):
        rows = builds(34)
        rows[30].update(tag_name="v0.1.0", prerelease=False)
        rows[31].update(tag_name="build-aaaaaaa", draft=True)
        rows[32]["tag_name"] = "nightly"
        rows[33]["tag_name"] = "build-nothex"
        result = plan(rows)
        self.assertEqual(tags(result["ignored"]), tags(rows[30:]))
        self.assertFalse(result["to_delete"])

    def test_keep_floor(self):
        with self.assertRaises(ValueError):
            plan(builds(), keep=4)

    def test_batch_cap(self):
        rows = builds()
        result = plan(rows, max_deletes=3)
        self.assertEqual(tags(result["to_delete"]), tags(rows[-3:])[::-1])
        self.assertEqual(len(result["deferred_by_cap"]), 7)

    @patch.object(prune, "delete_releases")
    @patch.object(prune, "formal_commits", return_value={})
    @patch.object(prune, "fetch_releases", return_value=builds())
    def test_default_is_read_only(self, fetch, formal, delete):
        with contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(prune.main(["--repo", "test/repo"]), 0)
        delete.assert_not_called()

    def test_uncertain_metadata(self):
        rows = builds(33)
        del rows[-1]["body"]
        rows[-2]["tag_sha"] = None
        rows[-3]["published_at"] = None
        self.assertFalse(plan(rows)["to_delete"])

    def test_incomplete_pages_abort(self):
        with patch.object(prune, "read_command", return_value='[[{"id":1}]]'):
            with self.assertRaises(ValueError):
                prune.fetch_pages("test/repo", "releases", "id", 2)
