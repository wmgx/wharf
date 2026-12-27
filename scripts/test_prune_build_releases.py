import contextlib
from datetime import datetime, timedelta, timezone
import importlib.util
import io
import json
from pathlib import Path
import subprocess
from types import SimpleNamespace
import unittest
from unittest.mock import patch

spec = importlib.util.spec_from_file_location("prune", Path(__file__).with_name("prune-build-releases.py"))
prune = importlib.util.module_from_spec(spec)
spec.loader.exec_module(prune)
NOW = datetime(2026, 12, 27, tzinfo=timezone.utc)
DELETE_ARGS = SimpleNamespace(repo="test/repo", cleanup_tags=True, delay_ms=0)


def builds(count=40, days=10):
    return [
        {"id": i, "tag_name": f"build-{i:07x}", "target_commitish": f"{i:07x}" + "0" * 33,
         "name": "", "body": "", "draft": False, "prerelease": True,
         "published_at": (NOW - timedelta(days=days, minutes=i)).isoformat(),
         "updated_at": NOW.isoformat()}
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

    def test_late_asset_update(self):
        rows = builds(31)
        published = datetime.fromisoformat(rows[-1]["published_at"])
        asset = {"updated_at": (published + timedelta(days=1)).isoformat()}
        rows[-1]["assets"] = [asset]
        self.assertEqual(len(plan(rows)["to_delete"]), 1)
        rows[-1]["assets"].append({"updated_at": (published + timedelta(days=1, seconds=1)).isoformat()})
        self.assertEqual(tags(plan(rows)["protected"]), tags(rows[-1:]))

    def test_draft_cannot_mask_missing_release(self):
        graph = {"releases": {"totalCount": 1, "nodes": [{"id": "R1", "isDraft": False}],
                              "pageInfo": {"hasNextPage": False}}, "tags": {"totalCount": 0}}
        pages = json.dumps([{"data": {"repository": graph}}])
        draft = {"id": 2, "draft": True, "tag_name": None}
        rows = [dict(builds(1)[0], node_id="R1"), draft]
        with patch.object(prune, "read_command", side_effect=[pages, json.dumps([rows]), "[[]]"]):
            self.assertEqual(len(prune.fetch_releases("test/repo", {})), 2)
        with patch.object(prune, "read_command", side_effect=[pages, json.dumps([[draft]])]):
            with self.assertRaisesRegex(ValueError, "清单不一致"):
                prune.fetch_releases("test/repo", {})

    def test_incomplete_pages_abort(self):
        with patch.object(prune, "read_command", return_value='[[{"id":1}]]'):
            with self.assertRaises(ValueError):
                prune.fetch_pages("test/repo", "releases", "id", 2)

    @patch.object(prune.subprocess, "run")
    @patch.object(prune, "read_command")
    def test_changed_release_or_missing_timestamp_stops_deletion(self, read, delete):
        rows = builds(32)
        changed = dict(rows[-1], updated_at=(NOW + timedelta(seconds=1)).isoformat())
        missing = rows[-1].copy()
        del missing["updated_at"]
        for live in (changed, missing):
            read.return_value = json.dumps(live)
            self.assertEqual(prune.delete_releases(DELETE_ARGS, plan(rows), rows), ([], tags(rows[-1:])))
        delete.assert_not_called()
        self.assertEqual(read.call_count, 2)

    @patch.object(prune.subprocess, "run")
    @patch.object(prune, "read_command")
    def test_delete_failure_stops_batch(self, read, delete):
        rows = builds(33)
        batch = rows[-3:][::-1]
        read.side_effect = [json.dumps(row) for row in batch]
        delete.side_effect = [None, subprocess.CalledProcessError(1, "gh")]
        first, second, _ = tags(batch)
        self.assertEqual(prune.delete_releases(DELETE_ARGS, plan(rows), rows), ([first], [second]))
        self.assertEqual([call.args[0][3] for call in delete.call_args_list], [first, second])
        self.assertEqual(read.call_count, 2)
