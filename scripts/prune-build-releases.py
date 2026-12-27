"""列出过期的 CLI 构建。只有手动工作流明确要求时才执行清理。"""

import argparse
from datetime import datetime, timedelta, timezone
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import time

BUILD = re.compile(r"build-[0-9a-f]{7,40}")
SHA = re.compile(r"[0-9a-f]{40}")


def normalize_build_tag(raw):
    tag = raw.strip().lower()
    if not tag.startswith("build-"):
        tag = "build-" + tag
    return tag if BUILD.fullmatch(tag) else None


def parse_pinned_list(raw, warnings=None):
    tags = set()
    for index, item in enumerate(re.split(r"[,;\s]+", raw.strip()), 1):
        if item:
            tag = normalize_build_tag(item)
            if tag:
                tags.add(tag)
            elif warnings is not None:
                warnings.append(f"钉住列表第 {index} 项不是有效的构建号，请检查")
    return tags


def plan_prune(releases, formal_tag_commits, pinned_tags, current_build,
               keep, min_age_days, now, max_deletes):
    if keep < 5 or min_age_days < 0 or max_deletes < 0:
        raise ValueError("keep 至少为 5，天数和批次上限不能为负")
    current = normalize_build_tag(current_build) if current_build else None
    if current_build and not current:
        raise ValueError("当前构建号无效")
    if any(not SHA.fullmatch(sha) for sha in formal_tag_commits.values()):
        raise ValueError("无法确定正式版对应的提交")

    eligible, ignored = [], []
    for release in releases:
        tag = release.get("tag_name") or ""
        if release.get("draft") is not False:
            ignored.append({"tag_name": tag, "reason": "draft"})
        elif release.get("prerelease") is not True:
            ignored.append({"tag_name": tag, "reason": "not_prerelease"})
        elif not BUILD.fullmatch(tag):
            ignored.append({"tag_name": tag, "reason": "non_build_tag"})
        else:
            reasons = []
            target = release.get("target_commitish") or ""
            prefixes = {tag[6:13], target[:7]}
            for version, sha in formal_tag_commits.items():
                if sha[:7] in prefixes:
                    reasons.append(f"formal_release:{version}")
            if any(pin[6:13] in prefixes for pin in pinned_tags):
                reasons.append("pinned_config")
            if current and current[6:13] in prefixes:
                reasons.append("current_build")
            if any("[pin]" in (release.get(k) or "").lower() for k in ("name", "body")):
                reasons.append("pinned_marker")
            if "name" not in release or "body" not in release or not SHA.fullmatch(target):
                reasons.append("uncertain_metadata")
            if not target.startswith(tag[6:]) or release.get("tag_sha", target) != target:
                reasons.append("tag_commit_mismatch")
            date = release.get("published_at") or release.get("created_at")
            try:
                timestamp = datetime.fromisoformat(date.replace("Z", "+00:00"))
                if timestamp.tzinfo is None:
                    raise ValueError
                for asset in release.get("assets", []):
                    updated = datetime.fromisoformat(asset["updated_at"].replace("Z", "+00:00"))
                    if updated - timestamp > timedelta(days=1):
                        reasons.append("late_asset_update")
                        break
            except (ValueError, AttributeError, KeyError, TypeError):
                reasons.append("unknown_date")
                timestamp = now
            eligible.append((timestamp, release["id"], {
                "tag_name": tag, "date": date, "reasons": reasons,
            }))

    protected, kept, candidates = [], [], []
    remaining = keep
    for timestamp, _, item in sorted(eligible, key=lambda x: x[:2], reverse=True):
        reasons = item["reasons"]
        if reasons:
            protected.append(item)
        elif remaining:
            reasons.append("recent_top_n")
            remaining -= 1
        if now - timestamp < timedelta(days=min_age_days):
            reasons.append("within_min_age_days")
        (kept if reasons else candidates).append(item)

    candidates.reverse()
    limit = max_deletes or len(candidates)
    delete, deferred = candidates[:limit], candidates[limit:]
    assert len(kept) >= min(keep, len(eligible))
    by_tag = {r["tag_name"]: r for r in releases}
    for item in delete:
        tag = item["tag_name"]
        assert BUILD.fullmatch(tag) and not item["reasons"] and item not in protected
        assert by_tag[tag]["prerelease"] is True and by_tag[tag]["draft"] is False
    return {
        "mode": "DRY-RUN", "warnings": [],
        "counts": {"total_releases": len(releases), "eligible": len(eligible),
                   "ignored": len(ignored), "kept": len(kept), "protected": len(protected),
                   "to_delete": len(delete), "deferred_by_cap": len(deferred)},
        "kept": kept, "protected": protected, "ignored": ignored,
        "to_delete": delete, "deferred_by_cap": deferred,
    }


def render_summary_md(plan, deleted, failed):
    lines = [f"## 构建清理 · {plan['mode']}", "", "| 项目 | 数量 |", "|---|---:|"]
    for key, count in plan["counts"].items():
        lines.append(f"| {key} | {count} |")
    lines.extend([f"| 已删除 | {len(deleted)} |", f"| 失败 | {len(failed)} |", ""])
    lines.extend(plan["warnings"])
    lines.append("### 单独保护")
    for item in plan["protected"]:
        lines.append(f"- `{item['tag_name']}` · {', '.join(item['reasons'])}")
    lines.append(f"### 本批计划（共 {len(plan['to_delete'])} 条，最多显示 50 条）")
    for item in plan["to_delete"][:50]:
        tag = item["tag_name"]
        status = "已删除" if tag in deleted else "失败" if tag in failed else "未执行"
        lines.append(f"- `{tag}` · {status}")
    return "\n".join(lines) + "\n"


def read_command(*args):
    return subprocess.run(args, capture_output=True, text=True, check=True, timeout=60).stdout


def formal_commits():
    refs = read_command("git", "for-each-ref", "--format=%(refname:strip=2) %(*objectname) %(objectname)",
                        "refs/tags/v*")
    return {name: sha for name, sha, *_ in (line.split() for line in refs.splitlines())}


def fetch_pages(repo, resource, key, expected=None):
    pages = json.loads(read_command("gh", "api", "--paginate", "--slurp",
                                    f"repos/{repo}/{resource}?per_page=100"))
    if not isinstance(pages, list) or not pages or any(
        not isinstance(page, list) or len(page) > 100 or (index < len(pages) - 1 and len(page) != 100)
        for index, page in enumerate(pages)
    ):
        raise ValueError(f"{resource} 分页不完整")
    rows = [row for page in pages for row in page]
    if (expected is not None and len(rows) != expected) or len({row[key] for row in rows}) != len(rows):
        raise ValueError(f"{resource} 数量不符或有重复")
    return rows


def fetch_releases(repo, formal):
    # 两个接口看到的草稿可能不同，不能用草稿抵消漏掉的已发布版本。
    owner, name = repo.split("/")
    query = """query($owner:String!, $name:String!, $endCursor:String) {
      repository(owner:$owner, name:$name) {
        releases(first:100, after:$endCursor) {
          totalCount
          nodes { id isDraft }
          pageInfo { hasNextPage endCursor }
        }
        tags: refs(refPrefix:"refs/tags/") { totalCount }
      }
    }"""
    pages = json.loads(read_command("gh", "api", "graphql", "--paginate", "--slurp",
                                    "-f", "query=" + query, "-f", "owner=" + owner, "-f", "name=" + name))
    if not pages or any(page.get("errors") for page in pages):
        raise ValueError("无法核对 Release 清单")
    repos = [page["data"]["repository"] for page in pages]
    nodes = [node for repo_page in repos for node in repo_page["releases"]["nodes"]]
    if (repos[-1]["releases"]["pageInfo"]["hasNextPage"]
            or any(len(nodes) != p["releases"]["totalCount"] for p in repos)
            or len({node["id"] for node in nodes}) != len(nodes)):
        raise ValueError("GraphQL Release 分页不完整或有重复")
    releases = fetch_pages(repo, "releases", "id")
    published = {node["id"] for node in nodes if not node["isDraft"]}
    if {r["node_id"] for r in releases if not r["draft"]} != published:
        raise ValueError("已发布的 Release 清单不一致")
    tags = {t["name"]: t["commit"]["sha"]
            for t in fetch_pages(repo, "tags", "name", repos[-1]["tags"]["totalCount"])}
    if formal != {tag: sha for tag, sha in tags.items() if tag.startswith("v")}:
        raise ValueError("本地和远端正式版标签不一致")
    seen = set()
    for release in releases:
        if release["draft"]:
            continue
        tag = release["tag_name"] or ""
        if tag.startswith("v") and tag not in formal:
            raise ValueError("正式版缺少标签")
        if tag in seen and BUILD.fullmatch(tag):
            raise ValueError("同一构建对应多个 Release")
        seen.add(tag)
        release["tag_sha"] = tags.get(tag)
    return releases


def delete_releases(args, plan, releases):
    deleted, failed = [], []
    originals = {r["tag_name"]: r for r in releases}
    for item in plan["to_delete"]:
        tag = item["tag_name"]
        if deleted:
            time.sleep(args.delay_ms / 1000)
        try:
            # 人工加钉或替换了 Release 时停止，不执行旧计划。
            live = json.loads(read_command("gh", "api", f"repos/{args.repo}/releases/tags/{tag}"))
            fields = ("id", "tag_name", "draft", "prerelease", "target_commitish",
                      "name", "body", "published_at", "updated_at")
            if not live["updated_at"] or any(live[k] != originals[tag][k] for k in fields):
                raise ValueError("Release 已变更")
            cmd = ["gh", "release", "delete", tag, "--repo", args.repo, "--yes"]
            if args.cleanup_tags:
                cmd.append("--cleanup-tag")
            subprocess.run(cmd, capture_output=True, timeout=30, check=True)
            deleted.append(tag)
        except (OSError, subprocess.SubprocessError, ValueError, KeyError):
            failed.append(tag)
            break
    return deleted, failed


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--repo", default=os.getenv("GITHUB_REPOSITORY"))
    parser.add_argument("--keep", type=int, default=30)
    parser.add_argument("--min-age-days", type=int, default=7)
    parser.add_argument("--pinned", default=os.getenv("WHARF_PINNED_BUILDS", ""))
    parser.add_argument("--current-build")
    parser.add_argument("--cleanup-tags", action=argparse.BooleanOptionalAction, default=True)
    parser.add_argument("--apply", action="store_true")
    parser.add_argument("--max-deletes", type=int, default=50)
    parser.add_argument("--delay-ms", type=int, default=300)
    parser.add_argument("--json-out", type=Path)
    parser.add_argument("--summary-out", type=Path)
    parser.add_argument("--releases-json", type=Path)
    args = parser.parse_args(argv)
    warnings = []
    pinned = parse_pinned_list(args.pinned, warnings)
    if args.delay_ms < 0 or (not args.repo and not args.releases_json):
        parser.error("请指定仓库或离线文件，延迟不能为负")
    if args.apply:
        if warnings:
            parser.error("钉住列表中有无效构建号")
        if (args.releases_json or os.getenv("GITHUB_EVENT_NAME") != "workflow_dispatch"
                or args.repo != os.getenv("GITHUB_REPOSITORY")):
            parser.error("只允许手动工作流显式开启清理")
        apply = json.loads(Path(os.environ["GITHUB_EVENT_PATH"]).read_text())["inputs"].get("apply")
        if apply is not True and apply != "true":
            parser.error("只允许手动工作流显式开启清理")

    formal = formal_commits()
    releases = (json.loads(args.releases_json.read_text()) if args.releases_json
                else fetch_releases(args.repo, formal))
    plan = plan_prune(releases, formal, pinned, args.current_build, args.keep,
                      args.min_age_days, datetime.now(timezone.utc), args.max_deletes)
    plan["warnings"] = warnings
    deleted, failed = [], []
    if args.apply:
        plan["mode"] = "APPLY"
        deleted, failed = delete_releases(args, plan, releases)
    plan.update(deleted=deleted, failed=failed)
    summary = render_summary_md(plan, deleted, failed)
    print(summary)
    if args.summary_out:
        args.summary_out.write_text(summary)
    if args.json_out:
        args.json_out.write_text(json.dumps(plan, ensure_ascii=False, indent=2) + "\n")
    return int(bool(failed))


if __name__ == "__main__":
    try:
        sys.exit(main())
    except (OSError, subprocess.SubprocessError, ValueError, KeyError, TypeError) as exc:
        sys.exit(f"无法安全核对清理清单，已停止（{exc}）")
