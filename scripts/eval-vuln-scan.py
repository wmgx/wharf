"""按漏洞组比较 OSV 扫描结果。PR 只拦截新增项。"""

import argparse
from collections import Counter, defaultdict
from datetime import date, timedelta
import json
from pathlib import Path
import sys
import tomllib

LEVELS = ("unknown", "low", "moderate", "high", "critical")
SOURCES = ("Cargo.lock", "web/package-lock.json", "deploy/caddy/sso/go.mod")


def classify_group_severity(group, vulns_by_id):
    try:
        score = float(group.get("max_severity", ""))
    except (ValueError, TypeError):
        score = None
    if score is not None and 0 < score <= 10:
        for threshold, level in [(9, "critical"), (7, "high"), (4, "moderate"), (0, "low")]:
            if score >= threshold:
                return level, score
    rank = 0
    for vid in group.get("ids", []):
        db = vulns_by_id.get(vid, {}).get("database_specific", {})
        level = db.get("severity", "").lower()
        if level == "medium":
            level = "moderate"
        if level in LEVELS:
            rank = max(rank, LEVELS.index(level))
    return LEVELS[rank], None


def extract_findings(scan_json):
    findings = []
    for result in scan_json["results"]:
        path = Path(result["source"]["path"])
        source = next((s for s in SOURCES if path.match(s)), str(path))
        for entry in result["packages"]:
            pkg = entry["package"]
            vulns = {v["id"]: v for v in entry.get("vulnerabilities", [])}
            groups = entry.get("groups", [])
            if vulns and not groups:
                raise ValueError("OSV 漏洞缺少分组")
            for group in groups:
                ids = group["ids"]
                if not ids:
                    raise ValueError("OSV 漏洞组缺少编号")
                aliases = set(group.get("aliases") or [])
                for vid in ids:
                    aliases.update(vulns.get(vid, {}).get("aliases") or [])
                severity, score = classify_group_severity(group, vulns)
                findings.append({
                    "source": source, "ecosystem": pkg["ecosystem"], "package": pkg["name"],
                    "version": pkg["version"], "ids": ids, "aliases": sorted(aliases),
                    "id_set": set(ids) | aliases, "severity": severity, "score": score,
                })
    return findings


def diff_findings(head_findings, base_findings):
    def key(item):
        return item["source"], item["ecosystem"], item["package"]

    known = defaultdict(set)
    for item in base_findings:
        known[key(item)].update(item["id_set"])
    introduced, preexisting = [], []
    for item in head_findings:
        if known[key(item)] & item["id_set"]:
            preexisting.append(item)
        else:
            introduced.append(item)
    return introduced, preexisting


def evaluate(head_json, base_json, fail_on):
    head = extract_findings(head_json)
    base = extract_findings(base_json) if base_json is not None else []
    introduced, preexisting = diff_findings(head, base)
    threshold = len(LEVELS) if fail_on == "none" else LEVELS.index(fail_on)
    blocking, warnings = [], []
    for item in introduced:
        if LEVELS.index(item["severity"]) >= threshold:
            blocking.append(item)
        else:
            warnings.append(item)
    return {
        "mode": "PR" if base_json is not None else "全量",
        "fail_on": fail_on, "passed": not blocking, "preexisting_count": len(preexisting),
        "counts": {"total": len(head), "introduced": len(introduced),
                   "blocking": len(blocking), "warnings": len(warnings)},
        "by_source": {s: Counter(f["severity"] for f in head if f["source"] == s) for s in SOURCES},
        "blocking": blocking, "warnings": warnings,
    }


def render_summary_md(result):
    counts = result["counts"]
    lines = [
        f"## 依赖漏洞 · {result['mode']} · 阈值 {result['fail_on']}",
        f"共 {counts['total']} 组，存量 {result['preexisting_count']}，"
        f"拦截 {counts['blocking']}，提醒 {counts['warnings']}。", "",
        "| 锁文件 | Critical | High | Moderate | Low | Unknown |", "|---|---:|---:|---:|---:|---:|",
    ]
    for source, levels in result["by_source"].items():
        cells = " | ".join(str(levels[level]) for level in reversed(LEVELS))
        lines.append(f"| `{source}` | {cells} |")
    if counts["introduced"]:
        lines.extend(["", "| 结果 | 锁文件 | 依赖 | 漏洞编号 | 等级 | 分数 |", "|---|---|---|---|---|---:|"])
        for label, items in [("拦截", result["blocking"]), ("提醒", result["warnings"])]:
            for item in items:
                lines.append(
                    f"| {label} | `{item['source']}` | `{item['package']}@{item['version']}` "
                    f"| {', '.join(item['ids'])} | {item['severity']} | {item['score'] or '—'} |"
                )
    return "\n".join(lines) + "\n"


def check_ignores(config, today):
    if "PackageOverrides" in config:
        raise ValueError("不允许使用 PackageOverrides")
    for rule in config.get("IgnoredVulns", []):
        if "ignoreUntil" in rule:
            raise ValueError("不允许使用已弃用的 ignoreUntil，请改用 effectiveUntil")
        expiry = rule.get("effectiveUntil")
        if (not rule.get("id", "").strip() or not rule.get("reason", "").strip()
                or type(expiry) is not date or expiry > today + timedelta(days=90)):
            raise ValueError("忽略项需填写 id、reason 和不超过 90 天的 effectiveUntil 日期")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--head", type=Path, required=True)
    parser.add_argument("--base", type=Path)
    parser.add_argument("--fail-on", choices=(*LEVELS[1:], "none"), default="high")
    parser.add_argument("--summary-out", type=Path)
    parser.add_argument("--json-out", type=Path)
    args = parser.parse_args()
    try:
        config = Path("osv-scanner.toml")
        if config.exists():
            check_ignores(tomllib.loads(config.read_text()), date.today())
        head = json.loads(args.head.read_text())
        base = json.loads(args.base.read_text()) if args.base else None
        if args.base and base is None:
            raise ValueError("基线为空")
        result = evaluate(head, base, args.fail_on)
        summary = render_summary_md(result)
        print(summary)
        if args.summary_out:
            args.summary_out.write_text(summary)
        if args.json_out:
            args.json_out.write_text(json.dumps(result, default=sorted, ensure_ascii=False, indent=2) + "\n")
        return int(not result["passed"])
    except (OSError, KeyError, ValueError, TypeError, AttributeError) as exc:
        parser.error(f"无法评估扫描结果（{exc}）")


if __name__ == "__main__":
    sys.exit(main())
