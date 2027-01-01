import assert from "node:assert/strict";
import { test } from "node:test";
import {
  domainDoctorLayerLabel,
  extractAlertReason,
  extractRouteDiagnosis,
  firingSeverity,
  formatDuration,
  formatInboxGroupTitle,
  formatShortClock,
  groupInboxItems,
  isRouteDiagnosisHealthy,
  issueSeverity,
  partitionInboxEntries,
  resolveDrawerTarget,
  resolveFiringGroup,
  resolveIssueStableIds,
  runWithConcurrency,
  severityLabel,
  summarizeInbox,
} from "../src/lib/alertView.ts";
import {
  buildDomainBanReason,
  collectSyncWarnings,
  describeBanImpact,
  detectLocalProtectedReason,
  isHighImpactBan,
} from "../src/lib/banView.ts";
import {
  groupHistoryEntries,
  historySourceKind,
  historyStateBadge,
  matchesHistoryStateFilter,
  pairAlertHistory,
} from "../src/lib/historyView.ts";

test("级别映射：digest 显示提醒，urgent 显示紧急，旧后端回退规则级别", () => {
  const alerts = {
    rules: [
      { id: "domain_down", level: "urgent" },
      { id: "cert_expiring", level: "digest" },
    ],
    notices: [{ id: "auto_ban", level: "digest" }],
    custom_rules: [{ name: "slow_api", level: "digest" }],
  };

  assert.equal(firingSeverity({ rule: "domain_down", subject: "a.example.com", title: "打不开", since: 1, level: "digest" }, alerts), "warn");
  assert.equal(firingSeverity({ rule: "cert_expiring", subject: "a.example.com", title: "快到期", since: 1, level: "urgent" }, alerts), "error");
  assert.equal(firingSeverity({ rule: "cert_expiring", subject: "a.example.com", title: "快到期", since: 1 }, alerts), "warn");
  assert.equal(firingSeverity({ rule: "auto_ban", subject: "s1", title: "自动封禁", since: 1 }, alerts), "warn");
  assert.equal(firingSeverity({ rule: "slow_api", subject: "app", title: "延迟高", since: 1 }, alerts), "warn");
  assert.equal(firingSeverity({ rule: "unknown_rule", subject: "s1", title: "未知", since: 1 }, alerts), "error");

  assert.equal(severityLabel("error"), "紧急");
  assert.equal(severityLabel("warn"), "提醒");
  assert.equal(severityLabel("update"), "可更新");

  assert.equal(issueSeverity({ code: "update_available", level: "info" }), "update");
  assert.equal(issueSeverity({ code: "server_offline", level: "fault" }), "error");
  assert.equal(issueSeverity({ code: "exposed_port", level: "warn" }), "warn");
});

test("持续时间格式化：支持天小时、分钟、秒与空值", () => {
  const day = 24 * 3600 * 1000;
  const hour = 3600 * 1000;
  const min = 60 * 1000;

  assert.equal(formatDuration(day + 14 * hour + 12 * min), "1 天 14 小时");
  assert.equal(formatDuration(4 * min), "4 分钟");
  assert.equal(formatDuration(2 * hour + 5 * min), "2 小时 5 分钟");
  assert.equal(formatDuration(3 * hour), "3 小时");
  assert.equal(formatDuration(45 * 1000), "45 秒");
  assert.equal(formatDuration(0), "不到 1 分钟");
  assert.equal(formatShortClock(null), "");
  assert.match(formatShortClock(1_766_800_000_000), /^\d{2}-\d{2} \d{2}:\d{2}$/);
});

test("稳定身份与防误报已恢复：标题数字变化、issue 转 alert 与接口未就绪都不判已恢复", () => {
  const round1 = [
    {
      code: "disk_low",
      subject: { kind: "server", name: "s1" },
      title: "服务器 s1 磁盘只剩 4.2 GB",
    },
    {
      code: "disk_low",
      subject: { kind: "server", name: "s1" },
      title: "服务器 s1 Docker 所在磁盘只剩 3.1 GB",
    },
    {
      code: "unmanaged_container",
      subject: { kind: "server", name: "s1" },
      title: "s1 上的 app-1 已出现 3 小时，尚未纳管",
    },
    {
      code: "unmanaged_container",
      subject: { kind: "server", name: "s1" },
      title: "s1 上的 app-2 已出现 5 小时，尚未纳管",
    },
    {
      code: "traffic_quota",
      subject: { kind: "server", name: "s1" },
      title: "服务器 s1 本期流量已用 85%",
      alert: { rule: "traffic_quota", subject: "s1" },
    },
  ];
  const ids1 = resolveIssueStableIds(round1);
  // 同 code 同 subject 多条可区分
  assert.notEqual(ids1[0], ids1[1]);
  assert.notEqual(ids1[2], ids1[3]);
  // 带 alert 的 issue 统一用 alert:rule/subject
  assert.equal(ids1[4], "alert:traffic_quota/s1");

  // 下一轮轮询：数字全变且删掉一条同机磁盘/容器，剩余条目的 ID 纹丝不动
  const round2 = [
    {
      code: "disk_low",
      subject: { kind: "server", name: "s1" },
      title: "服务器 s1 磁盘只剩 3.8 GB",
    },
    {
      code: "unmanaged_container",
      subject: { kind: "server", name: "s1" },
      title: "s1 上的 app-1 已出现 4 小时，尚未纳管",
    },
  ];
  const ids2 = resolveIssueStableIds(round2);
  assert.equal(ids2[0], ids1[0]);
  assert.equal(ids2[1], ids1[2]);

  // 抽屉开着时，数字变化不算恢复，标题更新为最新值
  const diskSnap = {
    id: ids1[0],
    severity: "warn",
    title: round1[0].title,
    targetObj: "s1",
    acked: false,
    issue: { code: "disk_low" },
  };
  const diskLive = { ...diskSnap, title: round2[0].title };
  const resolvedDisk = resolveDrawerTarget(
    { kind: "item", key: diskSnap.id, snapshot: diskSnap },
    [diskLive],
    { canJudgeRecovered: true },
  );
  assert.equal(resolvedDisk?.recovered, false);
  assert.equal(resolvedDisk?.kind, "item");
  assert.equal(resolvedDisk?.item.title, "服务器 s1 磁盘只剩 3.8 GB");

  // 同一告警先以 issue 出现，随后 /api/alerts 返回换成 firing，ID 相同不误判恢复
  const trafficIssue = {
    id: ids1[4],
    severity: "warn",
    title: round1[4].title,
    targetObj: "s1",
    acked: false,
    alert: { rule: "traffic_quota", subject: "s1" },
  };
  const trafficFiring = {
    id: "alert:traffic_quota/s1",
    severity: "warn",
    title: "服务器 s1 本期流量已用 88%",
    targetObj: "s1",
    acked: false,
    since: 1000,
    alert: { rule: "traffic_quota", subject: "s1" },
  };
  const resolvedTraffic = resolveDrawerTarget(
    { kind: "item", key: trafficIssue.id, snapshot: trafficIssue },
    [trafficFiring],
    { canJudgeRecovered: true },
  );
  assert.equal(resolvedTraffic?.recovered, false);
  assert.equal(resolvedTraffic?.item.title, "服务器 s1 本期流量已用 88%");

  // 接口尚未加载或请求失败时（canJudgeRecovered=false），找不到也不得判定已恢复
  const notReady = resolveDrawerTarget(
    { kind: "item", key: diskSnap.id, snapshot: diskSnap },
    [],
    { canJudgeRecovered: false },
  );
  assert.equal(notReady?.recovered, false);
  assert.equal(notReady?.item.title, diskSnap.title);
});

test("同因合并与全站统一计数：15 个同入口域名各处都计 1，2 个拆为 2 行，合并项抽屉成员变动实时重算", () => {
  const mkDomain = (i, group, sev = "error") => ({
    id: `alert:domain_down/d${i}.example.com`,
    severity: sev,
    title: `域名 d${i}.example.com 打不开`,
    targetObj: `d${i}.example.com`,
    summary: "域名打不开",
    acked: false,
    since: 1000 + i * 100,
    group,
    alert: { rule: "domain_down", subject: `d${i}.example.com` },
  });

  const fifteen = Array.from({ length: 15 }, (_, i) => mkDomain(i + 1, "gw1"));
  const grouped15 = groupInboxItems(fifteen);
  assert.equal(grouped15.length, 1);
  assert.equal(grouped15[0].kind, "group");
  assert.equal(grouped15[0].members.length, 15);
  assert.equal(grouped15[0].ackableMembers.length, 15);
  assert.equal(grouped15[0].title, "入口 gw1 下 15 个域名打不开");
  assert.equal(grouped15[0].earliestSince, 1100);

  // 合并项抽屉成员从 15 -> 12 -> 2 -> 1，标题/级别/开始时间均重算且保持合并项视图
  const target = { kind: "group", key: grouped15[0].key, snapshot: grouped15[0] };
  const live12 = fifteen.slice(3); // 去掉前 3 个，earliestSince 变为 1400
  const r12 = resolveDrawerTarget(target, live12, { canJudgeRecovered: true });
  assert.equal(r12?.kind, "group");
  assert.equal(r12?.recovered, false);
  assert.equal(r12?.group.title, "入口 gw1 下 12 个域名打不开");
  assert.equal(r12?.group.earliestSince, 1400);

  const live2 = [mkDomain(14, "gw1", "warn"), mkDomain(15, "gw1", "warn")];
  const r2 = resolveDrawerTarget(target, live2, { canJudgeRecovered: true });
  assert.equal(r2?.kind, "group");
  assert.equal(r2?.recovered, false);
  assert.equal(r2?.group.title, "入口 gw1 下 2 个域名打不开");
  assert.equal(r2?.group.severity, "warn");
  assert.equal(r2?.group.earliestSince, 2400);

  const live1 = [mkDomain(15, "gw1", "warn")];
  const r1 = resolveDrawerTarget(target, live1, { canJudgeRecovered: true });
  assert.equal(r1?.kind, "group");
  assert.equal(r1?.recovered, false);
  assert.equal(r1?.group.title, "入口 gw1 下 1 个域名打不开");

  const r0NotReady = resolveDrawerTarget(target, [], { canJudgeRecovered: false });
  assert.equal(r0NotReady?.recovered, false);
  const r0Ready = resolveDrawerTarget(target, [], { canJudgeRecovered: true });
  assert.equal(r0Ready?.recovered, true);

  // 2 个同入口域名 → 2 行，不合并；不同入口不跨入口合并
  assert.equal(groupInboxItems([mkDomain(1, "gw2"), mkDomain(2, "gw2")]).length, 2);
  assert.equal(
    groupInboxItems([
      mkDomain(1, "gw1"),
      mkDomain(2, "gw1"),
      mkDomain(3, "gw2"),
      mkDomain(4, "gw2"),
    ]).length,
    4,
  );

  // 6 台服务器有未确认的公网端口（不可 ack）
  const ports = Array.from({ length: 6 }, (_, i) => ({
    id: `issue:exposed_port:server:s${i + 1}`,
    severity: "warn",
    title: `s${i + 1} 有 2 个未确认的公网端口`,
    targetObj: `s${i + 1}`,
    acked: false,
    issue: { code: "exposed_port" },
  }));
  const groupedPorts = groupInboxItems(ports);
  assert.equal(groupedPorts.length, 1);
  assert.equal(groupedPorts[0].title, "6 台服务器有未确认的公网端口");
  assert.equal(groupedPorts[0].ackableMembers.length, 0);
  assert.equal(groupInboxItems(ports.slice(0, 2)).length, 1);
  assert.equal(groupInboxItems(ports.slice(0, 1))[0].kind, "item");

  // summarizeInbox 与 partitionInboxEntries 复用同一合并规则：15 个同入口域名在各处全计 1
  const routes = Array.from({ length: 15 }, (_, i) => ({
    gateway: "gw1",
    live_gateway: "gw1",
    spec: { hostname: `d${i + 1}.example.com` },
  }));
  const summary15 = summarizeInbox(
    {
      firing: Array.from({ length: 15 }, (_, i) => ({
        rule: "domain_down",
        subject: `d${i + 1}.example.com`,
        title: `域名 d${i + 1}.example.com 打不开`,
        since: 1000 + i * 100,
        level: "urgent",
        group: "gw1",
      })),
      rules: [{ id: "domain_down", name: "域名打不开", level: "urgent" }],
      notices: [],
      custom_rules: [],
    },
    [],
    routes,
  );
  assert.equal(summary15.counts.all, 1);
  assert.equal(summary15.counts.error, 1);
  assert.equal(summary15.urgentCount, 1);
  assert.equal(summary15.attentionEntries.length, 1);
  assert.equal(summary15.activeEntries.length, 1);
  assert.equal(summary15.attentionEntries[0].kind, "group");
  assert.equal(summary15.attentionEntries[0].title, "入口 gw1 下 15 个域名打不开");

  // partitionInboxEntries 与 summarizeInbox 一致
  const part = partitionInboxEntries(fifteen);
  assert.equal(part.counts.all, 1);
  assert.equal(part.counts.error, 1);
  assert.equal(part.attentionEntries.length, 1);
});

test("旧后端 domain_down 缺少 group 时回退路由网关，且待处理汇总去重一致", () => {
  const routes = [
    { gateway: "gw1", live_gateway: "gw-bak", spec: { hostname: "a.example.com" } },
  ];
  assert.equal(
    resolveFiringGroup({ rule: "domain_down", subject: "a.example.com", title: "", since: 1 }, routes),
    "gw-bak",
  );
  assert.equal(
    resolveFiringGroup({ rule: "domain_down", subject: "a.example.com", title: "", since: 1, group: "gw-direct" }, routes),
    "gw-direct",
  );

  const summary = summarizeInbox(
    {
      firing: [
        { rule: "domain_down", subject: "a.example.com", title: "域名打不开", since: 1000, level: "urgent" },
        { rule: "cert_expiring", subject: "b.example.com", title: "证书快到期", since: 2000, level: "digest" },
        {
          rule: "server_offline",
          subject: "s1",
          title: "s1 离线",
          since: 3000,
          level: "urgent",
          ack: { by: "admin", at: 4000 },
        },
      ],
      rules: [],
      notices: [],
      custom_rules: [],
    },
    [
      {
        code: "route_down",
        level: "fault",
        title: "域名打不开",
        subject: { kind: "route", name: "a.example.com" },
        alert: { rule: "domain_down", subject: "a.example.com" },
      },
      {
        code: "update_available",
        level: "info",
        title: "app 有更新",
        subject: { kind: "service", name: "app" },
      },
    ],
    routes,
  );

  assert.equal(summary.urgentCount, 1);
  assert.equal(summary.warnCount, 1);
  assert.equal(summary.updateCount, 1);
  assert.equal(summary.ackedCount, 1);
  assert.equal(summary.counts.all, 3);
  assert.equal(summary.attentionEntries.length, 2);
});

test("告警记录分类：登录等一次性通知显示“通知”而非“未恢复”，有恢复通知不误标“已结束”，未加载不闪“已结束”", () => {
  const base = 1_766_800_020_000;
  const rows = [
    { id: 1, at: base, ok: false, source: "login", subject: null, title: "从新地址 203.0.113.5 登录控制面" },
    { id: 2, at: base + 1000, ok: false, source: "ssh_login", subject: "s1", title: "s1 有陌生来源的 SSH 登录" },
    { id: 3, at: base + 2000, ok: true, source: "security_receipt", subject: null, title: "已修改登录密码" },
    { id: 4, at: base + 3000, ok: true, source: "daily_digest", subject: null, title: "每日汇总" },
    { id: 5, at: base + 4000, ok: true, source: "update", subject: "app", title: "服务 app 有新版本" },
    { id: 6, at: base + 5000, ok: false, source: "auto_ban", subject: "route_401_403_surge", title: "自动封禁 1 个 IP" },
    // 有恢复概念但不在 alerts.firing 里的事件通知
    { id: 7, at: base + 6000, ok: false, source: "backup", subject: "db", title: "服务 db 备份失败" },
    { id: 8, at: base + 7000, ok: false, source: "task", subject: "cleanup", title: "定时任务 cleanup 失败" },
    // 由 alerts.firing 追踪的规则（未配对）
    { id: 9, at: base + 8000, ok: false, source: "server_offline", subject: "s1", title: "服务器 s1 离线" },
    { id: 10, at: base + 9000, ok: false, source: "server_offline", subject: "s2", title: "服务器 s2 离线" },
  ];

  // /api/alerts 未加载完时（alertsReady=false）：规则保持 firing，不先闪“已结束”
  const beforeAlerts = pairAlertHistory(rows, { alertsReady: false });
  assert.equal(beforeAlerts.find((r) => r.source === "login")?.state, "notice");
  assert.equal(beforeAlerts.find((r) => r.source === "ssh_login")?.state, "notice");
  assert.equal(beforeAlerts.find((r) => r.source === "security_receipt")?.state, "notice");
  assert.equal(beforeAlerts.find((r) => r.source === "daily_digest")?.state, "notice");
  assert.equal(beforeAlerts.find((r) => r.source === "update")?.state, "notice");
  assert.equal(beforeAlerts.find((r) => r.source === "auto_ban")?.state, "notice");
  assert.equal(beforeAlerts.find((r) => r.subject === "s1" && r.source === "server_offline")?.state, "firing");
  assert.equal(beforeAlerts.find((r) => r.subject === "s2" && r.source === "server_offline")?.state, "firing");

  // /api/alerts 加载完（仅 s1 仍在 firing）：s2 变“已结束”，backup/task 仍“未恢复”
  const afterAlerts = pairAlertHistory(rows, {
    alertsReady: true,
    alerts: {
      firing: [{ rule: "server_offline", subject: "s1", title: "s1 离线", since: base + 8000 }],
      rules: [{ id: "server_offline", name: "服务器离线", level: "urgent" }],
      notices: [
        { id: "login", name: "从新的地址登录控制面", level: "urgent" },
        { id: "backup", name: "服务备份失败和恢复", level: "urgent" },
        { id: "task", name: "定时任务失败和恢复", level: "urgent" },
      ],
    },
  });
  const loginRow = afterAlerts.find((r) => r.source === "login");
  assert.equal(loginRow?.state, "notice");
  assert.deepEqual(historyStateBadge("notice"), { tone: "idle", text: "通知" });
  assert.equal(matchesHistoryStateFilter("notice", "fire"), false);
  assert.equal(matchesHistoryStateFilter("notice", "ok"), false);

  assert.equal(afterAlerts.find((r) => r.source === "backup")?.state, "firing");
  assert.equal(afterAlerts.find((r) => r.source === "task")?.state, "firing");
  assert.equal(historySourceKind("heal"), "stateful_notice");
  assert.equal(historySourceKind("failover"), "stateful_notice");
  assert.equal(historySourceKind("db_corrupt"), "stateful_notice");

  const s1 = afterAlerts.find((r) => r.subject === "s1" && r.source === "server_offline");
  const s2 = afterAlerts.find((r) => r.subject === "s2" && r.source === "server_offline");
  assert.equal(s1?.state, "firing");
  assert.equal(s1?.isLiveFiring, true);
  assert.equal(s2?.state, "ended");
  assert.deepEqual(historyStateBadge("ended"), { tone: "idle", text: "已结束" });
  assert.equal(matchesHistoryStateFilter("ended", "fire"), false);
  assert.equal(matchesHistoryStateFilter("ended", "ok"), false);
});

test("告警记录合并汇总配对与旧数据同分钟合并：汇总触发+恢复合成 1 行并隐藏 30 条，汇总缺失时不丢，旧数据不写“同分钟”", () => {
  const t1 = 1_766_800_020_000;
  const t2 = t1 + 4 * 60_000;
  const fireTitle = "入口 gw1 下 15 个域名打不开";
  const recoverTitle = "入口 gw1 下 15 个域名恢复了";

  const fireMembers = Array.from({ length: 15 }, (_, i) => ({
    id: 100 + i,
    at: t1,
    ok: false,
    source: "domain_down",
    subject: `d${i + 1}.example.com`,
    title: `域名 d${i + 1}.example.com 打不开`,
    skipped: `并入合并通知：${fireTitle}`,
  }));
  const fireSummary = {
    id: 120,
    at: t1,
    ok: false,
    source: "domain_down",
    subject: null,
    title: fireTitle,
    body: "- d1.example.com：超时",
    meta: { gateway: "gw1", offenders: [], auto_actions: [] },
  };
  const recoverMembers = Array.from({ length: 15 }, (_, i) => ({
    id: 200 + i,
    at: t2,
    ok: true,
    source: "domain_down",
    subject: `d${i + 1}.example.com`,
    title: `域名 d${i + 1}.example.com 恢复了`,
    skipped: `并入合并通知：${recoverTitle}`,
  }));
  const recoverSummary = {
    id: 220,
    at: t2,
    ok: true,
    source: "domain_down",
    subject: null,
    title: recoverTitle,
    meta: { gateway: "gw1", offenders: [], auto_actions: [] },
  };

  // 32 条原始记录 → 1 行汇总（已恢复 · 4 分钟），隐藏 30 条被并入记录，15 个成员进抽屉列表
  const paired = pairAlertHistory(
    [recoverSummary, ...recoverMembers, fireSummary, ...fireMembers],
    { alertsReady: true, alerts: { firing: [] } },
  );
  assert.equal(paired.length, 1);
  assert.equal(paired[0].state, "recovered");
  assert.equal(paired[0].durationMs, 4 * 60_000);
  assert.equal(paired[0].title, fireTitle);
  assert.equal(paired[0].gateway, "gw1");
  assert.equal(paired[0].isSummary, true);
  assert.equal(paired[0].members?.length, 15);
  assert.equal(paired[0].members?.[0].state, "recovered");
  assert.equal(paired[0].members?.[0].durationMs, 4 * 60_000);

  // 搜索单域名（汇总行不在本页结果里）→ 单条照常配对显示，不能丢
  const searched = pairAlertHistory([fireMembers[11], recoverMembers[11]], {
    alertsReady: true,
    alerts: { firing: [] },
  });
  assert.equal(searched.length, 1);
  assert.equal(searched[0].subject, "d12.example.com");
  assert.equal(searched[0].state, "recovered");
  assert.equal(searched[0].durationMs, 4 * 60_000);

  // 旧数据无汇总：同一分钟、同一规则 ≥3 条合并为 1 行，标题为人话，不写“同分钟”
  const min0 = Math.floor(t1 / 60_000) * 60_000;
  const legacyBurst = [1, 2, 3].map((i) => ({
    id: 300 + i,
    at: min0 + i * 5000,
    ok: false,
    source: "domain_down",
    subject: `old${i}.example.com`,
    title: `域名 old${i}.example.com 打不开`,
  }));
  const twoOther = [1, 2].map((i) => ({
    id: 400 + i,
    at: min0 + i * 5000,
    ok: false,
    source: "http_5xx",
    subject: `svc${i}`,
    title: `svc${i} 5xx`,
  }));
  const grouped = groupHistoryEntries(pairAlertHistory([...legacyBurst, ...twoOther]), {
    ruleNameOf: (id) => (id === "domain_down" ? "域名打不开" : id),
    formatTitle: formatInboxGroupTitle,
  });
  assert.equal(grouped.length, 3);
  const grp = grouped.find((g) => g.kind === "group");
  assert.equal(grp?.members.length, 3);
  assert.equal(grp?.title, "3 个域名打不开");
  assert.ok(!grp?.title.includes("同分钟"));
});

test("封禁辅助、原因提取、受保护地址检测与单域名体检层解析", () => {
  assert.equal(buildDomainBanReason(42, ""), "手动封禁：近期 42 次请求");
  assert.equal(buildDomainBanReason(18, "401,403"), "手动封禁：近期 18 次 401/403");
  assert.equal(buildDomainBanReason(9, "429"), "手动封禁：近期 9 次 429");

  assert.equal(isHighImpactBan("route", 86400), false);
  assert.equal(isHighImpactBan("global", 86400), true);
  assert.equal(isHighImpactBan("route", null), true);
  assert.ok(describeBanImpact({ scopeKind: "global", ttlSecs: null, gatewayCount: 2 }).includes("全部 2 个 Web 入口"));
  assert.ok(describeBanImpact({ scopeKind: "global", ttlSecs: 86400, isSshAlert: true }).includes("不拦截服务器 SSH 端口"));

  assert.ok(detectLocalProtectedReason("100.64.0.10"));
  assert.ok(detectLocalProtectedReason("127.0.0.1"));
  assert.ok(detectLocalProtectedReason("203.0.113.5", { serverIps: ["203.0.113.5"] }));
  assert.ok(detectLocalProtectedReason("203.0.113.9", { activeLeaseCidrs: ["203.0.113.9/32"] }));
  assert.equal(detectLocalProtectedReason("203.0.113.50", { serverIps: ["203.0.113.5"] }), null);

  assert.deepEqual(
    collectSyncWarnings([
      { sync_warnings: ["gw1 离线", ""] },
      { sync_warnings: ["gw1 离线", "gw2 超时"] },
      null,
    ]),
    ["gw1 离线", "gw2 超时"],
  );

  assert.equal(
    extractAlertReason("连续 3 次检查失败：HTTPS 超时。诊断：wharf doctor a.example.com\n查看：https://core.example.com/domains/a.example.com"),
    "连续 3 次检查失败：HTTPS 超时",
  );
  assert.equal(extractAlertReason("查看：https://core.example.com"), "查看：https://core.example.com");

  assert.equal(domainDoctorLayerLabel("link"), "上游");
  const diag = extractRouteDiagnosis(
    {
      routes: [
        {
          hostname: "a.example.com",
          url: "https://a.example.com",
          checks: [
            { layer: "dns", subject: "a.example.com", status: "ok", detail: "正常", at: "" },
            { layer: "https", subject: "a.example.com", status: "ok", detail: "正常", at: "" },
          ],
        },
      ],
    },
    "a.example.com",
  );
  assert.equal(isRouteDiagnosisHealthy(diag), true);
});

test("排序与并发队列：紧急优先、同级按开始时间从新到旧，并发上限 3 且支持停止发新请求", async () => {
  const entries = groupInboxItems([
    { id: "u1", severity: "update", title: "更新", targetObj: "app", acked: false },
    { id: "w1", severity: "warn", title: "旧提醒", targetObj: "s1", acked: false, since: 1000 },
    { id: "w2", severity: "warn", title: "新提醒", targetObj: "s2", acked: false, since: 5000 },
    { id: "e1", severity: "error", title: "旧紧急", targetObj: "s3", acked: false, since: 2000 },
    { id: "e2", severity: "error", title: "新紧急", targetObj: "s4", acked: false, since: 9000 },
  ]);
  assert.deepEqual(
    entries.map((e) => (e.kind === "item" ? e.item.id : e.key)),
    ["e2", "e1", "w2", "w1", "u1"],
  );

  let active = 0;
  let peak = 0;
  const started = [];
  let stopped = false;
  await runWithConcurrency(
    [1, 2, 3, 4, 5, 6, 7],
    3,
    async (item) => {
      started.push(item);
      active += 1;
      peak = Math.max(peak, active);
      await new Promise((r) => setTimeout(r, 5));
      if (started.length >= 4) stopped = true;
      active -= 1;
    },
    () => stopped,
  );
  assert.ok(peak <= 3);
  assert.ok(started.length < 7);
});
