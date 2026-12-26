import assert from "node:assert/strict";
import { test } from "node:test";
import {
  domainDoctorLayerLabel,
  extractAlertReason,
  extractRouteDiagnosis,
  firingSeverity,
  formatDuration,
  formatOngoingDuration,
  formatShortClock,
  groupHistoryEntries,
  groupInboxItems,
  isRouteDiagnosisHealthy,
  issueSeverity,
  pairAlertHistory,
  resolveFiringGroup,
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
  // 旧后端缺少 level 时回退规则/通知/自定义规则定义，找不到则默认 urgent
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

test("持续时间格式化：支持天小时、分钟、秒，无开始时间返回 null", () => {
  const day = 24 * 3600 * 1000;
  const hour = 3600 * 1000;
  const min = 60 * 1000;

  assert.equal(formatDuration(day + 14 * hour + 12 * min), "1 天 14 小时");
  assert.equal(formatDuration(4 * min), "4 分钟");
  assert.equal(formatDuration(2 * hour + 5 * min), "2 小时 5 分钟");
  assert.equal(formatDuration(3 * hour), "3 小时");
  assert.equal(formatDuration(45 * 1000), "45 秒");
  assert.equal(formatDuration(0), "不到 1 分钟");

  const now = 1_766_800_000_000;
  assert.equal(formatOngoingDuration(now - (day + 14 * hour), now), "已持续 1 天 14 小时");
  assert.equal(formatOngoingDuration(now - 500, now), "已持续不到 1 分钟");
  assert.equal(formatOngoingDuration(undefined, now), null);
  assert.equal(formatOngoingDuration(null, now), null);
});

test("同因合并：15 个同入口域名合为 1 行成员 15，2 个拆为 2 行，公网端口按 code 合并", () => {
  const mkDomain = (i, group) => ({
    id: `alert:domain_down/d${i}.example.com`,
    severity: "error",
    title: `域名 d${i}.example.com 打不开`,
    targetObj: `d${i}.example.com`,
    summary: "域名打不开",
    acked: false,
    since: 1000 + i * 100,
    group,
    alert: { rule: "domain_down", subject: `d${i}.example.com` },
  });

  // 15 个同入口域名 → 1 行、成员 15
  const fifteen = Array.from({ length: 15 }, (_, i) => mkDomain(i + 1, "gw1"));
  const grouped15 = groupInboxItems(fifteen);
  assert.equal(grouped15.length, 1);
  assert.equal(grouped15[0].kind, "group");
  assert.equal(grouped15[0].members.length, 15);
  assert.equal(grouped15[0].ackableMembers.length, 15);
  assert.equal(grouped15[0].title, "入口 gw1 下 15 个域名打不开");
  assert.equal(grouped15[0].earliestSince, 1100);
  assert.equal(grouped15[0].autoExpand, false);

  // 搜索命中成员时自动展开
  const searched = groupInboxItems(fifteen, { searchQuery: "d12.example.com" });
  assert.equal(searched[0].kind, "group");
  assert.equal(searched[0].autoExpand, true);

  // 2 个同入口域名 → 2 行，不合并
  const two = [mkDomain(1, "gw2"), mkDomain(2, "gw2")];
  const grouped2 = groupInboxItems(two);
  assert.equal(grouped2.length, 2);
  assert.equal(grouped2[0].kind, "item");
  assert.equal(grouped2[1].kind, "item");

  // 不同入口的 domain_down 不跨入口合并
  const mixed = [
    mkDomain(1, "gw1"),
    mkDomain(2, "gw1"),
    mkDomain(3, "gw2"),
    mkDomain(4, "gw2"),
  ];
  assert.equal(groupInboxItems(mixed).length, 4);

  // 6 台服务器有未确认的公网端口（不可 ack）
  const ports = Array.from({ length: 6 }, (_, i) => ({
    id: `issue:exposed_port:s${i + 1}`,
    severity: "warn",
    title: `s${i + 1} 有 2 个未确认的公网端口`,
    targetObj: `s${i + 1}`,
    acked: false,
    issue: { code: "exposed_port" },
  }));
  const groupedPorts = groupInboxItems(ports);
  assert.equal(groupedPorts.length, 1);
  assert.equal(groupedPorts[0].kind, "group");
  assert.equal(groupedPorts[0].title, "6 台服务器有未确认的公网端口");
  assert.equal(groupedPorts[0].ackableMembers.length, 0);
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
      // 与 firing 重复，应去重
      {
        code: "route_down",
        level: "fault",
        title: "域名打不开",
        subject: { kind: "route", name: "a.example.com" },
        alert: { rule: "domain_down", subject: "a.example.com" },
      },
      // 更新项不计入 attentionItems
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
  assert.equal(summary.attentionItems.length, 2);
});

test("告警记录配对与同分钟合并：触发+恢复合为 1 行并算对持续时间，同分钟≥3条可展开", () => {
  const base = 1_766_800_020_000;
  const rows = [
    // 最新在前的接口顺序
    { id: 2, at: base + 4 * 60_000, ok: true, source: "domain_down", subject: "a.example.com", title: "域名恢复" },
    { id: 1, at: base, ok: false, source: "domain_down", subject: "a.example.com", title: "域名 a.example.com 打不开", body: "失败" },
    // 未恢复
    { id: 3, at: base + 10_000, ok: false, source: "server_offline", subject: "s1", title: "s1 离线" },
    // 找不到触发的孤立恢复
    { id: 4, at: base + 20_000, ok: true, source: "cert_expiring", subject: "c.example.com", title: "证书续期" },
  ];

  const paired = pairAlertHistory(rows);
  assert.equal(paired.length, 3);

  const rec = paired.find((p) => p.subject === "a.example.com");
  assert.equal(rec?.state, "recovered");
  assert.equal(rec?.durationMs, 4 * 60_000);
  assert.equal(rec?.statusText, "已恢复 · 持续 4 分钟");

  const firing = paired.find((p) => p.subject === "s1");
  assert.equal(firing?.state, "firing");
  assert.equal(firing?.statusText, "未恢复");

  const lone = paired.find((p) => p.subject === "c.example.com");
  assert.equal(lone?.state, "recover_only");
  assert.equal(lone?.statusText, "已恢复");

  // 同一分钟、同一规则 3 条合并；2 条不合并
  const min0 = Math.floor(base / 60_000) * 60_000;
  const burst = [1, 2, 3].map((i) => ({
    id: 100 + i,
    at: min0 + i * 5000,
    ok: false,
    source: "domain_down",
    subject: `d${i}.example.com`,
    title: `域名 d${i}.example.com 打不开`,
  }));
  const twoOther = [1, 2].map((i) => ({
    id: 200 + i,
    at: min0 + i * 5000,
    ok: false,
    source: "http_5xx",
    subject: `svc${i}`,
    title: `svc${i} 5xx`,
  }));
  const grouped = groupHistoryEntries(
    pairAlertHistory([...burst, ...twoOther]),
    (id) => (id === "domain_down" ? "域名打不开" : id),
  );
  assert.equal(grouped.length, 3); // 1 group (3 domain_down) + 2 single items (http_5xx)
  const grp = grouped.find((g) => g.kind === "group");
  assert.equal(grp?.members.length, 3);
  assert.equal(grp?.title, "域名打不开（同分钟 3 条）");
});

test("封禁辅助、原因提取、受保护地址检测与单域名体检层解析", () => {
  // 原因文案（C.3）
  assert.equal(buildDomainBanReason(42, ""), "手动封禁：近期 42 次请求");
  assert.equal(buildDomainBanReason(18, "401,403"), "手动封禁：近期 18 次 401/403");
  assert.equal(buildDomainBanReason(9, "429"), "手动封禁：近期 9 次 429");

  // 高危判断与影响范围（C.2）
  assert.equal(isHighImpactBan("route", 86400), false);
  assert.equal(isHighImpactBan("global", 86400), true);
  assert.equal(isHighImpactBan("route", null), true);
  assert.ok(describeBanImpact({ scopeKind: "global", ttlSecs: null, gatewayCount: 2 }).includes("全部 2 个 Web 入口"));
  assert.ok(describeBanImpact({ scopeKind: "global", ttlSecs: 86400, isSshAlert: true }).includes("不拦截服务器 SSH 端口"));

  // 受保护地址本地检测
  assert.ok(detectLocalProtectedReason("100.64.0.10"));
  assert.ok(detectLocalProtectedReason("127.0.0.1"));
  assert.ok(detectLocalProtectedReason("203.0.113.5", { serverIps: ["203.0.113.5"] }));
  assert.ok(detectLocalProtectedReason("203.0.113.9", { activeLeaseCidrs: ["203.0.113.9/32"] }));
  assert.equal(detectLocalProtectedReason("203.0.113.50", { serverIps: ["203.0.113.5"] }), null);

  // sync_warnings 收集去重（C.4）
  assert.deepEqual(
    collectSyncWarnings([
      { sync_warnings: ["gw1 离线", ""] },
      { sync_warnings: ["gw1 离线", "gw2 超时"] },
      null,
    ]),
    ["gw1 离线", "gw2 超时"],
  );

  // 原因提取与回退
  assert.equal(
    extractAlertReason("连续 3 次检查失败：HTTPS 超时。诊断：wharf doctor a.example.com\n查看：https://core.example.com/domains/a.example.com"),
    "连续 3 次检查失败：HTTPS 超时",
  );
  assert.equal(extractAlertReason("查看：https://core.example.com"), "查看：https://core.example.com");

  // 单域名体检层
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

  // formatShortClock 格式化与空值
  assert.equal(formatShortClock(null), "");
  assert.match(formatShortClock(1_766_800_000_000), /^\d{2}-\d{2} \d{2}:\d{2}$/);

  // 并发最多 3 且 stopped 后停止启动新任务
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
