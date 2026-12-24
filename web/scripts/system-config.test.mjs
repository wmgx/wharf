import assert from "node:assert/strict";
import { test } from "node:test";
import { buildConfigDraft, planConfigChanges } from "../src/lib/systemConfig.ts";

function sampleItems() {
  return [
    {
      key: "defaults.global",
      value: { limits: { memory_mb: 512, cpu_milli: 500 }, log_max: { max_bytes: 5242880, max_files: 2 } },
      default_value: {},
      value_type: "service_defaults",
      customized: true,
      readonly: false,
      description: "新建服务的全局默认值",
    },
    {
      key: "egress.api_via",
      value: "s1",
      default_value: null,
      value_type: "server",
      customized: true,
      readonly: false,
      description: "控制面 API 使用的出口服务器",
    },
    {
      key: "oidc.email",
      value: "ops@example.test",
      default_value: null,
      value_type: "email",
      customized: true,
      readonly: false,
      description: "OIDC 默认邮箱",
    },
    {
      key: "alerts.include_logs",
      value: false,
      default_value: false,
      value_type: "bool",
      customized: false,
      readonly: false,
      description: "告警附带日志",
    },
    {
      key: "alerts.digest_hour",
      value: 9,
      default_value: 9,
      value_type: "integer",
      customized: false,
      readonly: false,
      description: "每日告警汇总时刻",
    },
    {
      key: "core.timezone",
      value: "Asia/Shanghai",
      default_value: "Asia/Shanghai",
      value_type: "timezone",
      customized: false,
      readonly: false,
      description: "调度及日期解析使用的固定时区",
    },
    {
      key: "core.heartbeat_url",
      value: null,
      default_value: null,
      value_type: "url",
      customized: false,
      readonly: false,
      description: "服务心跳报到基地址",
    },
    {
      key: "core.deadman_url",
      value: "https://hc-ping.com/…",
      default_value: null,
      value_type: "url",
      customized: true,
      readonly: false,
      description: "控制面外部反向心跳地址",
    },
    {
      key: "core.deadman_interval_mins",
      value: 5,
      default_value: 5,
      value_type: "integer",
      customized: false,
      readonly: false,
      description: "控制面外部反向心跳间隔（分钟）",
    },
    {
      key: "retention.audit_days",
      value: 90,
      default_value: 90,
      value_type: "integer",
      customized: false,
      readonly: false,
      description: "审计保留天数",
    },
    {
      key: "retention.metrics_days",
      value: 14,
      default_value: 14,
      value_type: "integer",
      customized: false,
      readonly: false,
      description: "指标保留天数",
    },
    {
      key: "retention.events_days",
      value: 90,
      default_value: 90,
      value_type: "integer",
      customized: false,
      readonly: false,
      description: "事件保留天数",
    },
    {
      key: "retention.secret_keep_days",
      value: 7,
      default_value: 7,
      value_type: "integer",
      customized: false,
      readonly: false,
      description: "轮换后的旧密钥保留天数",
    },
    {
      key: "protection.hosts",
      value: "s1,s2",
      default_value: null,
      value_type: "string",
      customized: true,
      readonly: false,
      description: "允许 SSH 与防火墙纳管的服务器，逗号分隔",
    },
    {
      key: "core_backup.to",
      value: "s2",
      default_value: null,
      value_type: "server",
      customized: true,
      readonly: true,
      description: "控制面备份服务器",
    },
  ];
}

test("系统设置草稿完整保留脱敏反向心跳并正确生成结构化变更与清空操作", () => {
  const items = sampleItems();
  const draft = buildConfigDraft(items);

  assert.equal(draft.defaults.memoryMb, "512");
  assert.equal(draft.defaults.cpuCores, "0.5");
  assert.equal(draft.defaults.logMaxMb, "5");
  assert.equal(draft.defaults.logMaxFiles, "2");
  assert.equal(draft.deadmanUrlInput, "");
  assert.deepEqual(draft.protectionHosts, ["s1", "s2"]);

  // 未改动时不生成任何变更，且不会误回写脱敏后的 deadman_url
  assert.deepEqual(planConfigChanges(items, draft).mutations, []);

  // 主路径：修改保留天数、全局默认值、出口清空、告警开关，同时保持 deadman_url 不动
  const next = {
    ...draft,
    egressVia: "",
    alertsIncludeLogs: true,
    retention: { ...draft.retention, "retention.audit_days": "30" },
    defaults: { ...draft.defaults, cpuCores: "1.5", timezone: "UTC" },
  };
  const plan = planConfigChanges(items, next);
  assert.equal(plan.error, null);
  assert.deepEqual(
    plan.mutations.map((m) => [m.key, m.op, m.value]),
    [
      ["egress.api_via", "delete", undefined],
      [
        "defaults.global",
        "put",
        {
          timezone: "UTC",
          limits: { memory_mb: 512, cpu_milli: 1500, pids: null },
          log_max: { max_bytes: 5242880, max_files: 2 },
        },
      ],
      ["alerts.include_logs", "put", true],
      ["retention.audit_days", "put", 30],
    ],
  );
  assert.deepEqual(plan.dirtySections, ["base", "defaults", "alerts", "retention"]);

  // 清除已配置的脱敏反向心跳地址应触发 delete
  const cleared = planConfigChanges(items, { ...draft, deadmanUrlClear: true });
  assert.equal(cleared.error, null);
  assert.deepEqual(
    cleared.mutations.map((m) => [m.key, m.op]),
    [["core.deadman_url", "delete"]],
  );
});

test("系统设置拦截非法时区、半填日志轮转与越界天数", () => {
  const items = sampleItems();
  const base = buildConfigDraft(items);

  const badTz = planConfigChanges(items, { ...base, timezone: "Mars/Phobos" });
  assert.ok(badTz.error?.includes("时区"));

  const halfLog = planConfigChanges(items, {
    ...base,
    defaults: { ...base.defaults, logMaxMb: "10", logMaxFiles: "" },
  });
  assert.ok(halfLog.error?.includes("同时填写"));

  const badDays = planConfigChanges(items, {
    ...base,
    retention: { ...base.retention, "retention.metrics_days": "3" },
  });
  assert.ok(badDays.error?.includes("7 到 90"));
});
