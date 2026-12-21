import assert from "node:assert/strict";
import { test } from "node:test";
import {
  groupChecksBySubject,
  groupServerChecks,
  parseCheckSubject,
  summarizeDoctor,
} from "../src/lib/doctorView.ts";

const at = "2026-12-22T00:00:00Z";

test("体检对象解析支持服务、服务器、网关与路由跳转路径", () => {
  assert.deepEqual(parseCheckSubject("服务 demo-app", "config"), {
    kindLabel: "服务",
    name: "demo-app",
    path: "/services/demo-app",
  });
  assert.deepEqual(parseCheckSubject("服务器 s1", "config"), {
    kindLabel: "服务器",
    name: "s1",
    path: "/servers/s1",
  });
  assert.deepEqual(parseCheckSubject("网关 gw1", "gateway"), {
    kindLabel: "网关",
    name: "gw1",
    path: "/domains?tab=entries&entry=gw1",
  });
  assert.deepEqual(parseCheckSubject("路由 a.example.com", "route"), {
    kindLabel: "路由",
    name: "a.example.com",
    path: "/domains/a.example.com",
  });
  assert.deepEqual(parseCheckSubject("s2", "agent"), {
    name: "s2",
    path: "/servers/s2",
  });
});

test("体检汇总与分组按严重度排序并归并同对象多项提醒", () => {
  const report = {
    checked_at: at,
    servers: [
      { layer: "agent", subject: "s1", status: "ok", detail: "在线", at },
      { layer: "agent", subject: "s2", status: "ok", detail: "在线", at },
      { layer: "network", subject: "s2", status: "bad", detail: "地址冲突", at },
    ],
    config: [
      { layer: "config", subject: "服务 app-b", status: "warn", detail: "使用了 latest 镜像", at },
      { layer: "config", subject: "服务 app-a", status: "warn", detail: "端口暴露到公网", at },
      { layer: "config", subject: "服务 app-a", status: "bad", detail: "证书已过期", at },
    ],
    routes: [
      {
        hostname: "ok.example.com",
        url: "https://ok.example.com",
        checks: [{ layer: "dns", subject: "ok.example.com", status: "ok", detail: "解析正常", at }],
      },
      {
        hostname: "bad.example.com",
        url: "https://bad.example.com",
        checks: [
          { layer: "dns", subject: "bad.example.com", status: "ok", detail: "解析正常", at },
          { layer: "https", subject: "bad.example.com", status: "bad", detail: "握手失败", at },
        ],
      },
    ],
  };

  const servers = groupServerChecks(report.servers);
  assert.deepEqual(
    servers.map((s) => [s.name, s.status, s.extras.length]),
    [
      ["s2", "bad", 1],
      ["s1", "ok", 0],
    ],
  );

  const groups = groupChecksBySubject(report.config);
  assert.deepEqual(
    groups.map((g) => [g.name, g.worst, g.items.length, g.items[0].status]),
    [
      ["app-a", "bad", 2, "bad"],
      ["app-b", "warn", 1, "warn"],
    ],
  );

  const summary = summarizeDoctor(report);
  assert.deepEqual(summary, {
    bad: 3,
    warn: 2,
    issues: 5,
    serversOk: 1,
    serversTotal: 2,
    routesOk: 1,
    routesWarn: 0,
    routesBad: 1,
    routesTotal: 2,
  });
});
