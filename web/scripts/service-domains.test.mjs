import assert from "node:assert/strict";
import { test } from "node:test";
import {
  canSetPrimaryServiceRoute,
  overviewHealthRoute,
  primaryEdgeUrl,
  primaryServiceRoute,
  serviceRegularRoutes,
  sortEdgeDomains,
  sortServiceRoutes,
} from "../src/lib/serviceDomains.ts";

const mkRoute = (hostname, extra = {}) => ({
  id: `rt_${hostname}`,
  url: `https://${hostname}`,
  spec: { hostname, service: "app", ...extra },
});

test("服务多域名排序优先展示主域名并把临时分享排在后面", () => {
  const routes = [
    mkRoute("share.example.test", { expires_at: Date.now() + 3600_000 }),
    mkRoute("a.example.test"),
    mkRoute("z.example.test"),
    mkRoute("m.example.test"),
  ];
  assert.deepEqual(
    sortServiceRoutes(routes, "z.example.test").map((r) => r.spec.hostname),
    ["z.example.test", "a.example.test", "m.example.test", "share.example.test"],
  );
  assert.equal(primaryServiceRoute(routes, "z.example.test")?.spec.hostname, "z.example.test");
  assert.equal(primaryServiceRoute(routes, null)?.spec.hostname, "a.example.test");
});

test("只有多常规非泛域名服务才允许切换主域名", () => {
  const status = {
    services: [
      { name: "app", spec: { server: "s1", source: { image: "nginx" }, primary_domain: "z.example.test" } },
      { name: "single", spec: { server: "s1", source: { image: "nginx" } } },
    ],
    routes: [
      mkRoute("a.example.test"),
      mkRoute("z.example.test"),
      mkRoute("*.example.test"),
      mkRoute("tmp.example.test", { expires_at: Date.now() + 60_000 }),
      mkRoute("only.example.test", { service: "single" }),
    ],
  };

  assert.deepEqual(
    serviceRegularRoutes(status, status.services[0]).map((r) => r.spec.hostname),
    ["z.example.test", "*.example.test", "a.example.test"],
  );
  assert.equal(canSetPrimaryServiceRoute(status.routes[0], status), true);
  assert.equal(canSetPrimaryServiceRoute(status.routes[1], status), false);
  assert.equal(canSetPrimaryServiceRoute(status.routes[2], status), false);
  assert.equal(canSetPrimaryServiceRoute(status.routes[3], status), false);
  assert.equal(canSetPrimaryServiceRoute(status.routes[4], status), false);
});

test("边缘应用域名排序与默认打开地址优先主域名", () => {
  const app = {
    spec: {
      account: "cf",
      kind: "worker",
      domains: ["a.example.test", "z.example.test"],
      primary_domain: "z.example.test",
    },
    live: { exists: true, url: "https://app.workers.dev", checked_at: "2026-01-01T00:00:00Z" },
  };
  assert.deepEqual(sortEdgeDomains(app.spec.domains, app.spec.primary_domain), [
    "z.example.test",
    "a.example.test",
  ]);
  assert.equal(primaryEdgeUrl(app), "https://z.example.test");
  assert.equal(
    primaryEdgeUrl({ spec: { account: "cf", kind: "worker", domains: [] }, live: app.live }),
    "https://app.workers.dev",
  );
});

test("概览健康卡片在显式设置主域名时始终展示主域名，不被副域名提醒盖掉", () => {
  const routes = [
    mkRoute("ai.example.test"),
    mkRoute("sub2api.example.test"),
  ];
  const tones = {
    "ai.example.test": "warn",
    "sub2api.example.test": "ok",
  };
  assert.equal(
    overviewHealthRoute(routes, "sub2api.example.test", (h) => tones[h] ?? "idle")?.spec.hostname,
    "sub2api.example.test",
  );
  assert.equal(
    overviewHealthRoute(routes, null, (h) => tones[h] ?? "idle")?.spec.hostname,
    "ai.example.test",
  );
});
