import assert from "node:assert/strict";
import { test } from "node:test";
import {
  formatImageRef,
  inUseImageIds,
  sortImageRows,
  sortUsageRows,
  summarizeUnused,
} from "../src/lib/resourceTop.ts";

test("镜像引用拆分仓库与标签，并缩短裸 sha256 摘要", () => {
  assert.deepEqual(formatImageRef("ghcr.io/demo/app:v1.2.3"), {
    primary: "ghcr.io/demo/app",
    tag: ":v1.2.3",
    digest: false,
  });
  assert.deepEqual(formatImageRef("localhost:5000/demo/app:latest"), {
    primary: "localhost:5000/demo/app",
    tag: ":latest",
    digest: false,
  });
  assert.deepEqual(
    formatImageRef("sha256:e85d511b2a8b883da8a1ac2fde39ecddacdc011734e9f89a14b7798d82d5a0d3"),
    { primary: "sha256:e85d511b2a8b", digest: true },
  );
  assert.deepEqual(
    formatImageRef("mysql@sha256:dce298587e0c5597ee79f3c302d28680ed1f7811d02010f91d0c9e5d47942aa4"),
    { primary: "mysql", tag: "@sha256:dce298587e0c", digest: true },
  );
});

test("资源排序始终将空值排在末尾，未引用汇总按占用降序排列", () => {
  const rows = [
    { name: "svc-a", kind: "service", server: "s1", cpu: null, mem: 100, memory_limit: null, memory_pct: null, net_rx: null, net_tx: null },
    { name: "svc-b", kind: "service", server: "s1", cpu: 0.4, mem: 200, memory_limit: 400, memory_pct: 50, net_rx: 10, net_tx: 20 },
    { name: "svc-c", kind: "agent", server: "s2", cpu: 2.1, mem: 50, memory_limit: 256, memory_pct: 19.5, net_rx: null, net_tx: null },
  ];

  assert.deepEqual(sortUsageRows(rows, "cpu", "desc").map((r) => r.name), ["svc-c", "svc-b", "svc-a"]);
  assert.deepEqual(sortUsageRows(rows, "cpu", "asc").map((r) => r.name), ["svc-b", "svc-c", "svc-a"]);
  assert.deepEqual(sortUsageRows(rows, "memory_pct", "desc").map((r) => r.name), ["svc-b", "svc-c", "svc-a"]);

  const summary = summarizeUnused({ s2: 120, s1: 2500, s3: 0 });
  assert.equal(summary.totalBytes, 2620);
  assert.deepEqual(summary.entries, [
    { server: "s1", bytes: 2500 },
    { server: "s2", bytes: 120 },
  ]);

  const images = [
    { id: "img-1", image: "app:latest", server: "s1", size: 300, used_by: ["app-1"], created_at: "2026-01-02T00:00:00Z" },
    { id: "img-1", image: "app:old", server: "s1", size: 300, used_by: [], created_at: null },
    { id: "img-2", image: "unused:1", server: "s2", size: 500, used_by: [], created_at: "2026-01-01T00:00:00Z" },
  ];
  assert.equal(inUseImageIds(images).has("s1/img-1"), true);
  assert.equal(inUseImageIds(images).has("s2/img-2"), false);
  assert.deepEqual(sortImageRows(images, "created_at", "desc").map((r) => r.image), [
    "app:latest",
    "unused:1",
    "app:old",
  ]);
});
