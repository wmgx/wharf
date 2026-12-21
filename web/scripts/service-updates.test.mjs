import assert from "node:assert/strict";
import { test } from "node:test";
import {
  REFRESH_TARGET,
  buildBatchUpgradeItems,
  buildServiceUpgradeItems,
  buildUpgradeChanges,
  orderUpgradeTags,
  serviceOverviewUpdateText,
  serviceTagBadgeText,
  serviceTagTooltip,
  serviceUpdateBadge,
  upgradeTagLabel,
  upgradeTagsForImage,
} from "../src/lib/serviceUpdates.ts";

test("多镜像升级标签优先排小版本、同镜像按版本号降序并支持按镜像筛选", () => {
  const tags = [
    { image: "postgres:18-alpine", tag: "19-alpine", major: true },
    { image: "mysql:8.0.36", tag: "8.0.46" },
    { image: "mysql:8.0.36", tag: "8.4.13" },
    { image: "demo/app:0.2.28", tag: "0.2.31" },
  ];
  assert.deepEqual(
    orderUpgradeTags(tags).map((t) => `${t.image}->${t.tag}`),
    [
      "mysql:8.0.36->8.4.13",
      "mysql:8.0.36->8.0.46",
      "demo/app:0.2.28->0.2.31",
      "postgres:18-alpine->19-alpine",
    ],
  );
  assert.deepEqual(
    upgradeTagsForImage(tags, "mysql:8.0.36").map((t) => t.tag),
    ["8.4.13", "8.0.46"],
  );
  assert.equal(serviceTagBadgeText([tags[3]]), "可升 0.2.31");
  assert.equal(serviceTagBadgeText(tags), "可升 4 项");
  assert.equal(serviceTagBadgeText([]), null);
  assert.equal(upgradeTagLabel(tags[0]), "19-alpine（大版本）");
  assert.equal(upgradeTagLabel(tags[3]), "0.2.31");
  assert.equal(
    serviceTagTooltip([tags[0], tags[3]]),
    "demo/app:0.2.28 → 0.2.31；postgres:18-alpine → 19-alpine（大版本）",
  );
});

test("多容器 Compose 服务能映射容器名、默认勾选安全项不勾大版本并生成批量变更", () => {
  const composeSvc = {
    name: "sub2api",
    spec: {
      server: "s1",
      source: {
        compose: {
          content: [
            "services:",
            "  sub2api:",
            "    image: demo/sub2api:0.2.28",
            "  postgres:",
            "    image: postgres:18-alpine",
            "  redis:",
            "    image: redis:8-alpine",
          ].join("\n"),
        },
      },
    },
    containers: [
      { service: "sub2api", image: "demo/sub2api:0.2.28" },
      { service: "postgres", image: "postgres:18-alpine" },
      { service: "redis", image: "redis:8-alpine" },
    ],
  };
  const singleSvc = {
    name: "vault",
    spec: {
      server: "s2",
      source: { image: "demo/vault:latest" },
    },
  };
  const updates = {
    sub2api: {
      newer: true,
      newer_images: ["redis:8-alpine"],
      tags: [
        { image: "postgres:18-alpine", tag: "19-alpine", major: true },
        { image: "demo/sub2api:0.2.28", tag: "0.2.31" },
      ],
    },
    vault: {
      newer: true,
      newer_images: ["demo/vault:latest"],
    },
  };

  const subItems = buildServiceUpgradeItems(composeSvc, updates.sub2api);
  assert.equal(subItems.length, 3);
  assert.deepEqual(
    subItems.map((i) => ({
      containers: i.containers,
      defaultOption: i.defaultOption,
      defaultChecked: i.defaultChecked,
      majorOnly: i.majorOnly,
    })),
    [
      { containers: ["sub2api"], defaultOption: "0.2.31", defaultChecked: true, majorOnly: false },
      { containers: ["redis"], defaultOption: REFRESH_TARGET, defaultChecked: true, majorOnly: false },
      { containers: ["postgres"], defaultOption: "19-alpine", defaultChecked: false, majorOnly: true },
    ],
  );

  const badge = serviceUpdateBadge(subItems);
  assert.equal(badge?.text, "sub2api、redis 等 3 项");
  assert.ok(badge?.tooltip.includes("sub2api（demo/sub2api:0.2.28）：→ 0.2.31"));
  assert.ok(badge?.tooltip.includes("redis（redis:8-alpine）：同标签更新"));
  assert.ok(badge?.tooltip.includes("postgres（postgres:18-alpine）：→ 19-alpine（大版本）"));

  assert.equal(
    serviceOverviewUpdateText(subItems),
    "sub2api → 0.2.31 · redis 同标签更新 · postgres → 19-alpine（大版本）",
  );

  // 跨服务批量：默认勾选安全项，跳过仅大版本的 postgres
  const batch = buildBatchUpgradeItems([composeSvc, singleSvc], updates);
  const checked = new Set(batch.filter((i) => i.defaultChecked).map((i) => i.key));
  const changes = buildUpgradeChanges(batch, checked, {});
  assert.deepEqual(changes, [
    { op: "retag_image", name: "sub2api", image: "demo/sub2api:0.2.28", tag: "0.2.31" },
    { op: "refresh_images", name: "sub2api", image: "redis:8-alpine" },
    { op: "refresh_images", name: "vault", image: "demo/vault:latest" },
  ]);

  // 单容器服务徽章不额外缀容器名
  const vaultBadge = serviceUpdateBadge(buildServiceUpgradeItems(singleSvc, updates.vault));
  assert.equal(vaultBadge?.text, "新版本");
});
