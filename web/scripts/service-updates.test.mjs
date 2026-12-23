import assert from "node:assert/strict";
import { test } from "node:test";
import {
  REFRESH_TARGET,
  buildBatchUpgradeItems,
  buildIgnoredUpgradeEntries,
  buildServiceUpgradeItems,
  buildUpgradeChanges,
  directImageIgnoreScope,
  effectiveIgnoreScope,
  extraUpdateIgnoreRules,
  filterServiceUpdateByIgnore,
  ignoreTargetForImage,
  imageRepo,
  isConfigOnlyServicePlan,
  orderUpgradeTags,
  serviceCheckableImages,
  serviceOverviewUpdateText,
  serviceTagBadgeText,
  serviceTagTooltip,
  serviceUpdateBadge,
  setContainerImageIgnore,
  setServiceWideIgnore,
  updateIgnoreSummary,
  upgradeTagLabel,
  upgradeTagsForImage,
  wholeServiceIgnoreScope,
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

test("忽略更新规则主路径：按容器/整服务写入、读取、清除与摘要", () => {
  assert.equal(imageRepo("postgres:18-alpine"), "postgres");
  assert.equal(imageRepo("localhost:5000/demo/app:1.2"), "localhost:5000/demo/app");
  assert.equal(imageRepo("redis@sha256:abc"), "redis");

  const composeSource = {
    compose: {
      content: [
        "services:",
        "  app:",
        "    image: demo/app:0.2.28",
        "  postgres:",
        "    image: postgres:18-alpine",
        "  redis:",
        "    image: redis:8-alpine",
      ].join("\n"),
    },
  };
  const images = serviceCheckableImages({ name: "sub2api", spec: { source: composeSource } });
  const allImages = images.map((i) => i.image);
  assert.deepEqual(images, [
    { image: "demo/app:0.2.28", containers: ["app"] },
    { image: "postgres:18-alpine", containers: ["postgres"] },
    { image: "redis:8-alpine", containers: ["redis"] },
  ]);

  // 多容器服务按容器忽略大版本，默认归并到仓库名
  let rules = setContainerImageIgnore(undefined, "postgres:18-alpine", allImages, "major");
  assert.deepEqual(rules, [{ image: "postgres", scope: "major" }]);
  assert.equal(directImageIgnoreScope(rules, "postgres:18-alpine", allImages), "major");
  assert.equal(effectiveIgnoreScope(rules, "postgres:18-alpine"), "major");
  assert.equal(effectiveIgnoreScope(rules, "redis:8-alpine"), null);
  assert.equal(updateIgnoreSummary(rules, composeSource, allImages), "已忽略 1 项");

  // 再把 redis 设为忽略全部，并保留按镜像名排序
  rules = setContainerImageIgnore(rules, "redis:8-alpine", allImages, "all");
  assert.deepEqual(rules, [
    { image: "postgres", scope: "major" },
    { image: "redis", scope: "all" },
  ]);

  // 清除 postgres 后剩余 redis；全清后返回 undefined
  rules = setContainerImageIgnore(rules, "postgres:18-alpine", allImages, null);
  assert.deepEqual(rules, [{ image: "redis", scope: "all" }]);
  rules = setContainerImageIgnore(rules, "redis:8-alpine", allImages, null);
  assert.equal(rules, undefined);

  // 单镜像服务兼容 CLI 写入的仓库名规则，并能在切换/清除时一并收敛
  const imgSource = { image: "demo/vault:1.0" };
  const cliRules = [{ image: "demo/vault", scope: "major" }];
  assert.equal(wholeServiceIgnoreScope(cliRules, imgSource), "major");
  assert.equal(updateIgnoreSummary(cliRules, imgSource), "已忽略大版本");
  assert.deepEqual(setServiceWideIgnore(cliRules, imgSource, "all"), [{ image: "*", scope: "all" }]);
  assert.equal(setServiceWideIgnore(cliRules, imgSource, null), undefined);

  // 仅修改目标服务配置层且无确认项的计划允许快捷应用
  assert.equal(
    isConfigOnlyServicePlan(
      { items: [{ layer: "config", address: "service/sub2api" }], needs_confirm: [], needs_host: [] },
      "sub2api",
    ),
    true,
  );
});

test("忽略更新规则边界与拒绝路径：同仓库多标签隔离、构建来源限制与非纯配置计划拦截", () => {
  // 同一个 Compose 里两个容器共用 postgres 仓库的不同标签时，保留完整标签避免误伤
  const allImages = ["postgres:15-alpine", "postgres:18-alpine"];
  assert.equal(ignoreTargetForImage("postgres:18-alpine", allImages), "postgres:18-alpine");
  const rules = setContainerImageIgnore(undefined, "postgres:18-alpine", allImages, "major");
  assert.deepEqual(rules, [{ image: "postgres:18-alpine", scope: "major" }]);
  assert.equal(directImageIgnoreScope(rules, "postgres:15-alpine", allImages), null);
  assert.equal(directImageIgnoreScope(rules, "postgres:18-alpine", allImages), "major");

  // 无法归入当前容器行的旧规则或仓库级规则，会暴露在 extraUpdateIgnoreRules 里供用户清理
  const extras = extraUpdateIgnoreRules(
    [
      { image: "postgres", scope: "major" },
      { image: "postgres:18-alpine", scope: "all" },
      { image: "legacy/old", scope: "all" },
    ],
    { compose: { content: "" } },
    allImages,
  );
  assert.deepEqual(extras, [
    { image: "postgres", scope: "major" },
    { image: "legacy/old", scope: "all" },
  ]);

  // 构建来源不允许按大版本忽略，只接受 "*" + "all"
  const buildSource = { build: { git: { repo: "https://example.com/a.git", ref: "main" } } };
  assert.equal(setServiceWideIgnore(undefined, buildSource, "major"), undefined);
  assert.deepEqual(setServiceWideIgnore(undefined, buildSource, "all"), [{ image: "*", scope: "all" }]);
  assert.equal(wholeServiceIgnoreScope([{ image: "*", scope: "major" }], buildSource), null);

  // 只要计划包含部署层、其他服务或高危确认项，就必须拦截快捷保存
  assert.equal(
    isConfigOnlyServicePlan(
      { items: [{ layer: "deploy", address: "service/sub2api" }] },
      "sub2api",
    ),
    false,
  );
  assert.equal(
    isConfigOnlyServicePlan(
      { items: [{ layer: "config", address: "service/other" }] },
      "sub2api",
    ),
    false,
  );
  assert.equal(
    isConfigOnlyServicePlan(
      { items: [{ layer: "config", address: "service/sub2api" }], needs_confirm: ["service/sub2api"] },
      "sub2api",
    ),
    false,
  );
});

test("本地按 update_ignore 即时过滤可升级项（与后端一致）", () => {
  const composeSvc = {
    name: "sub2api",
    spec: {
      source: {
        compose: {
          content: [
            "services:",
            "  sub2api:",
            "    image: demo/sub2api:0.2.31",
            "  postgres:",
            "    image: postgres:18-alpine",
            "  redis:",
            "    image: redis:8-alpine",
          ].join("\n"),
        },
      },
    },
  };
  const upd = {
    newer: true,
    newer_images: ["redis:8-alpine"],
    tags: [
      { image: "postgres:18-alpine", tag: "19-alpine", major: true },
      { image: "postgres:18-alpine", tag: "18.2-alpine", major: false },
      { image: "demo/sub2api:0.2.31", tag: "0.2.32" },
    ],
  };

  // 忽略 postgres 大版本：19-alpine 立即隐藏，18.2-alpine 和其他容器保留
  const afterMajor = filterServiceUpdateByIgnore(composeSvc, upd, [
    { image: "postgres", scope: "major" },
  ]);
  assert.deepEqual(
    afterMajor?.tags?.map((t) => `${t.image}->${t.tag}`),
    ["postgres:18-alpine->18.2-alpine", "demo/sub2api:0.2.31->0.2.32"],
  );
  assert.equal(afterMajor?.newer, true);

  // 忽略 redis 全部更新：newer_images 清空、newer 变 false
  const afterRedis = filterServiceUpdateByIgnore(composeSvc, afterMajor, [
    { image: "postgres", scope: "major" },
    { image: "redis", scope: "all" },
  ]);
  assert.equal(afterRedis?.newer, false);
  assert.deepEqual(afterRedis?.newer_images, []);

  // 构建来源忽略全部后立即清空 newer
  const buildSvc = {
    name: "app",
    spec: { source: { build: { git: { repo: "https://example.com/a.git", ref: "main" } } } },
  };
  assert.equal(
    filterServiceUpdateByIgnore(buildSvc, { newer: true }, [{ image: "*", scope: "all" }])?.newer,
    false,
  );
});

test("汇总弹窗内已忽略更新列表：反查多容器名并保留整服务与历史规则", () => {
  const composeSvc = {
    name: "sub2api",
    spec: {
      source: {
        compose: {
          content: [
            "services:",
            "  sub2api:",
            "    image: demo/sub2api:0.2.31",
            "  postgres:",
            "    image: postgres:18-alpine",
            "  redis:",
            "    image: redis:8-alpine",
          ].join("\n"),
        },
      },
      update_ignore: [
        { image: "legacy/old:1.0", scope: "all" },
        { image: "postgres", scope: "major" },
      ],
    },
  };
  const singleSvc = {
    name: "vault",
    spec: {
      display_name: "密码库",
      source: { image: "demo/vault:latest" },
      update_ignore: [{ image: "*", scope: "all" }],
    },
  };

  assert.deepEqual(buildIgnoredUpgradeEntries([composeSvc, singleSvc]), [
    {
      key: "sub2api::legacy/old:1.0",
      service: "sub2api",
      serviceDisplayName: "sub2api",
      ruleImage: "legacy/old:1.0",
      scope: "all",
      containers: [],
      matchedImages: [],
    },
    {
      key: "sub2api::postgres",
      service: "sub2api",
      serviceDisplayName: "sub2api",
      ruleImage: "postgres",
      scope: "major",
      containers: ["postgres"],
      matchedImages: ["postgres:18-alpine"],
    },
    {
      key: "vault::*",
      service: "vault",
      serviceDisplayName: "密码库",
      ruleImage: "*",
      scope: "all",
      containers: [],
      matchedImages: [],
    },
  ]);
});
