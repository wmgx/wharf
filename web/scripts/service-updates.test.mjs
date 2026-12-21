import assert from "node:assert/strict";
import { test } from "node:test";
import {
  orderUpgradeTags,
  serviceTagBadgeText,
  serviceTagTooltip,
  upgradeTagLabel,
  upgradeTagsForImage,
} from "../src/lib/serviceUpdates.ts";

test("多镜像升级标签优先排小版本、保留原顺序并支持按镜像筛选", () => {
  const tags = [
    { image: "postgres:18-alpine", tag: "19-alpine", major: true },
    { image: "demo/app:0.2.28", tag: "0.2.31" },
  ];
  assert.deepEqual(
    orderUpgradeTags(tags).map((t) => `${t.image}->${t.tag}`),
    ["demo/app:0.2.28->0.2.31", "postgres:18-alpine->19-alpine"],
  );
  assert.deepEqual(
    upgradeTagsForImage(tags, "demo/app:0.2.28").map((t) => t.tag),
    ["0.2.31"],
  );
  assert.equal(serviceTagBadgeText(tags), "可升 2 项");
  assert.equal(serviceTagBadgeText([tags[1]]), "可升 0.2.31");
  assert.equal(serviceTagBadgeText([]), null);
  assert.equal(
    serviceTagTooltip(tags),
    "demo/app:0.2.28 → 0.2.31；postgres:18-alpine → 19-alpine（大版本）",
  );
  assert.equal(upgradeTagLabel(tags[0]), "19-alpine（大版本）");
  assert.equal(upgradeTagLabel(tags[1]), "0.2.31");
});
