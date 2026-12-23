import assert from "node:assert/strict";
import { test } from "node:test";
import {
  formatLogClock,
  formatLogTimestamp,
  normalizeLogTextTimestamps,
} from "../src/lib/logView.ts";

test("日志时间戳统一转为东八区并规范到毫秒", () => {
  assert.equal(
    formatLogTimestamp("2026-12-23T18:33:38.167861700Z", true),
    "2026-12-24T02:33:38.167+08:00",
  );
  assert.equal(
    formatLogTimestamp("2026-12-23T16:00:00Z", true),
    "2026-12-24T00:00:00.000+08:00",
  );
  assert.equal(
    formatLogTimestamp("2026-12-23T18:33:38Z"),
    "2026-12-24T02:33:38+08:00",
  );
  assert.equal(formatLogTimestamp("not-a-timestamp", true), "not-a-timestamp");
});

test("实时日志钟面把 UTC 转成东八区并保留显式非零时区", () => {
  assert.equal(formatLogClock("2026-12-23T18:33:38.167861700Z"), "02:33:38");
  assert.equal(formatLogClock("2026-12-24T02:33:38.167+08:00"), "02:33:38");
  assert.equal(formatLogClock("2026-12-24T03:33:38.167+09:00"), "03:33:38");
});

test("多行日志前缀转换覆盖容器前缀与 journald，不破坏 JSON 行与非零偏移", () => {
  const raw = [
    "2026-12-23T18:33:38.167861700Z  200  GET /toc",
    "web-1  | 2026-12-23T18:33:38.000000000Z GET /ok 200",
    "a/web-1 | 2026-12-23T18:33:38Z plain second",
    "2026-12-23T18:33:38+0000 s1 unit[1]: journal line",
    "web-1  | 2026-12-24T03:33:38.167+09:00 keep custom offset",
    "web-1  | continuation line",
    '{"ts":"2026-12-23T18:33:38Z","status":200}',
  ].join("\n");

  assert.equal(
    normalizeLogTextTimestamps(raw),
    [
      "2026-12-24T02:33:38.167+08:00  200  GET /toc",
      "web-1  | 2026-12-24T02:33:38.000+08:00 GET /ok 200",
      "a/web-1 | 2026-12-24T02:33:38+08:00 plain second",
      "2026-12-24T02:33:38+08:00 s1 unit[1]: journal line",
      "web-1  | 2026-12-24T03:33:38.167+09:00 keep custom offset",
      "web-1  | continuation line",
      '{"ts":"2026-12-23T18:33:38Z","status":200}',
    ].join("\n"),
  );
});
