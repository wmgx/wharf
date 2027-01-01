import assert from "node:assert/strict";
import test from "node:test";
import { accountLabel } from "../src/lib/accountLabel.ts";

test("厂商账号优先显示自定义名称，仅同名的默认云账号需要项目编号", () => {
  const a = { name: "s1", kind: "gcp", project_number: "1" };
  const b = { name: "s2", kind: "gcp", project: "project-1" };
  const cf = { name: "cf", kind: "cloudflare" };
  assert.equal(accountLabel(cf), "cf");
  assert.equal(accountLabel({ ...cf, display_name: "域名" }), "域名");
  assert.equal(accountLabel({ name: "s1", kind: "aliyun" }), "阿里云");
  assert.equal(accountLabel(a, [a, b]), "Google Cloud · 1");
  assert.equal(accountLabel(b, [a, b]), "Google Cloud · project-1");
  b.display_name = "测试项目";
  assert.equal(accountLabel("s2", [a, b]), "测试项目");
  assert.equal(accountLabel(a, [a, b]), "Google Cloud");
});
