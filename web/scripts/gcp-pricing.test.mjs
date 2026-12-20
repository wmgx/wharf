import assert from "node:assert/strict";
import { test } from "node:test";
import { dollars, idlePrice, month, quote } from "../src/lib/gcpPricing.ts";

test("新建按本区机型、20 GiB 均衡盘和在用 IPv4 计价，保留的空闲 IP 另算", () => {
  const sg = quote("asia-southeast1-b", "e2-small");
  assert.equal(dollars(sg.total), "$20.94");
  assert.equal(dollars(month(idlePrice("asia-southeast1-b"))), "$8.03");
  assert.equal(dollars(quote("us-central1-a", "e2-small").total), "$17.88");
});

test("缺少地区或机型价格时不显示总价", () => {
  assert.equal(quote("unknown1-b", "e2-small").total, null);
  assert.equal(quote("asia-southeast1-b", "unknown").total, null);
});
