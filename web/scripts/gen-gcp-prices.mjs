// 在 web 下运行 node scripts/gen-gcp-prices.mjs。只在更新快照时下载公开价表。
import { execFileSync } from "node:child_process";
import { writeFileSync } from "node:fs";

const pages = ["products/compute/pricing/general-purpose", "products/compute/pricing/compute-optimized", "compute/disks-image-pricing", "vpc/network-pricing"];
const regions = new Map();
const machines = new Map();
let ipv4;

function* tables(x) {
  if (!Array.isArray(x)) return;
  if (typeof x[2] === "string" && Array.isArray(x[1]) && (x[3]?.[0] === 3 || x[3]?.[0] === 2)) {
    yield x;
    return;
  }
  for (const child of x) yield* tables(child);
}

for (const page of pages) {
  const html = execFileSync("curl", ["-fsSL", "--compressed", "--max-time", "180", "https://cloud.google.com/" + page + "?hl=en"], {
    encoding: "utf8", maxBuffer: 64 * 1024 * 1024,
  });
  // 价格选择器的所有地区都在同一份 JSON 中，不执行页面脚本。
  const data = html.match(/AF_initDataCallback\(\{key: 'ds:0'.*?data:(\[.*?\]), sideChannel:/s);
  if (!data) throw new Error("找不到地区价表 " + page);
  for (const [, rows, location, [period]] of tables(JSON.parse(data[1]))) {
    const region = location.match(/\(([\w-]+\d)\)$/)?.[1];
    if (!region && location !== "global") continue;
    const rates = regions.get(region) ?? {};
    for (const [cells] of rows) {
      const cell = (i) => cells[i]?.[3]?.[1]?.[1]?.replace(/<[^>]*>/g, "").replace(/\s+/g, " ").trim() ?? "";
      const name = cell(0);
      const price = (i, unit) => {
        if (cell(i) === "-") return null;
        const [amount, suffix] = cell(i).split(" / 1 ");
        const usd = Number(amount.slice(1));
        if (!amount.startsWith("$") || !(usd > 0) || suffix?.split(",")[0] !== unit) throw new Error(location + " " + name);
        return usd;
      };
      if (period === 2 && name === "Balanced provisioned space") rates.disk = price(1, "gibibyte month");
      if (period !== 3) continue;
      if (name === "Static IP address (assigned but unused)") rates.idle = price(1, "hour");
      if (name === "Static and ephemeral IP addresses in use on standard VM instances") ipv4 = price(1, "hour");
      if (!region || !/^(e2|n1|n2|n2d|c2|c2d|t2d)-[a-z]+(-\d+)?$/.test(name)) continue;
      const cpu = Number(cell(1));
      const memory = parseFloat(cell(2));
      if (!cpu || !memory || !cell(2).endsWith(" GiB")) throw new Error("未知规格 " + name);
      // 此机型定价页误标 128 GiB，按 Compute Engine 规格表的 112 GiB 展示。
      machines.set(name, [cpu, name === "c2d-highcpu-56" ? 112 : memory]);
      rates[name] = price(3, "hour");
    }
    if (region && Object.keys(rates).length) regions.set(region, rates);
  }
}

// 只有各区单价完全相同的规格才共用一列。缺价保留 null，不外推到其他地区或机型。
const keys = [...regions.keys()].sort();
const columns = [];
const specs = {};
for (const name of [...machines.keys()].sort()) {
  const [cpu, memory] = machines.get(name);
  const column = keys.map((key) => {
    const usd = regions.get(key)[name];
    return usd == null ? null : Number((usd / cpu).toFixed(12));
  });
  let index = columns.findIndex((c) => c.every((v, i) => v === column[i]));
  if (index < 0) index = columns.push(column) - 1;
  specs[name] = [cpu, memory, index];
}
const prices = {};
keys.forEach((key, i) => {
  const { disk, idle } = regions.get(key);
  prices[key] = { disk: disk ?? null, idle: idle ?? null, rates: columns.map((c) => c[i]) };
});
if (!ipv4 || !prices["us-central1"]?.idle || !prices["us-central1"].disk || !specs["e2-small"] || !specs["c2-standard-4"]) {
  throw new Error("Google Cloud 价表不完整");
}
const rows = (obj) => Object.entries(obj).map(([key, v]) => "    " + JSON.stringify(key) + ": " + JSON.stringify(v)).join(",\n");
const date = new Date().toISOString().slice(0, 10);
const json = '{\n  "date": "' + date + '",\n  "ipv4": ' + ipv4 + ',\n  "regions": {\n' + rows(prices) + '\n  },\n  "machines": {\n' + rows(specs) + '\n  }\n}\n';
writeFileSync(new URL("../src/lib/gcp-prices.json", import.meta.url), json);
