import assert from "node:assert/strict";
import { chromium } from "playwright-core";
import { createServer } from "vite";
import { resolve } from "node:path";

const cases = [
  ["app", "服务 app"], ["s1", "服务器 s1"], ["app.example.test", "域名 app.example.test"],
  ["cleanup", "任务 cleanup"], ["north", "网关 north"], ["portal", "边缘 portal"],
  ["ap"], ["clea"], ["app 日志"], ["服务器"],
];
const status = {
  services: [{ name: "app", version: 1, host_ports: {}, addresses: {},
    spec: { server: "s1", source: { image: "sample:local" }, ports: [], actions: { set: "demo" } },
    status: { actual: "running", tone: "ok", summary: "运行中" } }],
  routes: [{ id: "example", spec: { hostname: "app.example.test", service: "app", gateway: "north" }, primary: true, url: "https://app.example.test" }],
  servers: [{ name: "s1", online: true, settings: {}, joined: true }],
  gateways: [{ name: "north", spec: { server: "s1" }, routes: [] }],
  edge_apps: [{ name: "portal", spec: {} }], issues: [], bookmarks: [], networks: [], tasks: [],
};
const tasks = [{ name: "cleanup", spec: { server: "s1" } }];
const actions = [{ name: "app", set: "demo", actions: ["items"], items: [
  { name: "items", about: "查看连接 服务器 s1 app.example.test cleanup north portal 日志",
    effect: "read", response: "json", needs_input: false, has_file_arg: false },
]}];
const browser = await chromium.launch({ channel: "chrome", headless: true });
async function check(root, baseline) {
  const server = await createServer({root: resolve(root), server: {host: "127.0.0.1", port: 0, hmr: false, watch: null}});
  await server.listen();
  const page = await browser.newPage();
  page.setDefaultTimeout(10000);
  const selected = page.locator('[cmdk-item][aria-selected="true"]');
  const input = page.locator("[cmdk-input]");
  const results = [];
  let gate;
  const errors = [];
  page.on("pageerror", e => errors.push(e.message));
  await page.route("**/api/**", async route => {
    const path = new URL(route.request().url()).pathname;
    if (path === "/api/actions" && gate) await gate;
    const json = {
      "/api/session": { username: "fixture", setup_needed: false },
      "/api/status": status, "/api/tasks": tasks, "/api/runs": [], "/api/actions": actions,
      "/api/brief": {}, "/api/alerts": {firing: []},
    }[path] ?? {};
    await route.fulfill({json});
  });
  const read = () => selected.evaluateAll(items => items.map(item => item.getAttribute("data-value").split(" ").slice(0, 2).join(" ")).join("|"));
  try {
    await page.goto(server.resolvedUrls.local[0] + "services", { timeout: 90000 });
    await page.locator('[data-list-key="app"]:visible').first().waitFor({timeout:60000});
    await page.mouse.move(0, 0);
    const loaded = page.waitForResponse(r => new URL(r.url()).pathname === "/api/tasks");
    await page.keyboard.press("Control+k");
    await input.waitFor();
    await loaded;
    await page.locator('[cmdk-item][data-value^="任务 cleanup"]').waitFor({state:"attached"});
    for (const [word] of cases) {
      await input.fill("");
      await page.waitForTimeout(80);
      await input.fill(word);
      await page.waitForTimeout(220);
      const first = await read();
      const groups = await page.locator("[cmdk-group]:visible").evaluateAll(gs => gs.map(g => g.getAttribute("data-value")));
      const heads = await page.locator("[cmdk-group-heading]:visible").allTextContents();
      console.log(root, JSON.stringify(word), "→", first, "分组", heads.join("/"), "data-value", groups.join("/"));
      results.push([first, heads]);
    }
    if (!baseline) {
      await page.keyboard.press("Escape");
      await input.waitFor({state:"detached"});
      let release;
      gate = new Promise(r => {release = r;});
      const ready = page.waitForResponse(r => new URL(r.url()).pathname === "/api/actions");
      await page.keyboard.press("Control+k");
      await input.fill("查看连接");
      await page.waitForTimeout(200);
      assert.equal(await read(), "");
      release();
      await ready;
      await page.waitForTimeout(350);
      console.log("late_action_only →", await read());
      assert.equal(await read(), "动作 app");
      await page.keyboard.press("Escape");
      await input.waitFor({state:"detached"});
      gate = new Promise(r => {release = r;});
      const next = page.waitForResponse(r => new URL(r.url()).pathname === "/api/actions");
      await page.keyboard.press("Control+k");
      await input.fill("app");
      await page.waitForTimeout(250);
      await page.keyboard.press("ArrowDown");
      const before = await read();
      assert.ok(before && before !== "服务 app");
      release();
      await next;
      await page.locator('[cmdk-item][data-value^="动作 app"]').waitFor();
      assert.equal(await read(), before);
      console.log("late_action_keeps_manual_highlight →", before);
    }
    return results;
  } finally {
    if (errors.length) console.log("浏览器异常",errors.slice(0,2));
    await page.close();
    await server.close();
  }
}
try {
  const main = await check("../baseline/web", true);
  const pr = await check(".", false);
  for (const [index, [word, exact]] of cases.entries()) {
    assert.ok(main[index][0]);
    assert.equal(pr[index][0], exact ?? main[index][0], word);
    if (pr[index][1].includes("服务动作")) assert.equal(pr[index][1].at(-1), "服务动作", word);
    if (!exact) assert.deepEqual(pr[index][1].filter(h => h !== "服务动作"), main[index][1], word);
  }
} finally {
  await browser.close();
}
