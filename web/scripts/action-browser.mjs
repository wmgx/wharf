import assert from "node:assert/strict";
import { randomUUID } from "node:crypto";
import { mkdir } from "node:fs/promises";
import { chromium } from "playwright-core";

const { CORE_URL, SETUP_CODE, MOCK_URL, WEB_URL } = process.env;
const canary = "WHARF_CANARY_LINK_9f3a7c";
const arg = "WHARF_CANARY_ARG_9f3a7c";
const needles = [canary, arg];
const browser = await chromium.launch({ channel: "chrome", headless: true });
const context = await browser.newContext({ viewport: { width: 1280, height: 800 }, locale: "zh-CN" });
const page = await context.newPage();
page.setDefaultTimeout(15000);
const catalog = "/api/services/app/actions";
const summary = "/api/actions";
const path = req => new URL(req.url()).pathname;
const logs = [];
const headers = [];
let posts = 0, sessions = 0, summaries = 0, details = 0, verified = 0;
let stopped = false, change = "", gate;
let hold = false;
page.on("console", message => logs.push(message.text()));
page.on("pageerror", error => logs.push(error.message));
page.on("request", req => {
  if (path(req) === "/api/session") sessions++;
  if (path(req) === summary) summaries++;
  if (path(req) === catalog) details++;
  if (req.method() === "POST" && path(req).startsWith(catalog + "/")) posts++;
});
page.on("response", resp => {
  if (path(resp) === summary || path(resp).startsWith(catalog)) {
    const h = resp.headers();
    headers.push([resp.status(), h["cache-control"], h.pragma]);
  }
});
const input = page.locator("[cmdk-input]");
const group = heading => page.locator("[cmdk-group]").filter({ has: page.getByText(heading, { exact: true }) });
const actions = group("服务动作");
const row = name => actions.locator("[cmdk-item]").filter({ has: page.getByText(name, { exact: true }) });
const selected = page.locator('[cmdk-item][aria-selected="true"]');
const dialog = page.locator('[role="dialog"][data-state="open"]');
const button = name => dialog.getByRole("button", { name, exact: true });
const stats = async () => (await (await fetch(MOCK_URL + "/stats")).json()).count;

async function counts(label, n) {
  await page.waitForTimeout(250);
  const total = await stats();
  console.log(label, "browser_POST=" + (posts - verified), "received_count=" + (total - verified));
  assert.equal(posts, verified + n);
  assert.equal(total, verified + n);
  verified += n;
}
async function shot(name) {
  await page.waitForTimeout(300);
  await page.evaluate(() => document.fonts.ready);
  const width = page.viewportSize().width;
  const overflow = await dialog.evaluate(el => el.scrollWidth - el.clientWidth);
  console.log("截图", name, width, "水平溢出", overflow);
  await page.screenshot({ path: "screenshots/" + name + "-" + width + ".png", animations: "disabled" });
  assert.ok(overflow <= 1);
}
async function close() {
  await button("关闭").click();
  await page.locator('[role="dialog"]').first().waitFor({ state: "detached" });
  const hits = await page.evaluate(async needles => {
    const dbs = await indexedDB.databases();
    const values = [JSON.stringify(localStorage), JSON.stringify(sessionStorage), location.href,
      document.documentElement.outerHTML, JSON.stringify(Array.from(window.actionTestPollCache)), JSON.stringify(dbs)];
    const read = req => new Promise((resolve, reject) => {
      req.onsuccess = () => resolve(req.result);
      req.onerror = () => reject(req.error);
    });
    for (const { name } of dbs) {
      const db = await read(indexedDB.open(name));
      for (const key of db.objectStoreNames) {
        const store = db.transaction(key).objectStore(key);
        values.push(JSON.stringify(await Promise.all([read(store.getAllKeys()), read(store.getAll())])));
      }
      db.close();
    }
    return values.reduce((sum, v) => sum + needles.filter(key => v.includes(key)).length, 0);
  }, needles);
  assert.equal(hits, 0);
  assert.ok(!needles.some(key => JSON.stringify(logs).includes(key)));
  const cookies = JSON.stringify(await context.cookies());
  assert.ok(!needles.some(key => cookies.includes(key)));
}
async function services() {
  await page.goto(WEB_URL + "/services", { timeout: 90000 });
  await page.locator('[data-list-key="app"]:visible').first().waitFor({ timeout: 60000 });
}
async function search(word = "app") {
  await page.mouse.move(0, 0);
  const ready = page.waitForResponse(r => path(r) === summary);
  await page.keyboard.press("Control+k");
  await input.waitFor();
  if (word) await input.fill(word);
  if (!gate) await ready;
  return { ready };
}
async function lateList(word, heading, url) {
  let release;
  gate = new Promise(resolve => { release = resolve; });
  const { ready } = await search(word);
  if (heading === "服务器") {
    for (let i = 0; i < 10 && !(await group(heading).locator('[aria-selected="true"]').isVisible()); i++) {
      await page.keyboard.press("ArrowDown");
    }
  }
  await group(heading).locator('[cmdk-item][aria-selected="true"]').first().waitFor();
  const before = await selected.innerText();
  release();
  gate = undefined;
  await ready;
  await row("items").waitFor();
  await page.waitForTimeout(200);
  assert.equal(await selected.innerText(), before);
  assert.ok(await group(heading).locator('[cmdk-item][aria-selected="true"]').isVisible());
  await page.keyboard.press("Enter");
  await page.waitForURL(WEB_URL + url);
  await counts("late_catalog_keeps_selection " + word + " → " + url, 0);
  await services();
}
async function items(mode) {
  await search();
  await row("items").waitFor();
  const headings = await page.locator("[cmdk-group-heading]:visible").allTextContents();
  assert.ok(headings.includes("服务") && headings.indexOf("服务") < headings.indexOf("服务动作"));
  if (mode === "double_click") {
    await row("items").dblclick();
  } else {
    await shot("search");
    for (let i = 0; i < 10 && (await row("items").getAttribute("aria-selected")) !== "true"; i++) {
      await page.keyboard.press("ArrowDown");
    }
    assert.equal(await row("items").getAttribute("aria-selected"), "true");
    if (mode === "hold_enter") {
      await input.dispatchEvent("keydown", { key: "Enter", repeat: true, bubbles: true, cancelable: true });
      await page.waitForTimeout(90);
      assert.ok(await input.isVisible());
      hold = true;
      await page.keyboard.down("Enter");
      for (let i = 0; i < 7; i++) await page.keyboard.down("Enter");
      hold = false;
    } else {
      await page.keyboard.press("Enter");
    }
  }
  await dialog.getByText("alpha", { exact: true }).waitFor();
  if (mode === "hold_enter") {
    for (let i = 0; i < 7; i++) await page.keyboard.down("Enter");
    await page.keyboard.up("Enter");
  }
  if (mode !== "double_click") await shot("result");
  await close();
  await counts("strict_mode_" + mode, 1);
}
async function form(name, label, replacement = "") {
  change = replacement;
  await search();
  await row(name).click();
  await button(label).waitFor();
  if (name === "lookup" || change === "lookup") {
    const field = dialog.getByLabel("name", { exact: true });
    await field.fill(arg);
    assert.equal(await field.getAttribute("value"), null);
  }
  await counts("manual_only " + name + (change ? " → " + change : ""), 0);
  await close();
  change = "";
}

try {
  await mkdir("screenshots", { recursive: true });
  const setup = await context.request.post(CORE_URL + "/api/setup", {
    data: { username: "fixture", password: randomUUID(), code: SETUP_CODE }, headers: { origin: CORE_URL },
  });
  assert.equal(setup.status(), 200);
  await page.route("**/api/alerts", async route => {
    const response = await route.fetch();
    const json = await response.json();
    json.firing = [{ rule: "service_down", subject: "app", title: "app 状态异常", since: Date.now() }];
    await route.fulfill({ response, json });
  });
  await page.route("**/api/status", async route => {
    const response = await route.fetch();
    const json = await response.json();
    const svc = json.services.find(s => s.name === "app");
    svc.spec.stopped = stopped;
    if (svc.status) Object.assign(svc.status, stopped
      ? { actual: "stopped", summary: "已停止", tone: "neutral" }
      : { actual: "running", summary: "运行中", tone: "ok" });
    await route.fulfill({ response, json });
  });
  await page.route("**/api/actions", async route => {
    if (gate) await gate;
    if (change === "race") {
      const response = await route.fetch();
      const json = await response.json();
      json[0].items.find(item => item.name === "write").effect = "read";
      return route.fulfill({ response, json });
    }
    await route.continue();
  });
  await page.route("**" + catalog, async route => {
    if (hold) await page.waitForTimeout(350);
    if (!change) return route.continue();
    const response = await route.fetch();
    const json = await response.json();
    if (change === "race") {
      if (posts === verified) json.actions.write = json.actions.items;
    } else json.actions.items = json.actions[change];
    await route.fulfill({ response, json });
  });

  await services();
  assert.ok(sessions >= 2);
  console.log("Vite dev StrictMode 首次挂载 session 请求数", sessions);
  assert.equal(summaries, 0);
  await search("");
  await page.waitForTimeout(250);
  assert.ok(!(await actions.isVisible()));
  assert.equal(details, 0);
  await input.fill("app");
  await row("items").waitFor();
  await group("待处理").waitFor();
  assert.ok(await group("服务").locator('[cmdk-item][aria-selected="true"]').isVisible());
  await page.keyboard.press("Enter");
  await page.waitForURL(WEB_URL + "/services/app");
  await counts("service_name_enter_opens_service", 0);
  await services();
  await lateList("app", "服务", "/services/app");
  await lateList("服务器", "服务器", "/servers/s1");

  await items("hold_enter");
  await items("double_click");
  await search("查看连接");
  await row("links").click();
  await button("显示").first().click();
  assert.ok((await dialog.innerText()).includes(canary));
  await close();
  await counts("binding_default_read", 1);
  await form("write", "执行修改");
  await form("download", "下载");
  await form("upload", "选择文件");
  await form("lookup", "运行");
  await form("items", "执行修改", "write");
  await form("items", "运行", "lookup");

  await page.setViewportSize({ width: 390, height: 844 });
  await items("mobile");
  stopped = true;
  await services();
  await search("items");
  await row("items").getByText("已停止", { exact: true }).waitFor();
  assert.equal(await row("items").getAttribute("aria-disabled"), "true");
  await row("items").evaluate(el => el.click());
  await page.keyboard.press("Enter");
  assert.ok(await input.isVisible());
  await counts("stopped_service_disabled", 0);
  stopped = false;
  await services();
  change = "race";
  await search("app");
  const conflict = page.waitForResponse(r => path(r) === catalog + "/write");
  await row("write").click();
  const response = await conflict;
  assert.equal((await response.json()).details.action_changed, true);
  await button("执行修改").waitFor();
  await close();
  assert.equal(await stats(), verified);
  assert.equal(posts, verified + 1);
  console.log("definition_changed_after_get 控制面拦截", response.status(), "received_count=0，刷新后停在写动作表单");
  for (const [status, cache, pragma] of headers) {
    assert.ok(status === 200 || status === response.status());
    assert.equal(cache, "no-store, private");
    assert.equal(pragma, "no-cache");
  }
  assert.ok(headers.length > 4);
  console.log("目录、详情及动作响应 no-store", headers.length, "次");
  console.log("关闭后 localStorage、sessionStorage、URL、DOM、pollCache、IndexedDB、Cookie、浏览器日志命中 0");
} catch (e) {
  console.log("截止失败时", { posts, verified, summaries, details, sessions, count: await stats() });
  if (!(await page.content()).includes(canary)) await page.screenshot({ path: "screenshots/failed.png" });
  throw e;
} finally {
  await browser.close();
}
