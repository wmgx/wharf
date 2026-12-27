import assert from "node:assert/strict";
import { chromium } from "playwright-core";
import { mkdir, readFile } from "node:fs/promises";
import { randomUUID } from "node:crypto";
import { setTimeout as delay } from "node:timers/promises";

const { CORE_URL, SETUP_CODE, MOCK_URL } = process.env;
const canary = "WHARF_CANARY_LINK_9f3a7c";
const arg = "WHARF_CANARY_ARG_9f3a7c";
const needles = [canary, arg, "WHARF_CANARY_ERROR_9f3a7c"];
const mock = async path => (await fetch(MOCK_URL + path, {signal:AbortSignal.timeout(3000)})).json();
const mode = name => mock("/mode/" + name);
async function waitCount(key = "count") {
  const start = Date.now();
  while (Date.now() - start < 9800) {
    const stats = await mock("/stats");
    if (stats[key]) {
      assert.equal(stats.count, 1);
      console.log(stats.mode, key, Date.now() - start, "ms");
      return stats;
    }
    await delay(30);
  }
  throw new Error("等待超时 " + key);
}
const desktop = { width: 1280, height: 800 };
const browser = await chromium.launch({channel:"chrome",headless:true});
const context = await browser.newContext({ viewport:desktop, locale:"zh-CN", acceptDownloads:true });
const page = await context.newPage();
page.setDefaultTimeout(15000);
const logs = [];
const headers = [];
const leaks = [];
const originPath = CORE_URL + "/services/app";
const actionPrefix = CORE_URL + "/api/services/app/actions/";
page.on("console", m => logs.push(m.text()));
page.on("pageerror", e => logs.push(e.message));
page.on("response", r => {
  if (!r.url().startsWith(actionPrefix)) return;
  const h = r.headers();
  headers.push([r.status(), h["cache-control"], h.pragma]);
  console.log("动作响应", new URL(r.url()).pathname, ...headers.at(-1));
});
const dialog = page.getByRole("dialog");
const button = (scope, name) => scope.getByRole("button",{name,exact:true});
const row = (name) => page.getByText(name,{exact:true}).first().locator("../..");
const input = (name) => dialog.getByLabel(name,{exact:true});
const show = async (name, label="运行") => {
  console.log("打开",name);
  await button(row(name),label).click();
  await dialog.waitFor();
};
const shot = async (name) => {
  await page.waitForTimeout(280);
  await page.evaluate(() => document.fonts.ready);
  const width = page.viewportSize().width;
  const overflow = await page.evaluate(() => {
    const el = document.querySelector('[role="alertdialog"],[role="dialog"]') || document.documentElement;
    return el.scrollWidth-el.clientWidth;
  });
  console.log("截图",name,width,"水平溢出",overflow);
  await page.screenshot({path:"screenshots/"+name+"-"+width+".png", animations:"disabled"});
  assert.ok(overflow <= 1);
};
const check = async () => {
  const hits = await page.evaluate(needles => {
    const root = document.documentElement;
    const values = [JSON.stringify(localStorage),JSON.stringify(sessionStorage),location.href,root.outerHTML,
      JSON.stringify(Array.from(window.actionTestPollCache)),document.cookie];
    return values.map(v=>needles.reduce((total,key)=>total+v.split(key).length-1,0));
  },needles);
  leaks.push(hits);
  assert.deepEqual(hits,[0,0,0,0,0,0]);
};
const close = async () => {
  await button(dialog,"关闭").click();
  await dialog.waitFor({state:"detached"});
  await check();
};
async function fillWrite() {
  await show("write");
  await input("user").fill("alice");
  assert.equal(await input("password").getAttribute("type"),"password");
  await input("password").fill(arg);
  assert.equal(await input("password").getAttribute("value"),null);
  assert.equal(await input("unit").inputValue(),"2");
  await button(dialog,"添加").click();
  await input("ids").nth(1).fill("4");
}
async function confirm(screenshot = false, double = false) {
  await button(dialog,"执行修改").click();
  const alert = page.getByRole("alertdialog");
  await alert.waitFor();
  assert.ok(!(await alert.innerText()).includes(arg));
  if (screenshot) await shot("confirm");
  const ok = button(alert,"确认执行");
  if (double) await ok.evaluate(b => {b.click();b.click()});
  else await ok.click();
}
const downloads = [];
page.on("download", item=>downloads.push(item));

async function untrusted(name, upload) {
  await mode(name);
  if (upload) {
    await show("upload","上传");
    await dialog.locator('input[type="file"]').setInputFiles({
      name:"demo.bin",mimeType:"application/octet-stream",buffer:Buffer.alloc(65536,97),
    });
  } else await fillWrite();
  const path = upload ? "upload/upload" : "write";
  const response = page.waitForResponse(r=>r.url()===actionPrefix+path);
  await confirm();
  const r = await response;
  const body = await r.json();
  assert.equal(r.status(),502);
  assert.equal(!!body.details?.uncertain, name!=="rejection");
  if (name==="rejection") {
    await dialog.getByText(/模拟拒绝/).waitFor();
  } else {
    await dialog.getByText("结果未知",{exact:true}).waitFor();
    assert.equal(await dialog.getByRole("button",{name:/重试/}).count(),0);
    assert.ok(!(await dialog.innerText()).includes("应用返回失败"));
    if(name==="html_504") await shot(upload?"upload-504":"write-504");
  }
  assert.ok(!JSON.stringify(body).includes(needles[2]));
  const stats = await waitCount();
  assert.ok(stats.valid);
  console.log(path,name,"uncertain",!!body.details?.uncertain,"received_count",stats.count);
  await close();
}

async function picker(name) {
  await mode(name);
  await page.evaluate(name=>{
    window.pickerCalls=0;
    window.showSaveFilePicker=async () => {
      window.pickerCalls++;
      throw new DOMException("fixture",name);
    };
  },name);
  await show("download","下载");
  const before=downloads.length;
  const saved = name==="SecurityError" ? page.waitForEvent("download",{timeout:150000}) : null;
  await button(dialog,"下载").click();
  if (saved) {
    const file=await saved;
    assert.equal(file.suggestedFilename(),"demo.bin");
    const bytes=await readFile(await file.path());
    assert.ok(bytes.equals(Buffer.alloc(33*1024**2,100)));
    await dialog.getByText(/已开始保存文件/).waitFor();
  } else {
    await dialog.getByText("已取消",{exact:true}).waitFor();
  }
  await shot(name);
  const stats = await waitCount();
  assert.equal(await page.evaluate(()=>window.pickerCalls),1);
  assert.equal(downloads.length-before,Number(!!saved));
  console.log(name,"picker=1 bytes="+(33*1024**2),"saved="+(downloads.length-before),"received_count="+stats.count);
  await close();
}
try {
  await mkdir("screenshots",{recursive:true});
  const setup = await context.request.post(CORE_URL+"/api/setup",{
    data:{username:"fixture",password:randomUUID(),code:SETUP_CODE},headers:{origin:CORE_URL}
  });
  assert.equal(setup.status(),200);
  const rejected = await context.request.post(actionPrefix+"write",{data:{}});
  console.log("缺 Origin",rejected.status(),rejected.headers()["cache-control"]);
  assert.equal(rejected.status(),403);
  assert.match(rejected.headers()["cache-control"],/no-store/);
  const invalid = await context.request.post(actionPrefix+"upload/upload",{headers:{origin:CORE_URL},data:{}});
  console.log("缺上传参数",invalid.status(),invalid.headers()["cache-control"]);
  assert.equal(invalid.status(),400);
  assert.match(invalid.headers()["cache-control"],/no-store/);
  await page.route("**/api/status",async route=>{
    const response = await route.fetch();
    const json = await response.json();
    const svc = json.services.find(s=>s.name==="app");
    if (svc?.status) Object.assign(svc.status,{actual:"running",summary:"运行中",tone:"ok"});
    await route.fulfill({response,json});
  });
  await page.goto(originPath);
  await row("write").waitFor({timeout:30000});
  await show("invalid");
  await button(dialog,"运行").click();
  await dialog.getByText(/返回内容不是合法 JSON/).waitFor();
  await close();
  for (const name of ["html_504","plain_200","oversized","incomplete","absent","rejection"]) {
    await untrusted(name,false);
    await untrusted(name,true);
  }
  await picker("SecurityError");
  await picker("AbortError");
  for(const [status,cache,pragma] of headers) {
    assert.equal(cache,"no-store, private");
    assert.equal(pragma,"no-cache");
  }
  assert.ok(headers.some(([status])=>status===502));
  const count = logs.filter(l=>needles.some(key=>l.includes(key))).length;
  console.log("浏览器日志命中",count,"关闭次数",leaks.length,"存储、地址、DOM、pollCache、Cookie 命中",leaks.flat().reduce((a,b)=>a+b,0));
  assert.equal(count,0);
  console.log("浏览器验收通过");
} catch (e) {
  await page.screenshot({path:"screenshots/failed.png"});
  console.log("浏览器异常类别",e.name, "页面错误数",logs.length);
  throw e;
} finally {
  await browser.close();
}
