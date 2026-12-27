import assert from "node:assert/strict";
import test from "node:test";
import { createElement as h } from "react";
import { renderToStaticMarkup } from "react-dom/server";
import { MemoryRouter } from "react-router-dom";
import { createServer } from "vite";
import {
  AUDIT_KIND_LABELS,
  PLAN_ACTION_META,
  formatPlanAddress,
} from "../src/lib/planDisplay.ts";
import {
  actionEffectLabel,
  canAutoRunAction,
  searchActions,
  initialActionFields,
  prepareAction,
  sensitiveArg,
  isSensitiveResultField,
  hasBoundActions,
  sortedActionArgs,
} from "../src/lib/serviceActions.ts";
import {
  PERMS,
  PERM_LABEL,
  PRESETS,
  requiresRead,
  resolveCustomPerms,
  toggleCustomPerm,
} from "../src/lib/tokenPerms.ts";

test("搜索保留旧动作列表兼容性，只自动运行无需补参的只读 JSON 动作", () => {
  const read = { name: "items", about: "列表", effect: "read", response: "json", needs_input: false, has_file_arg: false };
  const list = searchActions([
    { name: "old", set: "demo", actions: ["items"] },
    { name: "app", set: "demo", items: [
      { ...read, name: "edit", effect: "write" },
      { ...read, name: "detail", needs_input: true },
      { ...read, name: "save", response: "file" },
      { ...read, name: "upload", has_file_arg: true },
      read,
    ] },
  ]);
  assert.deepEqual(list.map(({ action }) => action.name), ["items", "save", "upload", "detail", "edit"]);
  assert.deepEqual(list.filter(({ action }) => canAutoRunAction(action, false)).map(({ value }) => value),
    ["动作 app items 列表 demo 查询"]);
  assert.equal(canAutoRunAction(read, true), false);
});

test("令牌权限：use 与 summary 组合不自动勾查看，勾其他权限才自动勾", () => {
  assert.deepEqual(PRESETS.use, ["use"]);
  const useEntry = PERMS.find(([p]) => p === "use");
  assert.deepEqual(useEntry, [
    "use",
    "使用服务",
    "调用服务的动作，例如加代理用户、传文件",
  ]);
  for (const perm of ["summary", "use", "read", "plan", "apply", "confirm", "exec", "host", "admin"]) {
    assert.ok(PERM_LABEL[perm] && PERM_LABEL[perm] !== perm);
  }

  assert.equal(requiresRead(["use"]), false);
  assert.equal(requiresRead(["use", "summary"]), false);
  assert.deepEqual(resolveCustomPerms(["use"]), ["use"]);
  assert.deepEqual(resolveCustomPerms(["use", "summary"]), ["use", "summary"]);

  const withPlan = toggleCustomPerm(["use"], "plan", true);
  assert.equal(requiresRead(withPlan), true);
  assert.deepEqual(resolveCustomPerms(withPlan), ["use", "plan", "read"]);
  assert.deepEqual(toggleCustomPerm(withPlan, "read", false), withPlan);

  const backToUse = toggleCustomPerm(withPlan, "plan", false);
  assert.equal(requiresRead(backToUse), false);
  assert.deepEqual(resolveCustomPerms(backToUse), ["use"]);
});

test("服务动作参数排序、读写文案和计划/审计展示标签", () => {
  assert.equal(hasBoundActions({ actions: null }), false);
  assert.equal(hasBoundActions({ actions: { set: "panel" } }), true);
  assert.deepEqual(actionEffectLabel("read"), { text: "查询", tone: "neutral" });
  assert.deepEqual(actionEffectLabel("write"), { text: "修改", tone: "info" });

  const args = sortedActionArgs({
    quota: { type: "bytes", about: "流量" },
    inbound: { type: "int", required: true },
    email: { type: "string", position: 1, required: true },
    expires: { type: "time_ms" },
  });
  assert.deepEqual(
    args.map((a) => [a.name, a.required]),
    [
      ["email", true],
      ["inbound", true],
      ["expires", false],
      ["quota", false],
    ],
  );

  const info = { args: {
    user: { type: "string", required: true, position: 1 },
    ids: { type: "int", to: "json.ids", repeat: true, default: [2] },
    quota: { type: "bytes", to: "json.quota", default: "50GiB" },
    expires: { type: "time_ms", to: "json.expires", default: "30d" },
  } };
  const fields = initialActionFields(info);
  fields.user = ["alice"];
  fields.ids.push("", "3");
  fields.expires = [""];
  assert.deepEqual({ ...prepareAction(info, fields).args }, { user: "alice", ids: ["2", "3"], quota: "50GiB" });
  fields.ids = ["9007199254740992"];
  fields.user = [".."];
  assert.deepEqual(Object.keys(prepareAction(info, fields).errors), ["user", "ids"]);
  const upload = { args: { file: { type: "file", required: true, to: "form.file" } } };
  assert.ok(prepareAction(upload, {}, { name: "a", size: 1073741825 }).errors.file);
  assert.equal(sensitiveArg("password"), true);
  assert.equal(isSensitiveResultField("site", "vless://test"), true);

  assert.equal(formatPlanAddress("action_set/panel"), "动作定义 panel");
  assert.equal(formatPlanAddress("egress_proxy/p1"), "外部出口 p1");
  assert.equal(formatPlanAddress("service/app"), "服务 app");
  assert.equal(PLAN_ACTION_META.create.text, "新建");
  assert.equal(PLAN_ACTION_META.update.text, "修改");
  assert.equal(PLAN_ACTION_META.delete.text, "删除");
  assert.equal(AUDIT_KIND_LABELS.api, "接口操作");
});

test("服务概览未绑定动作时不渲染卡片，绑定后可运行、上传和下载", async () => {
  const vite = await createServer({
    appType: "custom",
    server: { middlewareMode: true, hmr: false, watch: null },
  });
  try {
    const { ServiceOverviewTab } = await vite.ssrLoadModule("/src/pages/service/overview.tsx");
    const { ServiceActionsCardView } = await vite.ssrLoadModule("/src/pages/service/actions-card.tsx");
    const { ActionsProvider } = await vite.ssrLoadModule("/src/components/actions.tsx");
    const { StatusContext } = await vite.ssrLoadModule("/src/status.ts");

    const plainHtml = renderToStaticMarkup(
      h(
        MemoryRouter,
        null,
        h(
          StatusContext.Provider,
          {
            value: {
              status: { servers: [{ name: "s1", joined: true, online: true }], services: [], routes: [], gateways: [] },
              refresh: () => {},
            },
          },
          h(
            ActionsProvider,
            null,
            h(ServiceOverviewTab, {
              svc: { name: "app", spec: { server: "s1", source: { image: "nginx:1" } } },
              routes: [],
              shares: [],
              onTab: () => {},
              onJumpSettings: () => {},
            }),
          ),
        ),
      ),
    );
    assert.doesNotMatch(plainHtml, /可用动作/);

    const cardHtml = renderToStaticMarkup(
      h(ServiceActionsCardView, {
        setName: "panel",
        runnable: true,
        catalog: {
          name: "app",
          set: "panel",
          about: "示例面板",
          actions: {
            upload: { effect: "write", response: "json", args: { file: { type: "file" } } },
            download: { effect: "read", response: "file", args: {} },
            inbounds: {
              about: "列出入站",
              effect: "read",
              response: "json",
              args: {},
            },
            "client-add": {
              about: "新增用户",
              effect: "write",
              response: "json",
              args: {
                email: { type: "string", position: 1, required: true, about: "用户名" },
                quota: { type: "bytes", about: "流量上限" },
              },
            },
          },
        },
      }),
    );
    assert.match(cardHtml, /可用动作/);
    assert.match(cardHtml, /panel/);
    assert.match(cardHtml, /inbounds/);
    assert.match(cardHtml, /查询/);
    assert.match(cardHtml, /client-add/);
    assert.match(cardHtml, /修改/);
    assert.match(cardHtml, /新增用户/);
    assert.match(cardHtml, /email/);
    assert.match(cardHtml, /必填/);
    assert.match(cardHtml, /quota/);
    assert.match(cardHtml, /运行/);
    assert.match(cardHtml, /上传/);
    assert.match(cardHtml, /下载/);
  } finally {
    await vite.close();
  }
});
