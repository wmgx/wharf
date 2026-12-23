import assert from "node:assert/strict";
import { resolve } from "node:path";
import test, { after, before } from "node:test";
import { createServer } from "vite";

let vite;
let planFlow;
let coreRollback;
let copyService;
let composeMod;
let servicePreset;
let observeLogs;
let vaultMod;
let apiMod;
let ApiError;

before(async () => {
  vite = await createServer({
    configFile: false,
    appType: "custom",
    resolve: { alias: { "@": resolve("src") } },
    server: { middlewareMode: true, hmr: false, watch: null },
  });
  [planFlow, coreRollback, copyService, composeMod, servicePreset, observeLogs, vaultMod, apiMod] = await Promise.all([
    vite.ssrLoadModule("/src/lib/planFlowState.ts"),
    vite.ssrLoadModule("/src/lib/coreRollback.ts"),
    vite.ssrLoadModule("/src/lib/copyService.ts"),
    vite.ssrLoadModule("/src/lib/compose.ts"),
    vite.ssrLoadModule("/src/lib/servicePreset.ts"),
    vite.ssrLoadModule("/src/lib/observeLogsState.ts"),
    vite.ssrLoadModule("/src/lib/vault.ts"),
    vite.ssrLoadModule("/src/api.ts"),
  ]);
  ApiError = apiMod.ApiError;
});

after(async () => {
  await vite?.close();
});

function makePlan(id, items, extra = {}) {
  return {
    plan_id: id,
    expires_at: "2030-01-01T00:00:00Z",
    items,
    needs_confirm: [],
    ...extra,
  };
}

function makeDeps(overrides = {}) {
  return {
    planReq: async () => makePlan("plan-default", []),
    applyReq: async () => ({ run_id: "run-default" }),
    getRun: async (run_id) => ({ run_id, plan_id: "plan-default", status: "succeeded", steps: [] }),
    listRecentRuns: async () => [],
    ...overrides,
  };
}

test("PlanFlow: 备注触发 Plan B 增加高危项时阻断直提并重算保护选项", async () => {
  const planA = makePlan("plan-A", [{ id: 1, address: "service/demo", layer: "container", action: "update", impacts: ["restart"], reason: "更新" }]);
  const planB = makePlan("plan-B", [{ id: 1, address: "service/demo", layer: "volume", action: "delete", impacts: ["remove", "data_loss"], reason: "删除数据" }], {
    note: "包含高危清理",
    needs_confirm: ["delete:volume/demo"],
  });

  assert.equal(planFlow.computePlanProtection(planA, false, true, true).useArmed, true);

  let applyCalls = 0;
  const appliedBodies = [];
  const deps = makeDeps({
    planReq: async (body) => {
      assert.equal(body.note, "包含高危清理");
      return planB;
    },
    applyReq: async (body) => {
      applyCalls += 1;
      appliedBodies.push(body);
      return { run_id: "run-b" };
    },
    getRun: async (run_id) => ({ run_id, plan_id: "plan-B", status: "succeeded", steps: [] }),
  });

  const step1 = await planFlow.executeApplyFlow({
    plan: planA,
    noteText: "包含高危清理",
    confirmed: new Set(),
    isProtected: false,
    allowArmed: true,
    armedOpt: true,
    buildPlanBody: (note) => ({ changes: [], ...(note ? { note } : {}) }),
    deps,
  });
  assert.equal(step1.kind, "replanned");
  assert.equal(applyCalls, 0);

  const protB = planFlow.computePlanProtection(step1.plan, false, true, step1.armedOpt);
  assert.equal(protB.canArm, false);
  assert.throws(() => planFlow.buildApplyPayload(step1.plan, step1.confirmed, protB.useArmed));

  const step2 = await planFlow.executeApplyFlow({
    plan: step1.plan,
    noteText: "包含高危清理",
    confirmed: new Set(["delete:volume/demo"]),
    isProtected: false,
    allowArmed: true,
    armedOpt: step1.armedOpt,
    buildPlanBody: (note) => ({ changes: [], ...(note ? { note } : {}) }),
    deps,
  });
  assert.equal(step2.kind, "run_loaded");
  assert.deepEqual(appliedBodies, [{ plan_id: "plan-B", confirm: ["delete:volume/demo"] }]);
});

test("PlanFlow: 按后端 can_arm / require_armed 与活跃保险状态计算带保险选项", () => {
  const noWritePlan = makePlan(
    "plan-no-write",
    [{ id: 1, address: "service/demo", layer: "container", action: "update", impacts: ["restart"], reason: "仅重启" }],
    { can_arm: false },
  );
  const reversiblePlan = makePlan(
    "plan-rev",
    [{ id: 1, address: "route/demo.example.test", layer: "config", action: "delete", impacts: ["remove"], reason: "移除路由" }],
    { can_arm: true },
  );
  const protectedPrepared = makePlan(
    "plan-prot",
    [{ id: 1, address: "host-security/s1/ssh", layer: "config", action: "update", impacts: [], reason: "更新 SSH" }],
    { can_arm: true, require_armed: true },
  );

  assert.equal(planFlow.computePlanProtection(noWritePlan, false, true, true).canArm, false);
  assert.equal(planFlow.computePlanProtection(noWritePlan, false, true, true).useArmed, false);

  const rev = planFlow.computePlanProtection(reversiblePlan, false, true, true, false);
  assert.equal(rev.canArm, true);
  assert.equal(rev.useArmed, true);
  assert.equal(rev.armedBlockedByActive, false);

  const revBusy = planFlow.computePlanProtection(reversiblePlan, false, true, true, true);
  assert.equal(revBusy.canArm, true);
  assert.equal(revBusy.armedBlockedByActive, true);
  assert.equal(revBusy.useArmed, false);

  const prot = planFlow.computePlanProtection(protectedPrepared, false, true, false, false);
  assert.equal(prot.required, true);
  assert.equal(prot.canArm, true);
  assert.equal(prot.useArmed, true);
});

test("控制面回退: 默认保库回退与指定标签恢复热快照构造正确", () => {
  assert.equal(
    coreRollback.buildCoreRollbackPreviewPath({ toTag: "", restoreDb: false, snapshotId: "snap-1" }),
    "/api/upgrade/rollback",
  );
  assert.equal(
    coreRollback.buildCoreRollbackPreviewPath({ toTag: " sha-1234abc ", restoreDb: true, snapshotId: "snap-1" }),
    "/api/upgrade/rollback?to_tag=sha-1234abc&restore_db=true&snapshot_id=snap-1",
  );
  assert.deepEqual(
    coreRollback.buildCoreRollbackRequest({ toTag: "", restoreDb: false, snapshotId: "snap-1" }, "snap-default"),
    {},
  );
  assert.deepEqual(
    coreRollback.buildCoreRollbackRequest({ toTag: "sha-1234abc", restoreDb: true, snapshotId: "" }, "snap-default"),
    { to_tag: "sha-1234abc", restore_db: true, snapshot_id: "snap-default" },
  );
});

test("PlanFlow: 提交超时按实际 Plan ID 回查、锁定防重提，拿到 run_id 后读失败保留状态", async () => {
  const planB = makePlan("plan-B-real", [{ id: 1, address: "service/demo", layer: "container", action: "create", impacts: [], reason: "创建" }], { note: "updated" });
  let startedId = null;
  const recovered = await planFlow.executeApplyFlow({
    plan: planB,
    noteText: "updated",
    confirmed: new Set(),
    isProtected: false,
    allowArmed: false,
    armedOpt: false,
    buildPlanBody: () => ({ changes: [] }),
    deps: makeDeps({
      applyReq: async () => {
        throw new ApiError({ code: "Timeout", message: "504" }, 504);
      },
      listRecentRuns: async () => [{ run_id: "run-from-b", plan_id: "plan-B-real", status: "running", steps: [] }],
    }),
    onStarted: (id) => {
      startedId = id;
    },
  });
  assert.equal(recovered.kind, "recovered");
  assert.equal(startedId, "run-from-b");

  const uncertain = await planFlow.executeApplyFlow({
    plan: planB,
    noteText: "updated",
    confirmed: new Set(),
    isProtected: false,
    allowArmed: false,
    armedOpt: false,
    buildPlanBody: () => ({ changes: [] }),
    deps: makeDeps({
      applyReq: async () => {
        throw new ApiError({ code: "Network", message: "断网" }, 0);
      },
    }),
  });
  assert.equal(uncertain.kind, "uncertain");
  assert.equal(uncertain.planId, "plan-B-real");

  const rechecked = await planFlow.recheckSubmittedPlan("plan-B-real", async () => [
    { run_id: "run-late", plan_id: "plan-B-real", status: "succeeded", steps: [] },
  ]);
  assert.equal(rechecked.kind, "found");

  const readFailed = await planFlow.executeApplyFlow({
    plan: planB,
    noteText: "updated",
    confirmed: new Set(),
    isProtected: false,
    allowArmed: false,
    armedOpt: false,
    buildPlanBody: () => ({ changes: [] }),
    deps: makeDeps({
      applyReq: async () => ({ run_id: "run-read-err" }),
      getRun: async () => {
        throw new ApiError({ code: "Network", message: "读取超时" }, 0);
      },
    }),
  });
  assert.equal(readFailed.kind, "run_read_failed");
  assert.equal(readFailed.runId, "run-read-err");
});

test("镜像复制净化宿主机端口/LAN/数据/环境变量，Compose 复制准确检测行内、长写法、跨服与匿名保密", () => {
  // 1) 非 Compose 复制净化不回退
  const defaults = copyService.buildCopiedFormDefaults({
    name: "src-img",
    spec: {
      server: "s1",
      source: { image: "nginx:alpine" },
      ports: [{ name: "http", container: 80, host: 20000 }],
      lan: true,
      env: { SECRET_KEY: "src-secret" },
      volumes: [{ name: "data", target: "/data" }],
    },
  });
  assert.equal(defaults.ports[0].host, undefined);
  assert.equal(defaults.lan, false);
  assert.equal(defaults.envText, "");
  assert.deepEqual(defaults.volumes, []);

  // 2) 行内数组 + IPv6 + 命名卷 vs external 卷（同时验证复用已解析 ComposeInfo 结果）
  const srcCompose = [
    "services:",
    "  web:",
    "    image: traefik/whoami:latest",
    "    container_name: src-web-1",
    '    ports: ["21234:80", "[::1]:21235:81"]',
    '    volumes: ["/demo/data:/data", "proj_data:/app/state", "shared_vol:/shared"]',
    "    environment:",
    "      API_KEY: super-secret-v1",
    "volumes:",
    "  proj_data: {}",
    "  shared_vol:",
    "    external: true",
  ].join("\n");
  const parsedSrc = composeMod.parseCompose(srcCompose);

  const sameServerRisks = copyService.inspectComposeCopyRisks(parsedSrc, parsedSrc, {
    targetServer: "s1",
    sourceServer: "s1",
  });
  assert.equal(sameServerRisks.sameServer, true);
  assert.equal(sameServerRisks.hardCollisions.length, 5);
  assert.ok(sameServerRisks.items.some((i) => i.kind === "named_volume" && i.label.includes("proj_data")));
  assert.ok(!sameServerRisks.hardCollisions.some((i) => i.kind === "named_volume"));
  assert.deepEqual(copyService.canPreviewCopiedCompose(sameServerRisks, true), {
    allowed: false,
    reason: "hard_collision",
  });
  const serialized = JSON.stringify(sameServerRisks);
  assert.ok(!serialized.includes("super-secret-v1"));

  // 跨服（s1 -> s2）：同端口/目录不硬阻断，但必须勾选复核
  const crossServerRisks = copyService.inspectComposeCopyRisks(parsedSrc, parsedSrc, {
    targetServer: "s2",
    sourceServer: "s1",
  });
  assert.equal(crossServerRisks.hardCollisions.length, 0);
  assert.deepEqual(copyService.canPreviewCopiedCompose(crossServerRisks, false), {
    allowed: false,
    reason: "needs_ack",
  });
  assert.deepEqual(copyService.canPreviewCopiedCompose(crossServerRisks, true), {
    allowed: true,
  });

  // 3) YAML 合并键（<<: *defaults）继承端口与挂载，覆盖与移除冲突后放行，非法合并阻断
  const mergeSrc = [
    "x-base: &defaults",
    '  ports: ["21234:80"]',
    '  volumes: ["/demo/data:/data"]',
    "services:",
    "  web:",
    "    <<: *defaults",
    "    image: demo",
  ].join("\n");
  const mergeParsed = composeMod.parseCompose(mergeSrc);
  assert.deepEqual(composeMod.composePorts(mergeParsed).map((p) => p.host), [21234]);
  const mergeSame = copyService.inspectComposeCopyRisks(mergeParsed, mergeParsed, {
    targetServer: "s1",
    sourceServer: "s1",
  });
  assert.equal(mergeSame.hardCollisions.length, 2);
  assert.deepEqual(copyService.canPreviewCopiedCompose(mergeSame, true), {
    allowed: false,
    reason: "hard_collision",
  });
  const mergeOverride = [
    "x-base: &defaults",
    '  ports: ["21234:80"]',
    '  volumes: ["/demo/data:/data"]',
    "services:",
    "  web:",
    "    <<: *defaults",
    '    ports: ["29999:80"]',
    '    volumes: ["/demo/data-copy:/data"]',
    "    image: demo",
  ].join("\n");
  const mergeOverrideRisks = copyService.inspectComposeCopyRisks(mergeOverride, mergeParsed, {
    targetServer: "s1",
    sourceServer: "s1",
  });
  assert.equal(mergeOverrideRisks.hardCollisions.length, 0);
  assert.deepEqual(copyService.canPreviewCopiedCompose(mergeOverrideRisks, true), { allowed: true });
  assert.deepEqual(
    copyService.canPreviewCopiedCompose(
      copyService.inspectComposeCopyRisks('services:\n  web:\n    <<: "bad"\n    image: demo'),
      true,
    ),
    { allowed: false, reason: "invalid_yaml" },
  );
  assert.deepEqual(
    copyService.canPreviewCopiedCompose(
      copyService.inspectComposeCopyRisks("services:\n  web:\n    <<: *missing\n    image: demo"),
      true,
    ),
    { allowed: false, reason: "invalid_yaml" },
  );

  // 4) 命名卷 driver_opts bind（含改卷名仍指向同目录）阻断，非 local/未知/动态参数标为未核实且不回显 driver_opts
  const namedBindSrc = [
    "services:",
    "  web:",
    "    image: demo",
    '    volumes: ["db:/data"]',
    "volumes:",
    "  db:",
    "    driver: local",
    "    driver_opts:",
    "      type: none",
    "      o: bind",
    "      device: /demo/data",
  ].join("\n");
  const namedBindRisks = copyService.inspectComposeCopyRisks(namedBindSrc, namedBindSrc, {
    targetServer: "s1",
    sourceServer: "s1",
  });
  assert.equal(namedBindRisks.hardCollisions.length, 1);
  assert.ok(!namedBindRisks.items.some((i) => i.kind === "named_volume"));
  assert.deepEqual(copyService.canPreviewCopiedCompose(namedBindRisks, true), {
    allowed: false,
    reason: "hard_collision",
  });
  const renamedSameDevice = namedBindSrc
    .replace('volumes: ["db:/data"]', 'volumes: ["db_copy:/data"]')
    .replace("  db:\n", "  db_copy:\n")
    .replace("/demo/data", "/demo/data///");
  const renamedRisks = copyService.inspectComposeCopyRisks(renamedSameDevice, namedBindSrc, {
    targetServer: "s1",
    sourceServer: "s1",
  });
  assert.equal(renamedRisks.hardCollisions.length, 1);

  const customOptsCompose = [
    "services:",
    "  web:",
    "    image: demo",
    '    volumes: ["nfs_vol:/data"]',
    "volumes:",
    "  nfs_vol:",
    "    driver: local",
    "    driver_opts:",
    "      type: nfs",
    "      o: addr=secret-nfs-addr,rw",
    "      device: :/secret-export",
  ].join("\n");
  const customOptsRisks = copyService.inspectComposeCopyRisks(customOptsCompose, namedBindSrc, {
    targetServer: "s1",
    sourceServer: "s1",
  });
  assert.ok(customOptsRisks.items.some((i) => i.kind === "unverified"));
  assert.ok(!customOptsRisks.items.some((i) => i.kind === "named_volume"));
  assert.ok(!JSON.stringify(customOptsRisks).includes("secret-nfs-addr"));
  assert.ok(!JSON.stringify(customOptsRisks).includes("secret-export"));

  // 5) 长写法端口段重叠检测
  const rangeSrc = "services:\n  app:\n    ports:\n      - 8080-8082:80-82";
  const rangeCopy = "services:\n  app:\n    ports:\n      - { target: 80, published: 8081 }";
  const rangeRisks = copyService.inspectComposeCopyRisks(rangeCopy, rangeSrc, {
    targetServer: "s1",
    sourceServer: "s1",
  });
  assert.equal(rangeRisks.hardCollisions.length, 1);

  // 6) 动态变量标为 unverified；语法错与标记不得泄露输入内容
  const dynamicRisks = copyService.inspectComposeCopyRisks('services:\n  app:\n    ports:\n      - "${HOST_PORT}:80"');
  assert.ok(dynamicRisks.items.some((i) => i.kind === "unverified"));
  assert.deepEqual(copyService.canPreviewCopiedCompose(dynamicRisks, false), {
    allowed: false,
    reason: "needs_ack",
  });

  const brokenYaml = "services:\n  web:\n    image: demo\n    environment:\n      FLAG: [fakeMarker";
  const brokenParsed = composeMod.parseCompose(brokenYaml);
  const brokenRisks = copyService.inspectComposeCopyRisks(brokenParsed);
  assert.deepEqual(copyService.canPreviewCopiedCompose(brokenRisks, true), {
    allowed: false,
    reason: "invalid_yaml",
  });
  assert.match(brokenRisks.parseErrors[0] ?? "", /第 5 行/);
  assert.ok(!JSON.stringify(brokenParsed).includes("fakeMarker"));
  assert.ok(!JSON.stringify(brokenRisks).includes("fakeMarker"));

  const duplicate = composeMod.parseCompose('services:\n  web:\n    ports: ["21234:80"]\n    ports: []');
  assert.match(duplicate.errors[0], /重复键名/);

  // 7) 别名展开超限保护
  let aliasBomb = "x-a: &a [1,2,3,4,5,6,7,8,9,10]\nservices:\n  app:\n    ports:\n";
  for (let i = 0; i < 60; i++) aliasBomb += `      - *a\n`;
  assert.ok(composeMod.parseCompose(aliasBomb).errors.length > 0);
});

test("配方预填异步加载时不覆盖用户已手动修改的字段", () => {
  const recipes = [
    {
      name: "demo-app",
      description: "示例",
      spec: {
        server: "s1",
        source: { image: "nginx:1.27-alpine" },
        ports: [{ name: "http", container: 8080 }],
        env: { FOO: "bar" },
        group: "apps",
      },
    },
  ];
  assert.equal(servicePreset.resolveRecipePatch("demo-app", undefined, new Set()).status, "loading");

  const edited = new Set(["name", "image"]);
  const res = servicePreset.resolveRecipePatch("demo-app", recipes, edited);
  assert.equal(res.status, "ready");
  assert.equal(res.patch.name, undefined);
  assert.equal(res.patch.image, undefined);
  assert.deepEqual(res.patch.ports, [{ name: "http", container: 8080 }]);
  assert.equal(res.patch.envText, "FOO=bar");
  assert.equal(res.patch.group, "apps");
});

test("多服务日志清空保持为空，切换组合拉取失败时不展示旧缓存", () => {
  const all = ["svc-a", "svc-b", "svc-c", "svc-d"];
  const first = observeLogs.resolveSelectedServices({
    querySvcs: null,
    allServiceNames: all,
    prevSelected: [],
    initialized: false,
  });
  assert.deepEqual(first.selected, ["svc-a", "svc-b"]);

  const afterClear = observeLogs.resolveSelectedServices({
    querySvcs: observeLogs.buildServicesQueryParam([]),
    allServiceNames: all,
    prevSelected: ["svc-a"],
    initialized: true,
  });
  assert.deepEqual(afterClear.selected, []);

  const keyAB = observeLogs.selectionKeyOf(["svc-a", "svc-b"], 200);
  const keyCD = observeLogs.selectionKeyOf(["svc-c", "svc-d"], 200);
  const cache = { key: keyAB, data: { logs: "svc-a ok" } };
  assert.equal(observeLogs.getVisibleMultiLogs(cache, keyAB)?.logs, "svc-a ok");
  assert.equal(observeLogs.getVisibleMultiLogs(cache, keyCD), null);
});

test("vault 分块 base64 编码大内容不栈溢出且可无损还原", () => {
  const raw = new Uint8Array(256 * 1024);
  for (let i = 0; i < raw.length; i++) raw[i] = (i * 31) & 0xff;
  const encoded = vaultMod.bytesToBase64(raw);
  const decoded = Uint8Array.from(Buffer.from(encoded, "base64"));
  assert.equal(decoded.length, raw.length);
  assert.deepEqual(decoded, raw);
});

test("followLogs 遇 401 触发登录失效并停止重连，遇 403/404 静默停止", async () => {
  const origFetch = globalThis.fetch;
  let unauthorized = 0;
  apiMod.setUnauthorizedHandler(() => {
    unauthorized += 1;
  });
  try {
    let calls401 = 0;
    globalThis.fetch = async () => {
      calls401 += 1;
      return new Response("unauthorized", { status: 401 });
    };
    const states401 = [];
    const stop401 = apiMod.followLogs("/api/services/s1/logs/stream", () => {}, (s) => states401.push(s));
    await new Promise((r) => setTimeout(r, 20));
    stop401();
    assert.equal(calls401, 1);
    assert.equal(unauthorized, 1);
    assert.deepEqual(states401, [false]);

    let calls404 = 0;
    globalThis.fetch = async () => {
      calls404 += 1;
      return new Response("not found", { status: 404 });
    };
    const states404 = [];
    const stop404 = apiMod.followLogs("/api/services/s1/logs/stream", () => {}, (s) => states404.push(s));
    await new Promise((r) => setTimeout(r, 20));
    stop404();
    assert.equal(calls404, 1);
    assert.equal(unauthorized, 1);
    assert.deepEqual(states404, [false]);
  } finally {
    globalThis.fetch = origFetch;
    apiMod.setUnauthorizedHandler(() => {});
  }
});
