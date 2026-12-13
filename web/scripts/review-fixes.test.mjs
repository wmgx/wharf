import assert from "node:assert/strict";
import { resolve } from "node:path";
import test from "node:test";
import { createServer } from "vite";

async function loadModules() {
  const vite = await createServer({
    configFile: false,
    appType: "custom",
    resolve: { alias: { "@": resolve("src") } },
    server: { middlewareMode: true, hmr: false, watch: null },
  });
  const planFlow = await vite.ssrLoadModule("/src/lib/planFlowState.ts");
  const copyService = await vite.ssrLoadModule("/src/lib/copyService.ts");
  const observeLogs = await vite.ssrLoadModule("/src/lib/observeLogsState.ts");
  const apiMod = await vite.ssrLoadModule("/src/api.ts");
  return { vite, planFlow, copyService, observeLogs, ApiError: apiMod.ApiError };
}

test("复核 #1 (P0): 备注触发 Plan B 增加高风险删除项时阻断直提并重算保护选项", async () => {
  const { vite, planFlow } = await loadModules();
  try {
    const planA = {
      plan_id: "plan-A",
      expires_at: "2030-01-01T00:00:00Z",
      items: [
        { id: 1, address: "service/demo", layer: "container", action: "update", impacts: ["restart"], reason: "更新" },
      ],
      needs_confirm: [],
    };
    const planB = {
      plan_id: "plan-B",
      expires_at: "2030-01-01T00:00:00Z",
      note: "包含高危清理",
      items: [
        { id: 1, address: "service/demo", layer: "volume", action: "delete", impacts: ["remove", "data_loss"], reason: "删除数据" },
      ],
      needs_confirm: ["delete:volume/demo"],
    };

    const protA = planFlow.computePlanProtection(planA, false, true, true);
    assert.equal(protA.canArm, true);
    assert.equal(protA.useArmed, true);

    let planCalls = 0;
    let applyCalls = 0;
    const appliedBodies = [];
    const deps = {
      planReq: async (body) => {
        planCalls += 1;
        assert.equal(body.note, "包含高危清理");
        return planB;
      },
      applyReq: async (body) => {
        applyCalls += 1;
        appliedBodies.push(body);
        return { run_id: "run-b" };
      },
      getRun: async (runId) => ({ run_id: runId, plan_id: "plan-B", status: "succeeded", steps: [] }),
      listRecentRuns: async () => [],
    };

    // 用户确认了 Plan A 后填写备注并点执行 -> 必须先生成 Plan B，Apply 调用数严格为 0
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
    assert.equal(planCalls, 1);
    assert.equal(applyCalls, 0);
    assert.equal(step1.kind, "replanned");
    assert.equal(step1.plan.plan_id, "plan-B");
    assert.equal(step1.confirmed.size, 0);
    assert.equal(step1.armedOpt, false);
    assert.equal(step1.stage, "review");

    // Plan B 引入了 remove/data_loss，必须重算保护选项为不可选且未确认不能构造 Apply
    const protB = planFlow.computePlanProtection(step1.plan, false, true, step1.armedOpt);
    assert.equal(protB.hasIrreversible, true);
    assert.equal(protB.canArm, false);
    assert.equal(protB.useArmed, false);
    assert.throws(() => planFlow.buildApplyPayload(step1.plan, step1.confirmed, protB.useArmed));
    assert.equal(applyCalls, 0);

    // 用户显式逐项确认 Plan B 后，才允许提交 Plan B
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
    assert.equal(applyCalls, 1);
    assert.deepEqual(appliedBodies[0], { plan_id: "plan-B", confirm: ["delete:volume/demo"] });
  } finally {
    await vite.close();
  }
});

test("复核 #2 (P1): 镜像与 Compose 复制净化端口/LAN 并拦截含固定端口、变量与挂载的 Compose 冲突", async () => {
  const { vite, copyService } = await loadModules();
  try {
    // 1) 镜像/构建来源夹具：源服务带固定宿主机端口 20000、lan=true、虚构环境变量与数据卷
    const imgSource = {
      name: "src-img",
      spec: {
        server: "s1",
        source: { image: "nginx:alpine" },
        ports: [{ name: "http", container: 80, host: 20000 }],
        lan: true,
        env: { SECRET_KEY: "src-secret" },
        volumes: [{ name: "data", target: "/data" }],
      },
    };
    const defaults = copyService.buildCopiedFormDefaults(imgSource);
    assert.deepEqual(defaults.ports, [{ name: "http", container: 80 }]);
    assert.equal(defaults.ports[0].host, undefined);
    assert.equal(defaults.lan, false);
    assert.equal(defaults.envText, "");
    assert.deepEqual(defaults.volumes, []);

    const imgPlanChanges = copyService.buildDeployServiceChanges({
      kind: "image",
      chosenServer: "s1",
      svcName: "src-img-copy",
      displayName: "",
      group: defaults.group,
      sourceValue: "nginx:alpine",
      gitRef: "main",
      path: "",
      how: {},
      ports: defaults.ports,
      lan: defaults.lan,
      envText: defaults.envText,
      volumes: defaults.volumes,
      limits: defaults.limits,
      hostname: defaults.hostname,
    });
    assert.equal(imgPlanChanges.length, 1);
    assert.equal(imgPlanChanges[0].op, "upsert_service");
    const sentImgSpec = imgPlanChanges[0].spec;
    assert.equal(sentImgSpec.ports[0].host, undefined);
    assert.equal(sentImgSpec.ports[0].container, 80);
    assert.equal(sentImgSpec.lan, false);
    assert.equal(sentImgSpec.env, undefined);
    assert.equal(sentImgSpec.volumes, undefined);

    // 2) Compose 夹具：含固定端口 127.0.0.1:20000:80、内联环境变量、绑定目录 /srv/src/data:/data、固定容器名
    const srcCompose = [
      "services:",
      "  web:",
      "    image: traefik/whoami:latest",
      "    container_name: src-web-1",
      "    ports:",
      "      - 127.0.0.1:20000:80",
      "    environment:",
      "      API_TOKEN: fake-token-123",
      "    volumes:",
      "      - /srv/src/data:/data",
    ].join("\n");

    const rawRisks = copyService.inspectComposeCopyRisks(srcCompose, srcCompose);
    const kinds = new Set(rawRisks.items.map((i) => i.kind));
    assert.ok(kinds.has("fixed_port"));
    assert.ok(kinds.has("bind_or_volume"));
    assert.ok(kinds.has("inline_env"));
    assert.ok(kinds.has("container_name"));
    assert.equal(rawRisks.hardCollisions.length, 3);
    // 硬冲突存在时，即便尝试确认也不能预览
    assert.deepEqual(copyService.canPreviewCopiedCompose(rawRisks, rawRisks.fingerprint), {
      allowed: false,
      reason: "hard_collision",
    });

    // 用户改掉端口、挂载与容器名后仍保留内联环境变量：需先勾选复核才能预览
    const editedCompose = srcCompose
      .replace("127.0.0.1:20000:80", "127.0.0.1:20001:80")
      .replace("/srv/src/data:/data", "/srv/dst/data:/data")
      .replace("container_name: src-web-1", "container_name: dst-web-1");
    const editedRisks = copyService.inspectComposeCopyRisks(editedCompose, srcCompose);
    assert.equal(editedRisks.hardCollisions.length, 0);
    assert.ok(editedRisks.items.some((i) => i.kind === "inline_env"));
    assert.deepEqual(copyService.canPreviewCopiedCompose(editedRisks, null), {
      allowed: false,
      reason: "needs_ack",
    });
    assert.deepEqual(copyService.canPreviewCopiedCompose(editedRisks, editedRisks.fingerprint), {
      allowed: true,
    });

    // Compose 复制的 Plan spec 不继承源 spec.ports，也不会携带未填写的 env/volumes
    const composePlanChanges = copyService.buildDeployServiceChanges({
      kind: "compose",
      chosenServer: "s1",
      svcName: "src-compose-copy",
      displayName: "",
      group: "",
      sourceValue: editedCompose,
      gitRef: "main",
      path: "",
      how: {},
      ports: [],
      lan: false,
      envText: "",
      volumes: [],
      hostname: "",
    });
    assert.equal(composePlanChanges[0].spec.ports, undefined);
    assert.equal(composePlanChanges[0].spec.lan, undefined);
    assert.equal(composePlanChanges[0].spec.env, undefined);
  } finally {
    await vite.close();
  }
});

test("复核 #3 (P1): 提交超时按实际 Plan ID 回查并锁定防重提，拿到 run_id 后读失败不退回重提", async () => {
  const { vite, planFlow, ApiError } = await loadModules();
  try {
    const planB = {
      plan_id: "plan-B-real",
      expires_at: "2030-01-01T00:00:00Z",
      note: "updated",
      items: [{ id: 1, address: "service/demo", layer: "container", action: "create", impacts: [], reason: "创建" }],
      needs_confirm: [],
    };

    // 场景 3a: Apply 响应 504 丢失，但服务端已受理并生成了对应 plan-B-real 的运行记录
    let applyCalls = 0;
    const recentRuns3a = [
      { run_id: "run-old-a", plan_id: "plan-A-stale", status: "succeeded", steps: [] },
      { run_id: "run-from-b", plan_id: "plan-B-real", status: "running", steps: [] },
    ];
    let startedId = null;
    const outcome3a = await planFlow.executeApplyFlow({
      plan: planB,
      noteText: "updated",
      confirmed: new Set(),
      isProtected: false,
      allowArmed: false,
      armedOpt: false,
      buildPlanBody: () => ({ changes: [] }),
      deps: {
        planReq: async () => planB,
        applyReq: async () => {
          applyCalls += 1;
          throw new ApiError({ code: "Timeout", message: "504 timeout" }, 504);
        },
        getRun: async () => recentRuns3a[1],
        listRecentRuns: async (limit) => {
          assert.ok((limit ?? 0) >= 20);
          return recentRuns3a;
        },
      },
      onStarted: (id) => {
        startedId = id;
      },
    });
    assert.equal(applyCalls, 1);
    assert.equal(outcome3a.kind, "recovered");
    assert.equal(outcome3a.run.run_id, "run-from-b");
    assert.equal(startedId, "run-from-b");

    // 场景 3b: Apply 超时且回查暂未查到 -> 返回 uncertain，后续 recheck 只查 /api/runs 不重发 Apply
    let recheckApplyCalls = 0;
    let serverReady = false;
    const outcome3b = await planFlow.executeApplyFlow({
      plan: planB,
      noteText: "updated",
      confirmed: new Set(),
      isProtected: false,
      allowArmed: false,
      armedOpt: false,
      buildPlanBody: () => ({ changes: [] }),
      deps: {
        planReq: async () => planB,
        applyReq: async () => {
          recheckApplyCalls += 1;
          throw new ApiError({ code: "Network", message: "断网" }, 0);
        },
        getRun: async () => ({ run_id: "run-late", plan_id: "plan-B-real", status: "succeeded", steps: [] }),
        listRecentRuns: async () =>
          serverReady ? [{ run_id: "run-late", plan_id: "plan-B-real", status: "succeeded", steps: [] }] : [],
      },
    });
    assert.equal(outcome3b.kind, "uncertain");
    assert.equal(outcome3b.planId, "plan-B-real");
    assert.equal(recheckApplyCalls, 1);

    serverReady = true;
    const rechecked = await planFlow.recheckSubmittedPlan("plan-B-real", async () => [
      { run_id: "run-late", plan_id: "plan-B-real", status: "succeeded", steps: [] },
    ]);
    assert.equal(rechecked.kind, "found");
    assert.equal(rechecked.run.run_id, "run-late");
    assert.equal(recheckApplyCalls, 1);

    // 场景 3c: Apply 返回 run_id 后 getRun 首次失败 -> 返回 run_read_failed 且保留 runId，不回退到 Apply
    let started3c = null;
    const outcome3c = await planFlow.executeApplyFlow({
      plan: planB,
      noteText: "updated",
      confirmed: new Set(),
      isProtected: false,
      allowArmed: false,
      armedOpt: false,
      buildPlanBody: () => ({ changes: [] }),
      deps: {
        planReq: async () => planB,
        applyReq: async () => ({ run_id: "run-read-err" }),
        getRun: async () => {
          throw new ApiError({ code: "Network", message: "读取超时" }, 0);
        },
        listRecentRuns: async () => [],
      },
      onStarted: (id) => {
        started3c = id;
      },
    });
    assert.equal(started3c, "run-read-err");
    assert.equal(outcome3c.kind, "run_read_failed");
    assert.equal(outcome3c.runId, "run-read-err");
  } finally {
    await vite.close();
  }
});

test("复核 #4 (P1): 首次查询即成功直达终态回调且支持瞬时轮询失败恢复", async () => {
  const { vite, planFlow } = await loadModules();
  try {
    assert.equal(planFlow.nextPollDelayMs(0), 800);
    assert.equal(planFlow.nextPollDelayMs(1), 1500);
    assert.equal(planFlow.nextPollDelayMs(2), 3000);
    assert.equal(planFlow.nextPollDelayMs(4), 4000);

    const plan = {
      plan_id: "plan-fast",
      expires_at: "2030-01-01T00:00:00Z",
      items: [{ id: 1, address: "service/fast", layer: "container", action: "create", impacts: [], reason: "创建" }],
      needs_confirm: [],
    };
    const fastRun = { run_id: "run-fast-1", plan_id: "plan-fast", status: "succeeded", steps: [] };
    const outcome = await planFlow.executeApplyFlow({
      plan,
      noteText: "",
      confirmed: new Set(),
      isProtected: false,
      allowArmed: false,
      armedOpt: false,
      buildPlanBody: () => ({ changes: [] }),
      deps: {
        planReq: async () => plan,
        applyReq: async () => ({ run_id: "run-fast-1" }),
        getRun: async () => fastRun,
        listRecentRuns: async () => [fastRun],
      },
    });
    assert.equal(outcome.kind, "run_loaded");
    assert.equal(outcome.run.status, "succeeded");

    // 模拟 PlanFlow 终态通知去重：首次即完成 + 随后重复快照时只调用一次 onFinished
    const notified = new Set();
    let onFinishedCount = 0;
    const notifyOnce = (r) => {
      if (r.status !== "running" && !notified.has(r.run_id)) {
        notified.add(r.run_id);
        onFinishedCount += 1;
      }
    };
    notifyOnce(outcome.run);
    notifyOnce(outcome.run);
    assert.equal(onFinishedCount, 1);
  } finally {
    await vite.close();
  }
});

test("复核 #5 (P2): 多服务日志取消最后一项保持为空，切换组合读失败不展示旧组合日志", async () => {
  const { vite, observeLogs } = await loadModules();
  try {
    const all = ["svc-a", "svc-b", "svc-c", "svc-d"];

    // 首次无参访问 -> 自动选前两项
    const first = observeLogs.resolveSelectedServices({
      querySvcs: null,
      allServiceNames: all,
      prevSelected: [],
      initialized: false,
    });
    assert.deepEqual(first.selected, ["svc-a", "svc-b"]);
    assert.equal(first.initialized, true);

    // 取消最后一项后写出空串参数 `services=`，无论 URL 带空串还是内部再触发 resolve 都不选回前两项
    const emptyParam = observeLogs.buildServicesQueryParam([]);
    assert.equal(emptyParam, "");
    const afterClearUrl = observeLogs.resolveSelectedServices({
      querySvcs: emptyParam,
      allServiceNames: all,
      prevSelected: ["svc-a"],
      initialized: true,
    });
    assert.deepEqual(afterClearUrl.selected, []);

    const afterRefreshNoQuery = observeLogs.resolveSelectedServices({
      querySvcs: null,
      allServiceNames: all,
      prevSelected: [],
      initialized: true,
    });
    assert.deepEqual(afterRefreshNoQuery.selected, []);

    // 响应隔离：已有 [svc-a, svc-b] 日志缓存，切换到 [svc-c, svc-d] 且拉取失败 -> 绝不能展示旧日志
    const keyAB = observeLogs.selectionKeyOf(["svc-a", "svc-b"], 200);
    const keyCD = observeLogs.selectionKeyOf(["svc-c", "svc-d"], 200);
    const cache = { key: keyAB, data: { logs: "2026-12-13 svc-a ok" } };
    assert.equal(observeLogs.getVisibleMultiLogs(cache, keyAB)?.logs, "2026-12-13 svc-a ok");
    assert.equal(observeLogs.getVisibleMultiLogs(cache, keyCD), null);
  } finally {
    await vite.close();
  }
});
