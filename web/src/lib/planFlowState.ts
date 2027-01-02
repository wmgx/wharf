import { ApiError } from "@/api";
import type { ArmedApplyView, Change, CloudPlanAction, Plan, ProtectionPlan, Run, ServiceAction, TaskMovePlan, TaskRestorePlan, UndoStatusView } from "@/types";

/** 续跑会换执行编号，配置和反向变更仍归属原计划。 */
export function undoBlocked(undo: UndoStatusView): string | null {
  if (!undo.available) return "这次计划没有可用的回滚记录";
  if (undo.already_undone) return "这次计划已撤回";
  if (!undo.reversible) return undo.non_reversible_reasons?.join("；") || "这次计划没有可回滚的配置";
  if (undo.stale_resources?.length) return `配置已有新改动，无法回滚（${undo.stale_resources.join("、")}）`;
  return null;
}

export interface ForceRemove {
  kind: "server" | "service" | "gateway" | "route" | "dns";
  name: string;
}

export type PlanReqBody =
  | {
      changes?: Change[];
      force_remove?: ForceRemove;
      protection?: ProtectionPlan["protection"];
      cloud?: CloudPlanAction;
      note?: string;
      fleet?: unknown;
      partial?: unknown;
      service_action?: ServiceAction;
    }
  | TaskMovePlan
  | TaskRestorePlan;

export interface ApplyReqBody {
  plan_id: string;
  confirm?: string[];
  confirm_within_secs?: number;
  wait_lock_secs?: number;
}

export interface PlanFlowDeps {
  planReq: (body: PlanReqBody) => Promise<Plan>;
  applyReq: (body: ApplyReqBody) => Promise<{ run_id: string }>;
  getRun: (runId: string) => Promise<Run>;
  listRecentRuns: (limit?: number) => Promise<Run[]>;
}

/** 当前是否已有进行中的带保险执行（执行中、待确认、自动回滚中）。 */
export function isActiveArmed(armed: ArmedApplyView | null | undefined): boolean {
  return Boolean(
    armed &&
      (armed.status === "running" || armed.status === "pending_confirm" || armed.status === "rolling_back"),
  );
}

/** 计算当前计划的高风险确认需求与防失联保护状态。 */
export function computePlanProtection(
  plan: Plan | null,
  isProtected: boolean,
  allowArmed: boolean,
  armedOpt: boolean,
  hasActiveArmed = false,
) {
  const needs = plan?.needs_confirm ?? [];
  const hasIrreversible = (plan?.items ?? []).some((it) =>
    (it.impacts ?? []).some((k) => k === "remove" || k === "data_loss" || k === "overwrite"),
  );
  const required = isProtected || Boolean(plan?.require_armed);
  const planCanArm = typeof plan?.can_arm === "boolean" ? plan.can_arm : !hasIrreversible;
  const canArm = required || (allowArmed && planCanArm);
  const armedBlockedByActive = !required && canArm && hasActiveArmed;
  const useArmed = required || (canArm && !armedBlockedByActive && armedOpt);
  return { needs, hasIrreversible, required, canArm, armedBlockedByActive, useArmed };
}

/** 备注相对当前已预览计划是否发生变更（含新增、修改与清空）。 */
export function isNoteDirty(plan: Plan | null, noteText: string): boolean {
  if (!plan) return false;
  return noteText.trim() !== (plan.note ?? "").trim();
}

/** 按新备注重算计划后，清空旧确认并重置可选防失联开关。 */
export function createReplanResetState(nextPlan: Plan, isProtected: boolean) {
  return {
    plan: nextPlan,
    confirmed: new Set<string>(),
    armedOpt: isProtected || Boolean(nextPlan.require_armed),
    stage: "review" as const,
    replanNotice: "已按新备注重新生成计划，请重新核对风险后再执行",
  };
}

/** 仅提交用户逐项勾选的高风险确认项，禁止绕过确认直接透传全部 needs_confirm。 */
export function buildApplyPayload(
  plan: Plan,
  confirmed: Set<string>,
  useArmed: boolean,
): ApplyReqBody {
  const needs = plan.needs_confirm ?? [];
  const confirm = needs.filter((a) => confirmed.has(a));
  if (confirm.length !== needs.length) {
    throw new Error("请先勾选确认全部高风险操作后再执行");
  }
  return {
    plan_id: plan.plan_id,
    confirm,
    ...(useArmed ? { confirm_within_secs: 180 } : {}),
  };
}

/** 判断异常是否属于网络断开或网关超时（提交结果未知，需回查）。 */
export function isTimeoutOrNetworkError(err: unknown): boolean {
  if (err instanceof ApiError) {
    return err.status === 0 || err.status === 502 || err.status === 504;
  }
  if (typeof err === "object" && err !== null && "status" in err) {
    const status = (err as { status?: unknown }).status;
    return status === 0 || status === 502 || status === 504;
  }
  return false;
}

/** 运行状态轮询退避间隔（单次读失败后不中断轮询）。 */
export function nextPollDelayMs(consecutiveFailures: number): number {
  if (consecutiveFailures <= 0) return 800;
  if (consecutiveFailures === 1) return 1500;
  if (consecutiveFailures === 2) return 3000;
  return 4000;
}

export type ExecuteApplyOutcome =
  | {
      kind: "replanned";
      plan: Plan;
      confirmed: Set<string>;
      armedOpt: boolean;
      stage: "review";
      replanNotice: string;
    }
  | { kind: "replan_failed"; error: unknown }
  | { kind: "apply_failed"; error: unknown }
  | { kind: "recovered"; run: Run }
  | { kind: "uncertain"; planId: string; error: unknown }
  | { kind: "run_loaded"; run: Run }
  | { kind: "run_read_failed"; runId: string; error: unknown };

/**
 * 计划执行与异常恢复编排：
 * 1) 若备注已修改，仅重算新计划并回到 review，绝不直接触发 applyReq；
 * 2) 发送 applyReq 前记录 submittedPlanId，超时只按 submittedPlanId 回查，未知则锁定禁止重提；
 * 3) 收到 run_id 后立刻锁定到运行态，读取 /api/runs/:id 失败也不退回 review。
 */
export async function executeApplyFlow(params: {
  plan: Plan;
  noteText: string;
  confirmed: Set<string>;
  isProtected: boolean;
  allowArmed: boolean;
  armedOpt: boolean;
  hasActiveArmed?: boolean;
  buildPlanBody: (trimmedNote?: string) => PlanReqBody;
  deps: PlanFlowDeps;
  onStarted?: (runId: string) => void;
}): Promise<ExecuteApplyOutcome> {
  const {
    plan,
    noteText,
    confirmed,
    isProtected,
    allowArmed,
    armedOpt,
    hasActiveArmed = false,
    buildPlanBody,
    deps,
    onStarted,
  } = params;

  if (isNoteDirty(plan, noteText)) {
    try {
      const trimmed = noteText.trim();
      const nextPlan = await deps.planReq(buildPlanBody(trimmed || undefined));
      return {
        kind: "replanned",
        ...createReplanResetState(nextPlan, isProtected),
      };
    } catch (error) {
      return { kind: "replan_failed", error };
    }
  }

  const { useArmed } = computePlanProtection(plan, isProtected, allowArmed, armedOpt, hasActiveArmed);
  const payload = buildApplyPayload(plan, confirmed, useArmed);
  const submittedPlanId = payload.plan_id;

  let runId: string;
  try {
    const res = await deps.applyReq(payload);
    runId = res.run_id;
  } catch (error) {
    if (isTimeoutOrNetworkError(error)) {
      try {
        const recent = await deps.listRecentRuns(20);
        const matched = recent.find((r) => r.plan_id === submittedPlanId);
        if (matched) {
          onStarted?.(matched.run_id);
          return { kind: "recovered", run: matched };
        }
      } catch {
        // 回查接口也失败时保持未知态，防止重复提交。
      }
      return { kind: "uncertain", planId: submittedPlanId, error };
    }
    return { kind: "apply_failed", error };
  }

  onStarted?.(runId);
  try {
    const run = await deps.getRun(runId);
    return { kind: "run_loaded", run };
  } catch (error) {
    return { kind: "run_read_failed", runId, error };
  }
}

export type RecheckOutcome =
  | { kind: "found"; run: Run }
  | { kind: "not_found" }
  | { kind: "error"; error: unknown };

/** 超时结果未知后，仅按实际提交过的 plan_id 回查，绝不重发 Apply。 */
export async function recheckSubmittedPlan(
  submittedPlanId: string,
  listRecentRuns: (limit?: number) => Promise<Run[]>,
): Promise<RecheckOutcome> {
  try {
    const recent = await listRecentRuns(20);
    const matched = recent.find((r) => r.plan_id === submittedPlanId);
    if (matched) return { kind: "found", run: matched };
    return { kind: "not_found" };
  } catch (error) {
    return { kind: "error", error };
  }
}
