import { toast } from "sonner";
import { api } from "@/api";
import type { CoreRollbackRequest, CoreRollbackResult, Run } from "@/types";

/** 刷新前记下新构建号，刷新后提示一次。 */
const UPGRADED_KEY = "wharf.upgraded";
const ROLLED_BACK_KEY = "wharf.rolled_back";

const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms));

async function waitRun(runId: string): Promise<Run | null> {
  for (let i = 0; i < 200; i++) {
    await sleep(3000);
    const run = await api.run(runId).catch(() => null);
    if (run && run.status !== "running") return run;
  }
  return null;
}

/**
 * 一键升级：落后的 agent 先升到和控制面一致（控制面要靠同机的 agent 来换），
 * 再换控制面；新控制面起来后自己接着升级 agent，页面刷新加载新界面。
 */
export async function upgradeWharf() {
  const id = toast.loading("检查 agent 版本");
  try {
    const before = await api.get<{ build: string }>("/api/version");
    const { run_id } = await api.post<{ run_id: string | null }>("/api/servers/upgrade", {});
    if (run_id) {
      toast.loading("先升级落后的 agent", { id });
      const run = await waitRun(run_id);
      if (run?.status !== "succeeded") toast.warning("有 agent 没升级成功，继续升级控制面");
    }
    toast.loading("拉取新版控制面", { id });
    const r = await api.post<{ started: boolean }>("/api/upgrade", { then_agents: true });
    if (!r.started) {
      toast.success("已经是最新版本", { id, description: `构建 ${before.build}` });
      return;
    }
    toast.loading("控制面正在重启", { id });
    for (let i = 0; i < 60; i++) {
      await sleep(3000);
      const now = await api.get<{ build: string }>("/api/version").catch(() => null);
      if (now && now.build !== before.build) {
        try {
          sessionStorage.setItem(UPGRADED_KEY, now.build);
        } catch {
          // 存不了就不提示，不影响升级。
        }
        location.reload();
        return;
      }
    }
    toast.error("控制面没有换成新版本", { id, description: "接班容器会恢复旧的控制面" });
  } catch (e) {
    toast.error("升级失败", { id, description: (e as Error).message });
  }
}

/**
 * 回退控制面到上一版或指定镜像标签；可选在停机窗口同步恢复数据库热快照。
 */
export async function rollbackWharf(
  req: CoreRollbackRequest,
  targetBuild?: string | null,
): Promise<boolean> {
  const id = toast.loading("正在准备回退控制面");
  try {
    const before = await api.get<{ build: string }>("/api/version");
    const r = await api.post<CoreRollbackResult>("/api/upgrade/rollback", req);
    if (!r.started) {
      toast.success("控制面已在目标镜像", { id, description: r.image });
      return true;
    }
    toast.loading("控制面正在回退重启", {
      id,
      description: r.snapshot_restored ? `同步恢复热快照 ${r.snapshot_restored}` : r.image,
    });
    let sawDisconnect = false;
    for (let i = 0; i < 60; i++) {
      await sleep(3000);
      const now = await api.get<{ build: string }>("/api/version").catch(() => {
        sawDisconnect = true;
        return null;
      });
      if (
        now &&
        (now.build !== before.build ||
          (sawDisconnect && (!targetBuild || now.build === targetBuild)))
      ) {
        try {
          sessionStorage.setItem(ROLLED_BACK_KEY, now.build);
        } catch {
          // 存不了就不提示，不影响回退。
        }
        location.reload();
        return true;
      }
    }
    toast.error("控制面没有完成回退切换", { id, description: "接班容器会自动保留原控制面" });
    return false;
  } catch (e) {
    toast.error("回退控制面失败", { id, description: (e as Error).message });
    return false;
  }
}

/** 页面加载时调用：刚升级或回退完就提示一次。 */
export function announceUpgrade() {
  let upgraded: string | null = null;
  let rolledBack: string | null = null;
  try {
    upgraded = sessionStorage.getItem(UPGRADED_KEY);
    sessionStorage.removeItem(UPGRADED_KEY);
    rolledBack = sessionStorage.getItem(ROLLED_BACK_KEY);
    sessionStorage.removeItem(ROLLED_BACK_KEY);
  } catch {
    return;
  }
  if (upgraded) toast.success(`已升级到构建 ${upgraded}`, { description: "agent 一分钟后逐台升级" });
  if (rolledBack) toast.success(`控制面已回退到构建 ${rolledBack}`);
}

export interface VersionView {
  version: string;
  build: string;
  /** 比当前新的构建（短提交号），没有就是已经最新。 */
  newer?: string | null;
  checked_at?: number | null;
  check_error?: string | null;
}

/** 马上查一次有没有新构建。 */
export async function checkUpdate(): Promise<VersionView | null> {
  const id = toast.loading("检查更新");
  try {
    const v = await api.post<VersionView>("/api/version/check", {});
    if (v.newer) toast.success(`有新版本 ${v.newer}`, { id, description: "点\u201c升级\u201d换成新版本" });
    else if (v.check_error) toast.error("没查到", { id, description: v.check_error });
    else toast.success("已经是最新版本", { id, description: `构建 ${v.build}` });
    return v;
  } catch (e) {
    toast.error("检查更新失败", { id, description: (e as Error).message });
    return null;
  }
}
