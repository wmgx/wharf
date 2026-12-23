import type { CoreRollbackRequest } from "@/types";

export interface CoreRollbackFormState {
  toTag: string;
  restoreDb: boolean;
  snapshotId: string;
}

/** 生成控制面回退预览的查询路径（只读 GET /api/upgrade/rollback）。 */
export function buildCoreRollbackPreviewPath(state: CoreRollbackFormState): string {
  const params = new URLSearchParams();
  const tag = state.toTag.trim();
  if (tag) params.set("to_tag", tag);
  if (state.restoreDb) {
    params.set("restore_db", "true");
    const snap = state.snapshotId.trim();
    if (snap) params.set("snapshot_id", snap);
  }
  const qs = params.toString();
  return qs ? `/api/upgrade/rollback?${qs}` : "/api/upgrade/rollback";
}

/** 生成控制面回退执行请求体（POST /api/upgrade/rollback）。 */
export function buildCoreRollbackRequest(
  state: CoreRollbackFormState,
  fallbackSnapshotId?: string | null,
): CoreRollbackRequest {
  const tag = state.toTag.trim();
  const snap = state.snapshotId.trim() || fallbackSnapshotId?.trim() || "";
  return {
    ...(tag ? { to_tag: tag } : {}),
    ...(state.restoreDb ? { restore_db: true, ...(snap ? { snapshot_id: snap } : {}) } : {}),
  };
}
