import { useCallback, useEffect, useRef, useState } from "react";
import type { PlanReqBody } from "./lib/planFlowState";
import type { ApiErrorBody, ArmedApplyView, Change, Plan, Run } from "./types";

// 以前页面用 API token 登录，存在 localStorage 里；现在改成账号密码 + HttpOnly cookie，清掉旧的。
try {
  localStorage.removeItem("wharf.token");
} catch {
  // 隐私模式下访问不了 localStorage，本来也没存。
}

/** `GET /api/session`：已登录时有 username；没有管理员账号时 setup_needed。 */
export interface Session {
  totp_required?: boolean;
  username?: string;
  setup_needed: boolean;
  setup_open: boolean;
  /** 控制面公钥，`wharf login --core-key` 用。 */
  core_key?: string;
}

export class ApiError extends Error {
  constructor(
    public body: ApiErrorBody,
    public status: number,
  ) {
    super(body.message);
  }
}

/** 登录失效时通知外层回到登录页。 */
let onUnauthorized: () => void = () => {};
export function setUnauthorizedHandler(fn: () => void) {
  onUnauthorized = fn;
}

function headers(json: boolean): HeadersInit {
  const h: Record<string, string> = {};
  if (json) h["Content-Type"] = "application/json";
  return h;
}

async function request<T>(
  method: string,
  path: string | Request,
  body?: unknown,
  init?: { signal?: AbortSignal; cache?: RequestCache },
): Promise<T> {
  let resp: Response;
  try {
    resp = await fetch(path, {
      method,
      headers: headers(body !== undefined && !(body instanceof Blob)),
      body:
        body === undefined
          ? undefined
          : body instanceof Blob
            ? body
            : JSON.stringify(body),
      signal: init?.signal,
      cache: init?.cache,
    });
  } catch (err) {
    if (init?.signal?.aborted) throw err;
    throw new ApiError(
      { code: "Network", message: "连不上控制面，检查网络或控制面是否在运行" },
      0,
    );
  }
  const text = await resp.text();
  if (!resp.ok) {
    if (resp.status === 401) onUnauthorized();
    let parsed: ApiErrorBody;
    try {
      parsed = JSON.parse(text);
    } catch {
      parsed = { code: "Http", message: `控制面返回 HTTP ${resp.status}` };
    }
    throw new ApiError(parsed, resp.status);
  }
  return (text ? JSON.parse(text) : null) as T;
}

export const api = {
  get: <T>(path: string, init?: { signal?: AbortSignal; cache?: RequestCache }) => request<T>("GET", path, undefined, init),
  post: <T>(path: string, body: unknown, init?: { signal?: AbortSignal }) => request<T>("POST", path, body, init),
  put: <T>(path: string, body: unknown) => request<T>("PUT", path, body),
  /** 请求体是文件原样内容。 */
  upload: <T>(path: string, file: Blob) => request<T>("PUT", path, file),
  del: <T>(path: string) => request<T>("DELETE", path),
  plan: (changes: Change[], note?: string) =>
    request<Plan>("POST", "/api/plan", note ? { changes, note } : { changes }),
  planReq: (body: PlanReqBody) => request<Plan>("POST", "/api/plan", body),
  apply: (plan_id: string, confirm: string[]) =>
    request<{ run_id: string }>("POST", "/api/apply", { plan_id, confirm }),
  applyReq: (body: {
    plan_id: string;
    confirm?: string[];
    confirm_within_secs?: number;
    wait_lock_secs?: number;
  }) => request<{ run_id: string }>("POST", "/api/apply", body),
  run: (id: string) => request<Run>("GET", `/api/runs/${id}`),
  runLogs: (id: string, all = true) =>
    request<unknown>("GET", `/api/runs/${id}/logs?all=${all}`),
  retryRun: (id: string) =>
    request<{ run_id: string }>("POST", `/api/runs/${id}/retry`, {}),
  cancelRun: (id: string) =>
    request<unknown>("POST", `/api/runs/${id}/cancel`, {}),
  runTask: (name: string, confirmedWrite = false) => {
    const path = `/api/tasks/${encodeURIComponent(name)}/run`;
    const target = new Request(confirmedWrite ? path : path + "?read_only=true", {
      cache: "no-store", redirect: "error",
    });
    return request<{ status: string }>("POST", target, {}, { signal: AbortSignal.timeout(30000) });
  },
  armed: () => request<ArmedApplyView | null>("GET", "/api/apply/armed"),
  confirmArmed: (run_id?: string) =>
    request<unknown>("POST", "/api/apply/confirm", run_id ? { run_id } : {}),
  rollbackArmed: (run_id?: string, reason?: string) =>
    request<unknown>("POST", "/api/apply/rollback", { run_id, reason }),
};

/**
 * 读取分块的日志流，每收到一行调用一次 onLine。返回的函数用于停止。
 * 连接断开后 3 秒自动重连（控制面那边的跟随有最长时长）。
 */
export function followLogs(
  path: string,
  onLine: (line: string) => void,
  onState: (live: boolean) => void,
  initialTail = 200,
) {
  let stopped = false;
  let controller: AbortController | null = null;
  let tail = initialTail;

  const connect = async () => {
    controller = new AbortController();
    try {
      const resp = await fetch(`${path}?tail=${tail}`, {
        headers: headers(false),
        signal: controller.signal,
      });
      if (resp.status === 401) {
        stopped = true;
        onState(false);
        onUnauthorized();
        return;
      }
      if (resp.status === 403 || resp.status === 404) {
        stopped = true;
        onState(false);
        return;
      }
      if (!resp.ok || !resp.body) throw new Error(`HTTP ${resp.status}`);
      onState(true);
      // 重连时不再重复拉历史。
      tail = 0;
      const reader = resp.body.pipeThrough(new TextDecoderStream()).getReader();
      let buf = "";
      for (;;) {
        const { value, done } = await reader.read();
        if (done) break;
        buf += value;
        const lines = buf.split("\n");
        buf = lines.pop() ?? "";
        lines.forEach(onLine);
      }
    } catch {
      // 断开或被停止，下面统一处理。
    }
    onState(false);
    if (!stopped) setTimeout(connect, 3000);
  };
  connect();
  return () => {
    stopped = true;
    controller?.abort();
  };
}

/** 每个接口最近一次的结果：再次打开页面时先显示它，后台再刷新。 */
const pollCache = new Map<string, unknown>();
const pollInflight = new Map<string, Promise<unknown>>();
const pollSeq = new Map<string, number>();

/** 退出登录时清掉，别把上一次的数据留给下一个会话。 */
export const clearPollCache = () => {
  pollCache.clear();
  pollInflight.clear();
  pollSeq.clear();
};

/** 定时拉取一个接口。返回数据、加载态、错误和手动刷新。 */
export function usePoll<T>(path: string | null, intervalMs: number | null = 5000) {
  const [data, setData] = useState<T | null>(() => (path ? ((pollCache.get(path) as T) ?? null) : null));
  const [error, setError] = useState<ApiError | null>(null);
  const pathRef = useRef(path);
  pathRef.current = path;

  const fetchOnce = useCallback(async (dedupe: boolean) => {
    const p = pathRef.current;
    if (!p) return;
    let seq = pollSeq.get(p) ?? 0;
    try {
      let req = dedupe ? (pollInflight.get(p) as Promise<T> | undefined) : undefined;
      if (!req) {
        seq = (pollSeq.get(p) ?? 0) + 1;
        pollSeq.set(p, seq);
        const created = api.get<T>(p).finally(() => {
          if (pollInflight.get(p) === created) pollInflight.delete(p);
        });
        pollInflight.set(p, created);
        req = created;
      }
      const v = await req;
      if (seq < (pollSeq.get(p) ?? 0)) return;
      pollCache.set(p, v);
      if (pathRef.current === p) {
        setData(v);
        setError(null);
      }
    } catch (e) {
      if (seq < (pollSeq.get(p) ?? 0)) return;
      if (pathRef.current === p) setError(e as ApiError);
    }
  }, []);

  const refresh = useCallback(() => fetchOnce(false), [fetchOnce]);

  useEffect(() => {
    setData(path ? ((pollCache.get(path) as T) ?? null) : null);
    setError(null);
    void fetchOnce(true);
    if (!path) return;
    const t = intervalMs === null ? undefined : setInterval(() => void fetchOnce(true), intervalMs);
    const onFocus = () => void fetchOnce(true);
    window.addEventListener("focus", onFocus);
    return () => {
      clearInterval(t);
      window.removeEventListener("focus", onFocus);
    };
  }, [path, intervalMs, fetchOnce]);

  const loading = Boolean(path) && data === null && error === null;
  return { data, loading, error, refresh };
}
