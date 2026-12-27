import type { ActionArg, ActionCatalog, ActionInfo, ActionListItem, ActionSummary, ApiErrorBody, Effect } from "../types";

export function canAutoRunAction(action: ActionSummary, stopped: boolean) {
  return !stopped && action.effect === "read" && action.response === "json"
    && !action.needs_input && !action.has_file_arg;
}

export function searchActions(list: ActionListItem[]) {
  return list.flatMap(({ name: service, set, items }) =>
    (items ?? []).map((action) => ({
      service, action,
      value: `动作 ${service} ${action.name} ${action.about} ${set} ${actionEffectLabel(action.effect).text}`,
    }))
  ).sort((a, b) =>
    a.action.effect.localeCompare(b.action.effect)
    || Number(a.action.needs_input) - Number(b.action.needs_input)
    || a.service.localeCompare(b.service)
    || a.action.name.localeCompare(b.action.name)
  );
}

export interface ActionArgRow {
  name: string;
  required: boolean;
  position: number | null;
  about: string;
}

export interface ActionDisplayRow {
  name: string;
  about: string;
  effect: Effect;
  args: ActionArgRow[];
}

export function hasBoundActions(spec: { actions?: { set?: string } | null } | null | undefined): boolean {
  return Boolean(spec?.actions?.set);
}

export function actionEffectLabel(effect: Effect): { text: string; tone: "neutral" | "info" } {
  return effect === "write"
    ? { text: "修改", tone: "info" }
    : { text: "查询", tone: "neutral" };
}

export function sortedActionArgs(args: Record<string, ActionArg> | null | undefined): ActionArgRow[] {
  return Object.entries(args ?? {})
    .map(([name, arg]) => ({
      name,
      required: Boolean(arg.required),
      position: arg.position ?? null,
      about: arg.about ?? "",
    }))
    .sort((a, b) => {
      const posA = a.position ?? Number.MAX_SAFE_INTEGER;
      const posB = b.position ?? Number.MAX_SAFE_INTEGER;
      if (posA !== posB) return posA - posB;
      if (a.required !== b.required) return a.required ? -1 : 1;
      return a.name.localeCompare(b.name);
    });
}

export function catalogActions(catalog: ActionCatalog | null | undefined): ActionDisplayRow[] {
  return Object.entries(catalog?.actions ?? {}).map(([name, info]) => ({
    name,
    about: info.about ?? "",
    effect: info.effect,
    args: sortedActionArgs(info.args),
  }));
}

export function actionLabel(info: ActionInfo) {
  if (info.response === "file") return "下载";
  return Object.values(info.args).some((arg) => arg.type === "file") ? "上传" : "运行";
}

export function sensitiveArg(name: string) {
  return /pass|secret|token|key|cookie|auth|credential|pin/i.test(name);
}

export function isSensitiveResultField(name: string, value: string) {
  return /pass|secret|token|key|auth|cookie|uuid|sub_?id|link|uri|url|credential/i.test(name)
    || /(?:vless|vmess|trojan|ssr?|hysteria2?|hy2|tuic|wg|wireguard|socks5?):\/\/|\S@|-----BEGIN [^-]*PRIVATE KEY-----/i.test(value)
    || /^https?:\/\/[^\s]+(?:\/d\/|[?&](?:sig|key|token|auth|access_token)=)/i.test(value)
    || /(?:^|\s)[\w-]{10,}\.[\w-]{10,}\.[\w-]{10,}(?:$|\s)/.test(value);
}

export type ActionFields = Record<string, string[]>;
type Args = Record<string, string | string[]>;

export function initialActionFields(info: ActionInfo): ActionFields {
  return Object.fromEntries(Object.entries(info.args).map(([name, arg]) => {
    const value = arg.default;
    return [name, Array.isArray(value) ? value.map(String) : [String(value ?? "")]];
  }));
}

export function prepareAction(info: ActionInfo, fields: ActionFields, file?: File) {
  const args: Args = Object.create(null);
  const errors: Record<string, string> = Object.create(null);
  let fileKey = "";
  for (const [name, arg] of Object.entries(info.args)) {
    if (arg.type === "file") {
      fileKey = name;
      if (arg.required && !file) errors[name] = "请选择文件";
      if (file && file.size > 1073741824) errors[name] = "文件不能超过 1 GiB";
      if (file && (!file.name || /[/\\\0]|^\.{1,2}$/.test(file.name))) errors[name] = "上传文件名不合法";
      continue;
    }
    const values = fields[name].filter((s) => s.trim().length > 0);
    if (!values.length) {
      if (arg.required || arg.to == null) errors[name] = "请填写必填参数";
      continue;
    }
    if (arg.to == null && values.some((s) => /[/\\]|^\.{1,2}$/.test(s))) {
      errors[name] = "路径参数不合法";
    } else if (arg.type === "int" && values.some((s) => !/^-?\d+$/.test(s) || !Number.isSafeInteger(Number(s)))) {
      errors[name] = "须为安全范围内的整数";
    }
    args[name] = arg.repeat ? values : values[0];
  }
  const header = file ? encodeURIComponent(JSON.stringify({ filename: file.name, args })) : "";
  if (header.length > 8192 && !errors[fileKey]) errors[fileKey] = "上传参数超过 8 KiB";
  return { args, errors, header };
}

export function safeActionError(body: ApiErrorBody): ApiErrorBody {
  const cli = /\bwharf\b|WHARF_|\bCLI\b/i;
  return {
    code: body.code,
    message: cli.test(body.message) ? "动作请求未完成" : body.message,
    hint: body.hint && !cli.test(body.hint) ? body.hint : undefined,
  };
}

export interface ActionResult {
  result: unknown;
  warning?: string;
}

export interface SavedFile {
  filename: string;
  size: number;
  objectUrl?: string;
}

export class ActionError extends Error {
  uncertain: boolean;
  hint?: string;

  constructor(message: string, uncertain = false, hint?: string) {
    super(message);
    this.uncertain = uncertain;
    this.hint = hint;
  }
}

export class ActionChanged extends ActionError {}

async function actionJson(response: Response): Promise<ActionResult> {
  let body;
  try {
    body = await response.json();
  } catch {
    throw new ActionError("返回内容不是合法 JSON", true);
  }
  if (!response.ok) {
    if (typeof body?.message !== "string" || typeof body.code !== "string") {
      throw new ActionError(`请求异常（HTTP ${response.status}）`, true);
    }
    const { message, hint } = safeActionError(body);
    if (body.details?.action_changed === true) throw new ActionChanged(message);
    const unknown = response.status === 504 || body.code === "Timeout" || body.details?.uncertain === true;
    throw new ActionError(message, unknown, hint);
  }
  if (!body || typeof body !== "object" || !("result" in body)) {
    throw new ActionError("动作返回格式不正确", true);
  }
  return { result: body.result, warning: typeof body.warning === "string" ? body.warning : undefined };
}

type Progress = (loaded: number, total?: number, uploading?: boolean) => void;

function uploadAction(url: string, file: File, header: string, signal: AbortSignal, progress: Progress) {
  return new Promise<ActionResult>((resolve, reject) => {
    const xhr = new XMLHttpRequest();
    const abort = () => xhr.abort();
    xhr.open("POST", `${url}/upload`);
    xhr.timeout = 0;
    xhr.setRequestHeader("Cache-Control", "no-store");
    xhr.setRequestHeader("X-Wharf-Action-Args", header);
    xhr.upload.onprogress = (event) => progress(event.loaded, file.size, true);
    xhr.upload.onload = () => progress(file.size, file.size, true);
    xhr.onerror = xhr.ontimeout = () => reject(new ActionError("上传连接中断", true));
    xhr.onabort = () => reject(signal.reason);
    xhr.onloadend = () => signal.removeEventListener("abort", abort);
    xhr.onload = () => {
      if (xhr.status === 0) return reject(new ActionError("上传连接中断", true));
      resolve(actionJson(new Response(xhr.responseText || null, { status: xhr.status })));
    };
    signal.throwIfAborted();
    signal.addEventListener("abort", abort, { once: true });
    xhr.send(file);
  });
}

export async function invokeAction(
  service: string, action: string, info: ActionInfo, args: Args, file: File | undefined, header: string,
  signal: AbortSignal, onProgress: Progress, autoRun = false,
): Promise<ActionResult | SavedFile> {
  const url = `/api/services/${encodeURIComponent(service)}/actions/${encodeURIComponent(action)}`;
  // 上传后若直接返回文件，仍需以流读取响应，不能把文件当成文本缓冲。
  if (file && info.response !== "file") return uploadAction(url, file, header, signal, onProgress);
  const response = await fetch(file ? `${url}/upload` : url, {
    method: "POST", cache: "no-store", redirect: "error", signal,
    headers: file ? { "X-Wharf-Action-Args": header } : { "Content-Type": "application/json" },
    body: file ?? JSON.stringify({ args, auto_run: autoRun || undefined }),
  });
  if (!response.ok) return actionJson(response);
  if (info.response === "file") {
    if (response.headers.get("Content-Type") !== "application/octet-stream") {
      throw new ActionError("动作返回类型已变化", true);
    }
    return downloadAction(response, `${service}-${action}.bin`, signal, onProgress);
  }
  return actionJson(response);
}

function downloadName(disposition: string, fallback: string) {
  const extended = disposition.match(/(?:^|;)\s*filename\*=UTF-8'[^']*'([^;]+)/i);
  const plain = disposition.match(/(?:^|;)\s*filename=(?:"([^"]*)"|([^;]*))/i);
  let name = plain?.[1] ?? plain?.[2] ?? "";
  if (extended) {
    try { name = decodeURIComponent(extended[1]); } catch { /* 保留普通文件名 */ }
  }
  name = name.replace(/[/\\\x00-\x1f]|\.{2,}/g, "_").trim();
  return name && name !== "." ? name : fallback;
}

async function downloadAction(response: Response, fallback: string, signal: AbortSignal, onProgress: Progress): Promise<SavedFile> {
  const filename = downloadName(response.headers.get("Content-Disposition") ?? "", fallback);
  const total = response.headers.has("Content-Length") ? Number(response.headers.get("Content-Length")) : undefined;
  const picker = (window as Window & {
    showSaveFilePicker?: (options: { suggestedName: string }) => Promise<FileSystemFileHandle>;
  }).showSaveFilePicker;
  if (!response.body) throw new ActionError("下载中断", true);
  const reader = response.body.getReader();
  const chunks: Uint8Array[] = [];
  let output: FileSystemWritableFileStream | undefined;
  let size = 0;
  try {
    if (picker && total && total > 32 * 1024 ** 2) {
      let handle: FileSystemFileHandle | undefined;
      try {
        handle = await picker.call(window, { suggestedName: filename });
      } catch (err) {
        // 等待应答时点击授权可能过期，沿用本次响应和下方的内存上限。
        if (!(err instanceof DOMException && err.name === "SecurityError")) throw err;
      }
      signal.throwIfAborted();
      if (handle) output = await handle.createWritable();
    }
    if (!output && total && total > 256 * 1024 ** 2) {
      throw new ActionError("文件超过 256 MiB，浏览器无法流式保存");
    }
    onProgress(0, total);
    while (true) {
      const { done, value } = await reader.read();
      signal.throwIfAborted();
      if (done) break;
      size += value.byteLength;
      if (output) await output.write(value);
      else {
        if (size > 256 * 1024 ** 2) throw new ActionError("文件超过 256 MiB，浏览器无法流式保存");
        chunks.push(value);
      }
      onProgress(size, total);
    }
    if (total != null && total !== size) throw new ActionError("下载文件大小不符", true);
    if (output) {
      await output.close();
      return { filename, size };
    }
    const objectUrl = URL.createObjectURL(new Blob(chunks));
    const link = document.createElement("a");
    link.href = objectUrl;
    link.download = filename;
    link.click();
    return { filename, size, objectUrl };
  } catch (err) {
    await reader.cancel().catch(() => {});
    await output?.abort().catch(() => {});
    if (err instanceof ActionError || (err instanceof DOMException && err.name === "AbortError")) throw err;
    throw new ActionError("下载中断或文件无法保存", true);
  }
}
