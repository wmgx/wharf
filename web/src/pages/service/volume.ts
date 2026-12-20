import { api } from "@/api";

const limit = 1 << 20;
const encoder = new TextEncoder();
const utf8 = new TextDecoder("utf-8", { fatal: true, ignoreBOM: true });
const magic = "WHARFDATA1";
const endpoint = (service: string) => `/api/services/${encodeURIComponent(service)}/data`;

interface Entry {
  path: string;
  size: number;
  dir: boolean;
  mtime_ms: number;
  sha256?: string;
}

interface Manifest {
  entries: Entry[];
  truncated: boolean;
  skipped_special: string[];
}

interface TextFile {
  path: string;
  content: string;
}

export const isTextLike = (name: string) =>
  /\.(txt|log|conf|cfg|ini|toml|ya?ml|json|hujson|env|sh|bash|py|js|ts|tsx|jsx|css|html|xml|md|sql|csv|properties|hcl|lua|rules)$/i.test(name)
  || !name.includes(".");

export async function manifest(service: string, signal: AbortSignal, subpath = "", hash = false) {
  return api.post<Manifest>(`${endpoint(service)}/manifest`, {
    subpath, hash_max_bytes: hash ? 32 << 20 : 0,
  }, { signal });
}

async function digest(bytes: Uint8Array) {
  if (!crypto.subtle) throw new Error("校验数据卷需要 HTTPS 或 localhost");
  return new Uint8Array(await crypto.subtle.digest("SHA-256", bytes));
}

// 和 CLI 共用 WHARFDATA1 帧，浏览器导入导出只包含文本，不产生删除帧。
export async function pullVolume(service: string, signal: AbortSignal) {
  const { entries, truncated, skipped_special } = await manifest(service, signal);
  if (truncated) throw new Error("目录清单不完整，已停止拉取");
  const regular = entries.filter((e) => !e.dir);
  const files = regular.filter((e) => isTextLike(e.path.split("/").pop()!));
  if (!files.length) throw new Error("没有可拉取的文本文件");
  if (files.length > 10000 || files.reduce((n, e) => n + e.size + encoder.encode(e.path).length, 0) > limit) {
    throw new Error("文本数据卷超过 1 MiB 或 10000 个文件");
  }
  const result = await readTextFiles(service, files, signal);
  if (!result.length) throw new Error("没有可拉取的 UTF-8 文本文件");
  const blob = new Blob([JSON.stringify(result, null, 2)], { type: "application/json" });
  if (blob.size > limit) throw new Error("文本数据卷 JSON 超过 1 MiB");
  signal.throwIfAborted();
  const link = document.createElement("a");
  link.href = URL.createObjectURL(blob);
  link.download = `${service}-数据卷.json`;
  link.click();
  setTimeout(() => URL.revokeObjectURL(link.href), 1000);
  return { count: result.length, skipped: regular.length - result.length + skipped_special.length };
}

async function readTextFiles(service: string, files: Entry[], signal: AbortSignal) {
  const res = await fetch(`${endpoint(service)}/pull`, {
    method: "POST", signal, headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ paths: files.map((f) => f.path), max_bytes: limit, timeout_secs: 120 }),
  });
  if (!res.ok) throw new Error((await res.json().catch(() => null))?.message ?? `拉取失败，HTTP ${res.status}`);
  const data = new Uint8Array(await res.arrayBuffer());
  const view = new DataView(data.buffer);
  let pos = 0;
  function read(length: number) {
    const start = pos;
    pos += length;
    if (pos > data.length) throw new Error("数据卷传输不完整");
    return data.subarray(start, pos);
  }
  if (utf8.decode(read(magic.length)) !== magic) throw new Error("数据卷格式不正确");
  const result: TextFile[] = [];
  for (const file of files) {
    signal.throwIfAborted();
    if (read(1)[0] !== 1) throw new Error("数据卷文件不完整");
    const length = view.getUint32(read(4).byteOffset);
    const path = utf8.decode(read(length));
    const size = Number(view.getBigUint64(read(8).byteOffset));
    read(4); // 文件权限由目标机保留
    if (path !== file.path || size !== file.size) throw new Error("拉取期间文件已变化");
    const content = read(size);
    const hash = read(32);
    if (!(await digest(content)).every((b, i) => b === hash[i])) throw new Error(`校验失败 /${path}`);
    if (content.includes(0)) continue;
    try {
      result.push({ path: `/${path}`, content: utf8.decode(content) });
    } catch {
      // 无扩展名的二进制文件也不导出。
    }
  }
  if (read(1)[0] !== 0 || pos !== data.length) throw new Error("数据卷结束帧不正确");
  return result;
}

export async function readVolume(file: File): Promise<TextFile[]> {
  if (file.size > limit) throw new Error("数据卷 JSON 最大为 1 MiB");
  let items;
  try {
    items = JSON.parse(utf8.decode(await file.arrayBuffer()));
  } catch {
    throw new Error("数据卷 JSON 格式不正确");
  }
  if (!Array.isArray(items) || !items.length || items.length > 10000) throw new Error("数据卷须包含 1 到 10000 个文件");
  const seen = new Set<string>();
  return items.map((item) => {
    const { path, content } = item ?? {};
    if (typeof path !== "string" || !path.startsWith("/") || typeof content !== "string"
      || /[\0\uD800-\uDFFF]/u.test(content) || /[\0\uD800-\uDFFF]/u.test(path)) {
      throw new Error("数据卷须包含有效的路径和文本");
    }
    const rel = path.slice(1);
    const parts = rel.split("/");
    if (encoder.encode(rel).length > 4096 || parts.length > 32 || parts.some((p) =>
      !p || p === "." || p === ".." || p.startsWith(".wharf-") || p.endsWith(".wharf-upload") || encoder.encode(p).length > 255
    ) || seen.has(rel)) throw new Error(`路径无效或重复 ${path}`);
    seen.add(rel);
    return { path: rel, content };
  });
}

export async function previewVolume(service: string, files: TextFile[], signal: AbortSignal) {
  const { entries, truncated, skipped_special } = await manifest(service, signal, "", true);
  if (truncated) throw new Error("目录清单不完整，已停止推送");
  const remote = new Map(entries.map((e) => [e.path, e]));
  const special = new Set(skipped_special);
  const paths = new Set(files.map((f) => f.path));
  return files.map(({ path, content }) => {
    const prev = remote.get(path);
    if (!isTextLike(path.split("/").pop()!)) throw new Error(`不支持的文本文件类型 /${path}`);
    if (prev?.dir || special.has(path)) throw new Error(`不能覆盖目录或特殊文件 /${path}`);
    for (let i = path.indexOf("/"); i !== -1; i = path.indexOf("/", i + 1)) {
      const parent = path.slice(0, i);
      if (paths.has(parent) || special.has(parent) || remote.get(parent)?.dir === false) {
        throw new Error(`父路径不是目录 /${parent}`);
      }
    }
    return { path, content, prev };
  });
}

export type VolumePlan = Awaited<ReturnType<typeof previewVolume>>;

export async function pushVolume(service: string, plan: VolumePlan, signal: AbortSignal) {
  const parts: BlobPart[] = [magic];
  const expected = new Map<string, { size: number; hash: string; content: string }>();
  for (const file of plan) {
    signal.throwIfAborted();
    const path = encoder.encode(file.path);
    const content = encoder.encode(file.content);
    const header = new DataView(new ArrayBuffer(17 + path.length));
    header.setUint8(0, 1);
    header.setUint32(1, path.length);
    new Uint8Array(header.buffer, 5, path.length).set(path);
    header.setBigUint64(5 + path.length, BigInt(content.length));
    header.setUint32(13 + path.length, 0o600);
    const sum = await digest(content);
    const hash = Array.from(sum, (b) => b.toString(16).padStart(2, "0")).join("");
    expected.set(file.path, { size: content.length, hash, content: file.content });
    parts.push(header, content, sum);
  }
  parts.push(new Uint8Array([0]));
  const fresh = await previewVolume(service, plan, signal);
  if (fresh.some(({ prev }, i) => {
    const before = plan[i].prev;
    return prev?.mtime_ms !== before?.mtime_ms || prev?.size !== before?.size || prev?.sha256 !== before?.sha256;
  })) {
    throw new Error("目标文件已变化，请重新选择数据卷");
  }
  const res = await api.post<{ files: number; deleted: number }>(
    `${endpoint(service)}/push?max_bytes=${limit}&timeout_secs=120`,
    new Blob(parts, { type: "application/octet-stream" }), { signal },
  );
  if (res.files !== plan.length || res.deleted !== 0) throw new Error("写入结果与清单不符，请刷新核对");
  const final = await manifest(service, signal, "", true);
  const unchecked: Entry[] = [];
  for (const entry of final.entries) {
    const file = expected.get(entry.path);
    if (!file || entry.dir || entry.size !== file.size) continue;
    if (!entry.sha256) unchecked.push(entry);
    else if (entry.sha256 === file.hash) expected.delete(entry.path);
  }
  // 大目录可能用完清单的散列额度，只回读本次未验证的文件。
  if (unchecked.length) {
    for (const file of await readTextFiles(service, unchecked, signal)) {
      const path = file.path.slice(1);
      if (file.content === expected.get(path)?.content) expected.delete(path);
    }
  }
  if (expected.size) throw new Error("写入后复查未通过 /" + expected.keys().next().value);
}
