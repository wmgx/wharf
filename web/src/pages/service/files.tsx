import {
  FileTextIcon,
  FolderIcon,
  FolderPlusIcon,
  RefreshCwIcon,
  SearchIcon,
  UploadIcon,
  XIcon,
} from "lucide-react";
import { useCallback, useEffect, useRef, useState } from "react";
import { toast } from "sonner";
import { api } from "@/api";
import { EmptyState } from "@/components/EmptyState";
import { FilePreviewDialog, type PreviewFile } from "@/components/FilePreviewDialog";
import { bytes } from "@/components/metrics";
import { ConfirmDialog, Panel } from "@/components/kit";
import { Button } from "@/components/ui/button";
import {
  Dialog,
  DialogContent,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from "@/components/ui/dialog";
import { Input } from "@/components/ui/input";
import { Skeleton } from "@/components/ui/skeleton";
import type { FileEntry, FileGrepResult, FilesListView, FileTailResult } from "@/types";

const MAX_UPLOAD = 100 << 20;

const joinPath = (dir: string, name: string) =>
  dir ? `${dir}/${name}` : name;

const isTextLike = (name: string) =>
  /\.(txt|log|conf|cfg|ini|toml|ya?ml|json|hujson|env|sh|bash|py|js|ts|tsx|jsx|css|html|xml|md|sql|csv)$/i.test(
    name,
  ) || !name.includes(".");

function filesEndpoint(service: string, action?: string, query?: string) {
  const base = `/api/services/${encodeURIComponent(service)}/files`;
  const path = action ? [base, action].join("/") : base;
  return query ? `${path}?${query}` : path;
}

export function Files({ name }: { name: string }) {
  const [dir, setDir] = useState("");
  const [data, setData] = useState<FileEntry[] | null>(null);
  const [error, setError] = useState("");
  const [loading, setLoading] = useState(true);
  const [busy, setBusy] = useState(false);

  const [preview, setPreview] = useState<PreviewFile | null>(null);
  const [previewLoading, setPreviewLoading] = useState(false);
  const [previewErr, setPreviewErr] = useState("");
  const triggerRef = useRef<HTMLElement | null>(null);

  const [mkdirOpen, setMkdirOpen] = useState(false);
  const [mkdirName, setMkdirName] = useState("");
  const [mvTarget, setMvTarget] = useState<{ from: string; to: string } | null>(
    null,
  );
  const [delPath, setDelPath] = useState<string | null>(null);
  const [grepInput, setGrepInput] = useState("");
  const [grepRes, setGrepRes] = useState<FileGrepResult | null>(null);
  const [grepBusy, setGrepBusy] = useState(false);
  const uploadInput = useRef<HTMLInputElement>(null);

  const runGrep = async () => {
    const q = grepInput.trim();
    if (!q) {
      setGrepRes(null);
      return;
    }
    setGrepBusy(true);
    try {
      const res = await api.get<FileGrepResult>(
        filesEndpoint(
          name,
          "grep",
          `pattern=${encodeURIComponent(q)}&path=${encodeURIComponent(dir)}&limit=100`,
        ),
      );
      setGrepRes(res);
    } catch (e) {
      toast.error("内容搜索失败", { description: (e as Error).message });
    } finally {
      setGrepBusy(false);
    }
  };

  const openGrepPath = async (filePath: string, triggerEl: HTMLElement) => {
    const clean = filePath.replace(/^\/+/, "");
    const seg = clean.split("/").pop() || clean;
    triggerRef.current = triggerEl;
    const baseFile: PreviewFile = {
      path: clean,
      name: seg,
      kind: isTextLike(seg) ? "text" : "binary",
      sizeLabel: "",
    };
    setPreview(baseFile);
    setPreviewErr("");
    if (baseFile.kind !== "text") return;
    setPreviewLoading(true);
    try {
      const content = await loadFullText(clean);
      setPreview({ ...baseFile, content });
    } catch (e) {
      setPreviewErr((e as Error).message);
    } finally {
      setPreviewLoading(false);
    }
  };

  const load = useCallback(async () => {
    setLoading(true);
    setError("");
    try {
      const q = dir ? `path=${encodeURIComponent(dir)}` : "";
      const res = await api.get<FileEntry[] | FilesListView>(filesEndpoint(name, undefined, q));
      setData(Array.isArray(res) ? res : Array.isArray(res?.entries) ? res.entries : []);
    } catch (e) {
      setError((e as Error).message);
    } finally {
      setLoading(false);
    }
  }, [name, dir]);

  useEffect(() => {
    void load();
  }, [load]);

  const loadFullText = async (filePath: string) => {
    const res = await fetch(
      filesEndpoint(name, "download", `path=${encodeURIComponent(filePath)}`),
      { credentials: "same-origin" },
    );
    if (!res.ok) throw new Error(`读取失败：HTTP ${res.status}`);
    const buf = await res.arrayBuffer();
    if (buf.byteLength > 2 << 20) {
      throw new Error("文件超过 2 MiB，请直接下载查看或切换到「末尾」模式");
    }
    return new TextDecoder("utf-8", { fatal: false }).decode(buf);
  };

  const loadTailText = async (filePath: string, lines: number) => {
    const res = await api.get<FileTailResult>(
      filesEndpoint(
        name,
        "tail",
        `path=${encodeURIComponent(filePath)}&lines=${lines}`,
      ),
    );
    return res.content;
  };

  const openFile = async (entry: FileEntry, triggerEl: HTMLElement) => {
    triggerRef.current = triggerEl;
    const rel = joinPath(dir, entry.name);
    if (entry.dir) {
      setDir(rel);
      return;
    }
    const baseFile: PreviewFile = {
      path: rel,
      name: entry.name,
      kind: isTextLike(entry.name) ? "text" : "binary",
      sizeLabel: bytes(entry.size),
      updatedAt: entry.modified
        ? new Date(entry.modified).toLocaleString("zh-CN")
        : undefined,
    };
    setPreview(baseFile);
    setPreviewErr("");
    if (baseFile.kind !== "text") return;
    setPreviewLoading(true);
    try {
      const content =
        entry.size > 512 * 1024
          ? await loadTailText(rel, 200)
          : await loadFullText(rel);
      setPreview({ ...baseFile, content });
    } catch (e) {
      setPreviewErr((e as Error).message);
    } finally {
      setPreviewLoading(false);
    }
  };

  const handleTailSwitch = async (mode: "full" | "tail", lines: number) => {
    if (!preview) return;
    setPreviewLoading(true);
    setPreviewErr("");
    try {
      const content =
        mode === "tail"
          ? await loadTailText(preview.path, lines)
          : await loadFullText(preview.path);
      setPreview((prev) => (prev ? { ...prev, content } : prev));
    } catch (e) {
      setPreviewErr((e as Error).message);
    } finally {
      setPreviewLoading(false);
    }
  };

  const downloadFile = (filePath: string) => {
    window.open(
      filesEndpoint(name, "download", `path=${encodeURIComponent(filePath)}`),
      "_blank",
    );
  };

  const upload = async (file: File) => {
    if (file.size > MAX_UPLOAD) {
      toast.error("文件超过 100 MiB，请走备份恢复或宿主机操作");
      return;
    }
    setBusy(true);
    try {
      await api.upload(
        filesEndpoint(
          name,
          undefined,
          `path=${encodeURIComponent(joinPath(dir, file.name))}`,
        ),
        file,
      );
      toast.success(`已上传 ${file.name}`);
      await load();
    } catch (e) {
      toast.error((e as Error).message);
    } finally {
      setBusy(false);
    }
  };

  const createDir = async () => {
    const clean = mkdirName.trim();
    if (!clean) return;
    setBusy(true);
    try {
      await api.post(filesEndpoint(name, "mkdir"), {
        path: joinPath(dir, clean),
      });
      setMkdirOpen(false);
      setMkdirName("");
      await load();
    } catch (e) {
      toast.error((e as Error).message);
    } finally {
      setBusy(false);
    }
  };

  const renameOrMove = async () => {
    if (!mvTarget || !mvTarget.to.trim()) return;
    setBusy(true);
    try {
      await api.post(filesEndpoint(name, "mv"), {
        from: mvTarget.from,
        to: mvTarget.to.trim(),
      });
      setMvTarget(null);
      setPreview(null);
      toast.success("已移动");
      await load();
    } catch (e) {
      toast.error((e as Error).message);
    } finally {
      setBusy(false);
    }
  };

  const removeFile = async () => {
    if (!delPath) return;
    setBusy(true);
    try {
      await api.del(
        filesEndpoint(
          name,
          undefined,
          `path=${encodeURIComponent(delPath)}&recursive=true`,
        ),
      );
      setDelPath(null);
      setPreview(null);
      toast.success("已删除");
      await load();
    } catch (e) {
      toast.error((e as Error).message);
    } finally {
      setBusy(false);
    }
  };

  const parts = dir ? dir.split("/").filter(Boolean) : [];
  const entries = (data ?? []).slice().sort((a, b) => {
    if (a.dir !== b.dir) return a.dir ? -1 : 1;
    return a.name.localeCompare(b.name);
  });

  return (
    <div className="space-y-3">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div className="flex flex-wrap items-center gap-1 text-body font-mono">
          <button
            type="button"
            className="rounded px-1.5 py-0.5 hover:bg-muted text-primary cursor-pointer"
            onClick={() => setDir("")}
          >
            /srv/{name}
          </button>
          {parts.map((p, idx) => {
            const subPath = parts.slice(0, idx + 1).join("/");
            return (
              <span key={subPath} className="flex items-center gap-1">
                <span className="text-muted-foreground">/</span>
                <button
                  type="button"
                  className="rounded px-1.5 py-0.5 hover:bg-muted text-primary cursor-pointer"
                  onClick={() => setDir(subPath)}
                >
                  {p}
                </button>
              </span>
            );
          })}
        </div>

        <div className="flex flex-wrap items-center gap-2">
          <form
            className="flex items-center gap-1"
            onSubmit={(e) => {
              e.preventDefault();
              void runGrep();
            }}
          >
            <div className="relative">
              <SearchIcon className="size-3.5 text-muted-foreground absolute left-2.5 top-1/2 -translate-y-1/2 pointer-events-none" />
              <Input
                aria-label="搜索文件内容"
                placeholder="搜索文件内容"
                className="h-8 w-44 pl-8 text-xs"
                value={grepInput}
                onChange={(e) => setGrepInput(e.target.value)}
              />
            </div>
            <Button type="submit" variant="outline" size="sm" disabled={grepBusy}>
              {grepBusy ? "搜索中…" : "搜索"}
            </Button>
            {grepRes && (
              <Button
                type="button"
                variant="ghost"
                size="icon-sm"
                aria-label="清除搜索"
                onClick={() => {
                  setGrepInput("");
                  setGrepRes(null);
                }}
              >
                <XIcon className="size-3.5" />
              </Button>
            )}
          </form>
          <Button
            type="button"
            variant="outline"
            size="sm"
            disabled={loading || busy}
            onClick={load}
          >
            <RefreshCwIcon className="size-3.5" />
            刷新
          </Button>
          <Button
            type="button"
            variant="outline"
            size="sm"
            disabled={busy}
            onClick={() => setMkdirOpen(true)}
          >
            <FolderPlusIcon className="size-3.5" />
            新建目录
          </Button>
          <Button
            type="button"
            variant="outline"
            size="sm"
            disabled={busy}
            onClick={() => uploadInput.current?.click()}
          >
            <UploadIcon className="size-3.5" />
            上传文件
          </Button>
          <input
            ref={uploadInput}
            type="file"
            className="hidden"
            onChange={(e) => {
              const f = e.target.files?.[0];
              e.target.value = "";
              if (f) void upload(f);
            }}
          />
        </div>
      </div>

      {error && (
        <div className="rounded-lg border border-destructive/40 bg-destructive/5 p-3 text-body text-destructive">
          {error}
        </div>
      )}

      {grepRes ? (
        <Panel>
          <div className="flex items-center justify-between border-b px-4 py-2 text-meta text-muted-foreground">
            <span>
              命中 {grepRes.matches.length} 处（已扫描 {grepRes.scanned_files} 个文件
              {grepRes.truncated ? "，已截断" : ""}）
            </span>
          </div>
          {grepRes.matches.length === 0 ? (
            <EmptyState title="没有匹配内容" />
          ) : (
            <div className="divide-y">
              {grepRes.matches.map((m, idx) => (
                <button
                  key={`${m.path}-${m.line}-${idx}`}
                  type="button"
                  className="flex w-full items-baseline gap-3 px-4 py-2 text-left hover:bg-muted/40 cursor-pointer text-xs"
                  onClick={(e) => void openGrepPath(m.path, e.currentTarget)}
                >
                  <span className="font-mono text-primary shrink-0">
                    {m.path}:{m.line}
                  </span>
                  <span className="font-mono text-muted-foreground truncate">{m.text}</span>
                </button>
              ))}
            </div>
          )}
        </Panel>
      ) : loading && !data ? (
        <Skeleton className="h-44 rounded-xl" />
      ) : entries.length === 0 ? (
        <EmptyState title="当前目录为空" />
      ) : (
        <Panel>
          <div className="divide-y">
            {entries.map((entry) => {
              const rel = joinPath(dir, entry.name);
              return (
                <button
                  key={rel}
                  type="button"
                  className="flex w-full items-center gap-3 px-4 py-2.5 text-left hover:bg-muted/40 transition-colors cursor-pointer"
                  onClick={(e) => void openFile(entry, e.currentTarget)}
                >
                  {entry.dir ? (
                    <FolderIcon className="size-4 shrink-0 text-primary" />
                  ) : (
                    <FileTextIcon className="size-4 shrink-0 text-muted-foreground" />
                  )}
                  <span className="min-w-0 flex-1 truncate font-mono text-body">
                    {entry.name}
                    {entry.link ? " →" : ""}
                  </span>
                  <span className="text-meta font-mono text-muted-foreground tabular-nums">
                    {entry.dir ? "目录" : bytes(entry.size)}
                  </span>
                </button>
              );
            })}
          </div>
        </Panel>
      )}

      <FilePreviewDialog
        file={preview}
        loading={previewLoading}
        error={previewErr}
        trigger={triggerRef.current}
        onClose={() => setPreview(null)}
        onTailChange={
          preview?.kind === "text" ? handleTailSwitch : undefined
        }
        onDownload={
          preview && preview.kind !== "dir"
            ? () => downloadFile(preview.path)
            : undefined
        }
        onMove={
          preview
            ? () => setMvTarget({ from: preview.path, to: preview.path })
            : undefined
        }
        onDelete={preview ? () => setDelPath(preview.path) : undefined}
      />

      <Dialog open={mkdirOpen} onOpenChange={setMkdirOpen}>
        <DialogContent aria-describedby={undefined} className="sm:max-w-sm">
          <DialogHeader>
            <DialogTitle>新建目录</DialogTitle>
          </DialogHeader>
          <Input
            placeholder="目录名称"
            className="font-mono"
            value={mkdirName}
            onChange={(e) => setMkdirName(e.target.value)}
          />
          <DialogFooter>
            <Button
              type="button"
              variant="ghost"
              onClick={() => setMkdirOpen(false)}
            >
              取消
            </Button>
            <Button
              type="button"
              disabled={!mkdirName.trim() || busy}
              onClick={createDir}
            >
              创建
            </Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>

      <Dialog
        open={Boolean(mvTarget)}
        onOpenChange={(o) => !o && setMvTarget(null)}
      >
        {mvTarget && (
          <DialogContent aria-describedby={undefined} className="sm:max-w-md">
            <DialogHeader>
              <DialogTitle>移动 / 重命名</DialogTitle>
            </DialogHeader>
            <Input
              className="font-mono"
              value={mvTarget.to}
              onChange={(e) =>
                setMvTarget((prev) =>
                  prev ? { ...prev, to: e.target.value } : prev,
                )
              }
            />
            <DialogFooter>
              <Button
                type="button"
                variant="ghost"
                onClick={() => setMvTarget(null)}
              >
                取消
              </Button>
              <Button
                type="button"
                disabled={!mvTarget.to.trim() || busy}
                onClick={renameOrMove}
              >
                确认移动
              </Button>
            </DialogFooter>
          </DialogContent>
        )}
      </Dialog>

      <ConfirmDialog
        open={Boolean(delPath)}
        title={`删除 ${delPath}？`}
        confirmText="删除"
        onCancel={() => setDelPath(null)}
        onConfirm={removeFile}
      >
        删除服务目录内的文件或目录后无法撤销。
      </ConfirmDialog>
    </div>
  );
}
