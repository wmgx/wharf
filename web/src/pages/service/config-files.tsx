import { PlusIcon, Trash2Icon } from "lucide-react";
import { useState } from "react";
import { CodeEditor, type Lang } from "@/components/code-editor";
import { Field, monoInput } from "@/components/fields";
import { Panel } from "@/components/kit";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { cn } from "@/lib/utils";
import type { ServiceSpec } from "@/types";

type FileSpec = NonNullable<ServiceSpec["files"]>[number];

/** 和后端校验一致：容器内绝对路径，没有空白、冒号、`.` 和 `..`。 */
export function filePathOk(path: string): boolean {
  return path.startsWith("/") && !path.endsWith("/") && !/[\s:]/.test(path) && !path.split("/").some((p) => p === "." || p === "..");
}

function langOf(path: string): Lang {
  if (/\.(sh|bash)$/.test(path)) return "shell";
  if (/\.env$/.test(path)) return "env";
  if (/Caddyfile$/.test(path)) return "caddy";
  return "yaml";
}

/** 配置文件：左侧文件列表 + 右侧路径与内容编辑器，改动跟服务设置一起保存、出计划。 */
export function ConfigFiles({
  files,
  onChange,
  selectedIdx,
  onSelectIdx,
}: {
  files: FileSpec[];
  onChange: (files: FileSpec[]) => void;
  selectedIdx?: number;
  onSelectIdx?: (idx: number) => void;
}) {
  const [innerIdx, setInnerIdx] = useState(0);
  const idx = Math.min(selectedIdx ?? innerIdx, Math.max(0, files.length - 1));
  const setIdx = onSelectIdx ?? setInnerIdx;

  const update = (i: number, patch: Partial<FileSpec>) =>
    onChange(files.map((f, j) => (j === i ? { ...f, ...patch } : f)));

  if (files.length === 0) {
    return (
      <button
        type="button"
        onClick={() => {
          onChange([{ path: "/etc/app/config.yaml", content: "" }]);
          setIdx(0);
        }}
        className="w-full rounded-xl border border-dashed px-5 py-6 text-body text-muted-foreground hover:text-foreground hover:border-foreground/30 cursor-pointer"
      >
        <PlusIcon className="size-4 inline -mt-0.5 mr-1" />
        添加配置文件
      </button>
    );
  }

  const current = files[idx];
  const duplicate = Boolean(current?.path && files.filter((x) => x.path === current.path).length > 1);
  const badPath = Boolean(current && (!current.path || !filePathOk(current.path) || duplicate));

  return (
    <Panel className="text-body">
      <div className="grid grid-cols-1 md:grid-cols-[13rem_minmax(0,1fr)] md:divide-x">
        <div className="p-2 space-y-0.5 border-b md:border-b-0">
          {files.map((f, i) => (
            <button
              key={i}
              type="button"
              onClick={() => setIdx(i)}
              title={f.path}
              className={cn(
                "w-full px-2.5 py-1.5 rounded-md text-left font-mono text-meta truncate cursor-pointer",
                idx === i
                  ? "bg-accent text-foreground font-medium"
                  : "text-muted-foreground hover:bg-accent/50 hover:text-foreground",
              )}
            >
              {f.path.split("/").pop() || f.path || "未命名文件"}
            </button>
          ))}
        </div>

        {current && (
          <div className="p-4 space-y-3 min-w-0">
            <div className="flex items-end gap-2">
              <Field label="容器里的路径" htmlFor={`service-file-${idx}`} className="flex-1 min-w-0">
                <Input
                  id={`service-file-${idx}`}
                  className={cn(monoInput, badPath && "border-destructive")}
                  placeholder="/etc/app/config.yaml"
                  value={current.path}
                  onChange={(e) => update(idx, { path: e.target.value.trim() })}
                />
              </Field>
              <Button
                type="button"
                variant="ghost"
                size="icon-sm"
                aria-label="删除这个文件"
                onClick={() => {
                  onChange(files.filter((_, j) => j !== idx));
                  setIdx(0);
                }}
              >
                <Trash2Icon className="size-3.5 text-muted-foreground" />
              </Button>
            </div>
            {current.path && !filePathOk(current.path) && (
              <p className="text-meta text-destructive">路径须为容器内绝对路径，不含空白或冒号</p>
            )}
            {duplicate && (
              <p className="text-meta text-destructive">存在重复的容器文件路径</p>
            )}
            <CodeEditor
              lang={langOf(current.path)}
              className="min-h-48"
              value={current.content}
              onChange={(content) => update(idx, { content })}
            />
          </div>
        )}
      </div>
    </Panel>
  );
}
