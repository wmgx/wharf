import { useEffect, useState } from "react";
import { ChevronLeft, X } from "lucide-react";
import { CodeBlock, detectLang } from "@/components/CodeHighlight";
import { Segmented } from "@/components/fields";
import { Button } from "@/components/ui/button";
import {
  Dialog,
  DialogClose,
  DialogContent,
  DialogDescription,
  DialogHeader,
  DialogTitle,
} from "@/components/ui/dialog";
import { Input } from "@/components/ui/input";
import { Skeleton } from "@/components/ui/skeleton";

export interface PreviewFile {
  path: string;
  name: string;
  kind: "dir" | "text" | "binary" | "image" | string;
  sizeLabel?: string;
  updatedAt?: string;
  content?: string;
  binaryNotice?: string;
}

export function FilePreviewDialog({
  file,
  loading,
  error,
  onClose,
  trigger,
  onTailChange,
  onDownload,
  onMove,
  onDelete,
  fromSnapshot = false,
  downloadLabel,
}: {
  file?: PreviewFile | null;
  loading?: boolean;
  error?: string;
  onClose: () => void;
  trigger?: HTMLElement | null;
  onTailChange?: (mode: "full" | "tail", lines: number) => void;
  onDownload?: () => void;
  onMove?: () => void;
  onDelete?: () => void;
  fromSnapshot?: boolean;
  downloadLabel?: string;
}) {
  const [mode, setMode] = useState<"full" | "tail">("full");
  const [tailLines, setTailLines] = useState("100");
  const [batchLines, setBatchLines] = useState(100);

  useEffect(() => {
    setMode("full");
    setTailLines("100");
    setBatchLines(100);
  }, [file?.path]);

  return (
    <Dialog
      open={Boolean(file)}
      onOpenChange={(open) => {
        if (!open) onClose();
      }}
    >
      {file && (
        <DialogContent
          showCloseButton={false}
          className="flex h-[34rem] min-w-0 flex-col gap-0 overflow-hidden p-0 sm:max-w-4xl"
          onCloseAutoFocus={(event) => {
            if (!trigger?.isConnected) return;
            event.preventDefault();
            trigger.focus();
          }}
        >
          <DialogHeader className="min-w-0 flex-row items-center gap-2 border-b px-3 py-2 text-left sm:px-4">
            {fromSnapshot && (
              <Button
                variant="ghost"
                size="icon-sm"
                aria-label="返回快照目录"
                title="返回快照目录"
                onClick={onClose}
              >
                <ChevronLeft aria-hidden />
              </Button>
            )}
            <DialogTitle
              title={file.path}
              className="min-w-0 flex-1 truncate font-mono text-body font-semibold outline-none"
            >
              {file.name}
            </DialogTitle>
            {onDelete && (
              <Button
                size="sm"
                variant="ghost"
                className="text-destructive"
                onClick={onDelete}
              >
                删除
              </Button>
            )}
            {onMove && (
              <Button size="sm" variant="ghost" onClick={onMove}>
                移动
              </Button>
            )}
            {onDownload && (
              <Button size="sm" variant="outline" onClick={onDownload}>
                {downloadLabel ?? (fromSnapshot ? "提取文件" : "下载文件")}
              </Button>
            )}
            {!fromSnapshot && (
              <DialogClose asChild>
                <Button
                  type="button"
                  variant="ghost"
                  size="icon-sm"
                  aria-label="关闭弹窗"
                >
                  <X aria-hidden />
                </Button>
              </DialogClose>
            )}
          </DialogHeader>
          <DialogDescription className="sr-only">
            {file.path}
          </DialogDescription>
          {loading ? (
            <div className="min-h-0 flex-1 p-4 space-y-2">
              <Skeleton className="h-6 w-48" />
              <Skeleton className="h-64 w-full" />
            </div>
          ) : error ? (
            <div className="min-h-0 flex-1 p-4 text-sm text-destructive">
              {error}
            </div>
          ) : file.content !== undefined ? (
            <div className="flex min-h-0 min-w-0 flex-1 flex-col">
              <CodeBlock
                code={file.content}
                lang={detectLang(file.name)}
                className="min-h-0 flex-1 rounded-none border-0"
                maxHeightClass="h-full [scrollbar-gutter:stable]"
              />
              {onTailChange && (
                <div className="flex shrink-0 flex-wrap items-center justify-between gap-2 border-t px-3 py-1.5">
                  <Segmented
                    value={mode}
                    options={[
                      ["full", "全文"],
                      ["tail", "末尾"],
                    ]}
                    onChange={(value) => {
                      setMode(value);
                      const parsed = Math.trunc(
                        Math.max(1, Math.min(1000, Number(tailLines) || 100)),
                      );
                      setBatchLines(parsed);
                      onTailChange(value, parsed);
                    }}
                  />
                  {mode === "tail" && (
                    <div className="flex items-center gap-2">
                      <label
                        htmlFor="preview-tail-lines"
                        className="text-meta text-muted-foreground"
                      >
                        行数
                      </label>
                      <Input
                        id="preview-tail-lines"
                        type="number"
                        min={1}
                        max={1000}
                        step={1}
                        value={tailLines}
                        onChange={(event) => {
                          setTailLines(event.target.value);
                          const parsed = Math.trunc(
                            Math.max(
                              1,
                              Math.min(1000, Number(event.target.value) || 100),
                            ),
                          );
                          setBatchLines(parsed);
                          onTailChange("tail", parsed);
                        }}
                        className="h-7 w-16 font-mono"
                      />
                      <Button
                        size="xs"
                        variant="outline"
                        disabled={batchLines >= 2000}
                        onClick={() => {
                          const step = Math.trunc(
                            Math.max(1, Math.min(1000, Number(tailLines) || 100)),
                          );
                          const next = Math.min(2000, batchLines + step);
                          setBatchLines(next);
                          onTailChange("tail", next);
                        }}
                      >
                        显示更多
                      </Button>
                    </div>
                  )}
                </div>
              )}
            </div>
          ) : (
            <div className="min-h-0 flex-1 space-y-2 overflow-auto p-4">
              <p className="break-all text-meta text-muted-foreground">
                {file.path}
                {file.sizeLabel ? ` · ${file.sizeLabel}` : ""}
                {file.updatedAt ? ` · ${file.updatedAt}` : ""}
              </p>
              {file.kind !== "dir" && (
                <p className="text-meta text-muted-foreground">
                  {file.binaryNotice || "二进制或非文本文件，请点击下载文件查看"}
                </p>
              )}
            </div>
          )}
        </DialogContent>
      )}
    </Dialog>
  );
}
