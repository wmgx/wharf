import { DownloadIcon, FileCode2Icon, RefreshCwIcon } from "lucide-react";
import { toast } from "sonner";
import { CodeBlock } from "@/components/CodeHighlight";
import { CodeEditor } from "@/components/code-editor";
import { ComposeField, type ComposeInfo } from "@/components/compose";
import { Segmented } from "@/components/fields";
import { Panel } from "@/components/kit";
import { Button } from "@/components/ui/button";
import { Dialog, DialogContent, DialogFooter, DialogHeader, DialogTitle } from "@/components/ui/dialog";
import { cn } from "@/lib/utils";
import type { ServiceRenderView, ServiceSpec, ServiceView } from "@/types";
import type { FileSpec } from "@/types.gen";
import type { ViewMode } from "./helpers";

export const TopTools = ({
  openGeneratedDialog, viewMode, setViewMode, setJsonEdit,
}: {
  openGeneratedDialog: () => void;
  viewMode: ViewMode;
  setViewMode: (mode: ViewMode) => void;
  setJsonEdit: (value: null) => void;
}) => (
  <>
    <Button
      type="button"
      variant="ghost"
      size="sm"
      className="text-muted-foreground"
      onClick={openGeneratedDialog}
    >
      <FileCode2Icon className="size-3.5" />
      生成的 compose
    </Button>
    <Segmented
      value={viewMode}
      onChange={(next) => {
        setViewMode(next);
        setJsonEdit(null);
      }}
      options={[
        ["form", "表单"],
        ["json", "配置源码"],
      ]}
    />
  </>
);

export const GeneratedDialog = ({
  svc, genOpen, setGenOpen, renderLoading, renderView, loadRender, exportCompose,
}: {
  svc: ServiceView;
  genOpen: boolean;
  setGenOpen: (open: boolean) => void;
  renderLoading: boolean;
  renderView: ServiceRenderView | null;
  loadRender: () => Promise<void>;
  exportCompose: () => Promise<void>;
}) => (
  <Dialog open={genOpen} onOpenChange={setGenOpen}>
    <DialogContent className="sm:max-w-4xl">
      <DialogHeader>
        <DialogTitle>{svc.name} · compose.yaml</DialogTitle>
      </DialogHeader>
      {renderLoading && !renderView ? (
        <div className="py-8 text-center text-body text-muted-foreground">
          加载中…
        </div>
      ) : renderView ? (
        <CodeBlock
          code={renderView.compose}
          lang="yaml"
          maxHeightClass="max-h-[60vh]"
        />
      ) : (
        <div className="py-6 text-center text-body text-muted-foreground">
          暂无渲染结果
        </div>
      )}
      <DialogFooter>
        <Button
          type="button"
          variant="ghost"
          size="sm"
          disabled={renderLoading}
          onClick={() => void loadRender()}
        >
          <RefreshCwIcon className={cn("size-3.5", renderLoading && "animate-spin")} />
          刷新
        </Button>
        <Button
          type="button"
          variant="outline"
          size="sm"
          onClick={() => void exportCompose()}
        >
          <DownloadIcon className="size-3.5" />
          导出 Compose
        </Button>
        <Button
          type="button"
          variant="outline"
          size="sm"
          disabled={!renderView}
          onClick={() => {
            if (!renderView) return;
            navigator.clipboard?.writeText(renderView.compose);
            toast.success("已复制");
          }}
        >
          复制
        </Button>
        <Button type="button" size="sm" onClick={() => setGenOpen(false)}>
          关闭
        </Button>
      </DialogFooter>
    </DialogContent>
  </Dialog>
);

export const CodePanel = ({
  svc, set, isCompose, compose, composeInfo, files, activeTab, setCodeTab, jsonVal, jsonEdit,
  setJsonEdit, handleJsonChange, exportCompose,
}: {
  svc: ServiceView;
  set: (p: Partial<ServiceSpec>) => void;
  isCompose: boolean;
  compose: string;
  composeInfo: ComposeInfo;
  files: FileSpec[];
  activeTab: string;
  setCodeTab: (tab: string) => void;
  jsonVal: string;
  jsonEdit: { text: string; err: string | null } | null;
  setJsonEdit: (value: null) => void;
  handleJsonChange: (text: string) => void;
  exportCompose: () => Promise<void>;
}) => (
  <Panel className="min-w-0">
    <div className="flex flex-wrap items-center justify-between gap-2 border-b px-3 py-2 text-body">
      <div className="flex flex-wrap items-center gap-1 min-w-0">
        <button
          type="button"
          onClick={() => setCodeTab("json")}
          className={cn(
            "rounded-md px-2.5 py-1 font-mono text-meta cursor-pointer transition-colors",
            activeTab === "json" ? "bg-accent text-foreground font-medium" : "text-muted-foreground hover:text-foreground",
          )}
        >
          {svc.name}.json
        </button>
        {isCompose && (
          <button
            type="button"
            onClick={() => setCodeTab("compose")}
            className={cn(
              "rounded-md px-2.5 py-1 font-mono text-meta cursor-pointer transition-colors",
              activeTab === "compose" ? "bg-accent text-foreground font-medium" : "text-muted-foreground hover:text-foreground",
            )}
          >
            compose.yaml
          </button>
        )}
        {files.map((f, idx) => (
          <button
            key={`${f.path}-${idx}`}
            type="button"
            onClick={() => setCodeTab(`file:${idx}`)}
            className={cn(
              "rounded-md px-2.5 py-1 font-mono text-meta cursor-pointer transition-colors max-w-44 truncate",
              activeTab === `file:${idx}` ? "bg-accent text-foreground font-medium" : "text-muted-foreground hover:text-foreground",
            )}
            title={f.path}
          >
            {f.path.split("/").pop() || f.path}
          </button>
        ))}
      </div>
      <div className="flex items-center gap-1.5 shrink-0">
        {activeTab === "json" && (
          <Button
            type="button"
            variant="ghost"
            size="sm"
            className="text-muted-foreground"
            onClick={() => {
              setJsonEdit(null);
            }}
          >
            格式化 / 对齐草稿
          </Button>
        )}
        <Button
          type="button"
          variant="ghost"
          size="sm"
          className="text-muted-foreground"
          onClick={() => {
            const txt =
              activeTab === "json"
                ? jsonVal
                : activeTab === "compose"
                  ? compose
                  : (files[Number(activeTab.slice(5))]?.content ?? "");
            navigator.clipboard?.writeText(txt);
            toast.success("已复制");
          }}
        >
          复制当前
        </Button>
        <Button
          type="button"
          variant="ghost"
          size="sm"
          className="text-muted-foreground"
          onClick={() => void exportCompose()}
        >
          <DownloadIcon className="size-3.5" />
          导出 Compose
        </Button>
      </div>
    </div>
    <div className="p-3 space-y-2 min-w-0">
      {activeTab === "json" && (
        <>
          <CodeEditor
            lang="json"
            secrets
            heightClass="h-[calc(100vh-22rem)] min-h-80"
            value={jsonVal}
            onChange={handleJsonChange}
          />
          {jsonEdit?.err && (
            <div className="rounded-md border border-destructive/40 bg-destructive/5 px-3 py-1.5 text-xs text-destructive">
              JSON 校验失败（暂未写入草稿）：{jsonEdit.err}
            </div>
          )}
        </>
      )}
      {activeTab === "compose" && isCompose && (
        <ComposeField
          heightClass="h-[calc(100vh-22rem)] min-h-80"
          value={compose}
          onChange={(content) => {
            setJsonEdit(null);
            set({ source: { compose: { content } } });
          }}
          info={composeInfo}
        />
      )}
      {activeTab.startsWith("file:") && (() => {
        const idx = Number(activeTab.slice(5));
        const f = files[idx];
        if (!f) return null;
        return (
          <CodeEditor
            lang={f.path.endsWith(".yaml") || f.path.endsWith(".yml") ? "yaml" : f.path.endsWith(".json") ? "json" : f.path.endsWith(".sh") ? "shell" : "env"}
            secrets
            heightClass="h-[calc(100vh-22rem)] min-h-80"
            value={f.content}
            onChange={(content) => {
              setJsonEdit(null);
              set({ files: files.map((x, j) => (j === idx ? { ...x, content } : x)) });
            }}
          />
        );
      })()}
    </div>
  </Panel>
);
