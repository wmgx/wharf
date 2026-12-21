import { useEffect, useMemo, useState } from "react";
import { createPortal } from "react-dom";
import { useLocation, useSearchParams } from "react-router-dom";
import {
  ChevronDownIcon,
  ChevronRightIcon,
  DownloadIcon,
  FileCode2Icon,
  PlusIcon,
  RefreshCwIcon,
  Trash2Icon,
} from "lucide-react";
import { toast } from "sonner";
import { api, usePoll } from "@/api";
import { useActions } from "@/components/actions";
import {
  AnchorSettingsLayout,
  FORM_SECTION,
  type AnchorSection,
} from "@/components/AnchorSettingsLayout";
import { AppSelect } from "@/components/AppSelect";
import { BuildEditor } from "@/components/build-editor";
import { CodeBlock } from "@/components/CodeHighlight";
import { CodeEditor } from "@/components/code-editor";
import { SectionTitle } from "@/components/common";
import { ComposeField, composePorts, parseCompose } from "@/components/compose";
import {
  Field,
  KvRows,
  LimitsFields,
  Line,
  Segmented,
  formatEnv,
  monoInput,
  parseEnv,
  portsFor,
  toName,
} from "@/components/fields";
import { Panel } from "@/components/kit";
import { bytes } from "@/components/metrics";
import { Tag } from "@/components/StatusBits";
import { Button } from "@/components/ui/button";
import { Checkbox } from "@/components/ui/checkbox";
import {
  Dialog,
  DialogContent,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from "@/components/ui/dialog";
import {
  DropdownMenu,
  DropdownMenuContent,
  DropdownMenuItem,
  DropdownMenuTrigger,
} from "@/components/ui/dropdown-menu";
import { Input } from "@/components/ui/input";
import { Switch } from "@/components/ui/switch";
import { cleanHow, howOf, type BuildHow } from "@/lib/build-how";
import { isSelectablePrimaryRoute, serviceRegularRoutes } from "@/lib/serviceDomains";
import {
  directImageIgnoreScope,
  extraUpdateIgnoreRules,
  serviceCheckableImages,
  setContainerImageIgnore,
  setServiceWideIgnore,
  setUpdateIgnoreRule,
  upgradeTagLabel,
  upgradeTagsForImage,
  wholeServiceIgnoreScope,
} from "@/lib/serviceUpdates";
import { cn } from "@/lib/utils";
import { cronText } from "@/pages/tasks/model";
import { useStatus } from "@/status";
import type {
  Limits,
  PortSpec,
  ServiceComposeExport,
  ServiceRenderView,
  ServiceSpec,
  ServiceView,
  UpdateIgnoreScope,
  UsageRow,
} from "@/types";
import { ConfigFiles, filePathOk } from "./config-files";
import { Repack } from "./repack";
import { importText } from "./status-text";

type EnvRow = { key: string; value: string };

const envRowsFrom = (env?: Record<string, string>): EnvRow[] =>
  Object.entries(env ?? {}).map(([key, value]) => ({ key, value }));

const envObjFrom = (rows: EnvRow[]): Record<string, string> => {
  const out: Record<string, string> = {};
  for (const r of rows) {
    const k = r.key.trim();
    if (k) out[k] = r.value;
  }
  return out;
};

const portNum = (v: string) => (v === "" ? undefined : Number(v));

export function ServiceSettingsTab({
  svc,
  active,
  draft,
  setDraft,
  dirty,
  resetKey,
}: {
  svc: ServiceView;
  active: boolean;
  draft: ServiceSpec;
  setDraft: (p: Partial<ServiceSpec>) => void;
  dirty: (keys: (keyof ServiceSpec)[]) => boolean;
  resetKey: number;
}) {
  return (
    <SettingsFields
      key={resetKey}
      svc={svc}
      active={active}
      draft={draft}
      set={setDraft}
      dirty={dirty}
    />
  );
}

function SettingsFields({
  svc,
  active,
  draft,
  set,
  dirty,
}: {
  svc: ServiceView;
  active: boolean;
  draft: ServiceSpec;
  set: (p: Partial<ServiceSpec>) => void;
  dirty: (keys: (keyof ServiceSpec)[]) => boolean;
}) {
  const actions = useActions();
  const { status } = useStatus();
  const [params, setParams] = useSearchParams();
  const location = useLocation();
  const initialSection =
    params.get("section") ||
    (location.hash ? location.hash.slice(1) : undefined);

  const source = draft.source;
  const isImage = "image" in source;
  const isCompose = "compose" in source;
  const build = "build" in source ? source.build : null;
  const compose = isCompose ? (source.compose.content ?? "") : "";
  const composeInfo = useMemo(() => parseCompose(compose), [compose]);

  const [viewMode, setViewMode] = useState<"form" | "json">("form");
  const [codeTab, setCodeTab] = useState<string>("json");
  const [jsonEdit, setJsonEdit] = useState<{ text: string; err: string | null } | null>(null);
  const [genOpen, setGenOpen] = useState(false);

  const [envMode, setEnvMode] = useState<"kv" | "text">("kv");
  const [envRows, setEnvRows] = useState<EnvRow[]>(() => envRowsFrom(draft.env));
  const [envText, setEnvText] = useState(() => formatEnv(draft.env));
  const [ports, setPorts] = useState<PortSpec[]>(() =>
    isCompose && !draft.ports?.length
      ? composePorts(composeInfo)
      : (draft.ports ?? []),
  );
  const [how, setHow] = useState<BuildHow>(() => howOf(build));
  const [cfgIdx, setCfgIdx] = useState(0);
  const [repackOpen, setRepackOpen] = useState(false);
  const [advOpen, setAdvOpen] = useState(
    () =>
      initialSection === "svc-sec-adv" ||
      dirty(["init_cmd", "start_timeout_secs", "stop_grace_secs", "self_refs"]),
  );

  const saved = svc.spec;
  const savedEnv = formatEnv(saved.env);
  const savedPorts = JSON.stringify(saved.ports ?? []);
  const savedHow = JSON.stringify(
    howOf("build" in saved.source ? saved.source.build : null),
  );

  useEffect(() => {
    if (!dirty(["env"])) {
      setEnvRows(envRowsFrom(saved.env));
      setEnvText(savedEnv);
    }
  }, [dirty, saved.env, savedEnv]);

  useEffect(() => {
    if (!dirty(["ports"])) {
      const declared: PortSpec[] = JSON.parse(savedPorts);
      setPorts(
        isCompose && !declared.length ? composePorts(composeInfo) : declared,
      );
    }
  }, [dirty, savedPorts, isCompose, composeInfo]);

  useEffect(() => {
    if (!dirty(["source"])) setHow(JSON.parse(savedHow));
  }, [dirty, savedHow]);

  const syncEnvRows = (rows: EnvRow[]) => {
    setEnvRows(rows);
    const obj = envObjFrom(rows);
    setEnvText(formatEnv(obj));
    set({ env: obj });
  };

  const syncEnvText = (text: string) => {
    setEnvText(text);
    const obj = parseEnv(text);
    setEnvRows(envRowsFrom(obj));
    set({ env: obj });
  };

  const updatePorts = (next: PortSpec[]) => {
    setPorts(next);
    set({ ports: portsFor(next, isCompose) });
  };

  const [selectedComponent, setSelectedComponent] = useState("");
  const initialComponent =
    draft.container && composeInfo.services.includes(draft.container)
      ? draft.container
      : (composeInfo.services[0] ?? "");
  const component = composeInfo.services.includes(selectedComponent)
    ? selectedComponent
    : initialComponent;
  const legacyTarget =
    draft.container ?? (composeInfo.services.length === 1 ? component : "");
  const declared = isCompose
    ? (draft.container_limits?.[component] ??
      (component === legacyTarget ? draft.limits : undefined))
    : draft.limits;

  const baseLimits = {
    memory: declared?.memory_mb?.toString() ?? "",
    cpu: declared?.cpu_milli ? String(declared.cpu_milli / 1000) : "",
    pids: declared?.pids?.toString() ?? "",
  };
  const [limitText, setLimitText] = useState<{
    target: string;
    memory: string;
    cpu: string;
    pids: string;
  } | null>(null);
  const targetComp = isCompose ? component : "";
  const inputs = limitText?.target === targetComp ? limitText : baseLimits;

  const { data: metrics7d } = usePoll<{
    series: Record<string, [number, number][]>;
  }>(
    !active || isCompose
      ? null
      : `/api/metrics?subject=${encodeURIComponent(svc.name)}&range=7d`,
    60000,
  );
  const { data: componentUsage } = usePoll<UsageRow[]>(
    isCompose && active
      ? `/api/metrics/top?service=${encodeURIComponent(svc.name)}&containers=true`
      : null,
    60000,
  );
  const usage = componentUsage?.[0]?.components?.find(
    (entry) => entry.name === component,
  );
  const peakMemBytes = (metrics7d?.series["svc.mem"] ?? []).reduce(
    (m, [, v]) => Math.max(m, v),
    0,
  );
  const peakCpuPct = (metrics7d?.series["svc.cpu"] ?? []).reduce(
    (m, [, v]) => Math.max(m, v),
    0,
  );

  const [renderView, setRenderView] = useState<ServiceRenderView | null>(null);
  const [renderLoading, setRenderLoading] = useState(false);

  const loadRender = async () => {
    setRenderLoading(true);
    try {
      const res = await api.get<ServiceRenderView>(
        `/api/services/${encodeURIComponent(svc.name)}/render`,
      );
      setRenderView(res);
    } catch (e) {
      toast.error((e as Error).message);
    } finally {
      setRenderLoading(false);
    }
  };

  const exportCompose = async () => {
    try {
      const res = await api.get<ServiceComposeExport>(
        `/api/services/${encodeURIComponent(svc.name)}/export-compose`,
      );
      const blob = new Blob([res.compose], { type: "text/yaml" });
      const a = document.createElement("a");
      a.href = URL.createObjectURL(blob);
      a.download = `${svc.name}-compose.yaml`;
      a.click();
      URL.revokeObjectURL(a.href);
    } catch (e) {
      toast.error((e as Error).message);
    }
  };

  const openGeneratedDialog = () => {
    setGenOpen(true);
    if (!renderView) void loadRender();
  };

  const parsedNum = (v: string) => (v.trim() ? Number(v) : undefined);
  const updateLimits = (
    field: "memory" | "cpu" | "pids",
    value: string,
  ) => {
    const next = { ...inputs, target: targetComp, [field]: value };
    setLimitText(next);
    const memory_mb = parsedNum(next.memory);
    const cpu = parsedNum(next.cpu);
    const pids = parsedNum(next.pids);
    const limits: Limits | undefined =
      memory_mb === undefined && cpu === undefined && pids === undefined
        ? undefined
        : {
            memory_mb,
            cpu_milli: cpu === undefined ? undefined : Math.round(cpu * 1000),
            pids,
          };
    if (!isCompose) {
      set({ limits });
    } else if (component) {
      const container_limits = { ...draft.container_limits };
      if (limits) container_limits[component] = limits;
      else delete container_limits[component];
      set({
        container_limits: Object.keys(container_limits).length
          ? container_limits
          : undefined,
        ...(component === legacyTarget ? { limits: undefined } : {}),
      });
    }
  };

  const fillSuggestedLimits = () => {
    const memPeakMb = Math.ceil(
      ((isCompose ? usage?.memory_peak : peakMemBytes) ?? 0) / 1024 / 1024,
    );
    const suggestedMem = Math.max(128, Math.ceil((memPeakMb * 1.3) / 64) * 64);
    const cpuPeak = (isCompose ? usage?.cpu_peak : peakCpuPct) ?? 0;
    const suggestedCpu = Math.max(
      0.25,
      Number(((cpuPeak / 100) * 1.5).toFixed(2)),
    );
    const next = {
      target: targetComp,
      memory: String(suggestedMem),
      cpu: String(suggestedCpu),
      pids: inputs.pids,
    };
    setLimitText(next);
    const limits: Limits = {
      memory_mb: suggestedMem,
      cpu_milli: Math.round(suggestedCpu * 1000),
      pids: parsedNum(inputs.pids),
    };
    if (!isCompose) {
      set({ limits });
    } else if (component) {
      set({
        container_limits: { ...draft.container_limits, [component]: limits },
        ...(component === legacyTarget ? { limits: undefined } : {}),
      });
    }
  };

  const files = draft.files ?? [];
  const server = status?.servers.find((s) => s.name === svc.spec.server);
  const serverLanAddrs =
    (server?.settings as { lan_addrs?: string[] } | undefined)?.lan_addrs ?? [];
  const restartCron = draft.restart_schedule?.cron ?? "";
  const restartHuman = restartCron.trim() ? cronText(restartCron) : null;
  const canAutoUpdate =
    (isImage && !source.image.includes("@")) ||
    Boolean(build?.git) ||
    (isCompose &&
      composeInfo.images.some((i) => !i.includes("@") && !i.includes("$")));
  const ignoreRules = draft.update_ignore ?? [];
  const ignoreImages = useMemo(
    () =>
      serviceCheckableImages(
        { name: svc.name, spec: draft, containers: svc.containers },
        isCompose ? composeInfo.serviceImages : undefined,
      ),
    [svc.name, draft, svc.containers, isCompose, composeInfo.serviceImages],
  );
  const allIgnoreImageNames = useMemo(
    () => ignoreImages.map((e) => e.image),
    [ignoreImages],
  );
  const wholeIgnoreScope = wholeServiceIgnoreScope(
    ignoreRules,
    draft.source,
    allIgnoreImageNames,
  );
  const extraIgnoreRules = extraUpdateIgnoreRules(
    ignoreRules,
    draft.source,
    allIgnoreImageNames,
  );
  const showUpdateIgnore =
    isImage || isCompose || Boolean(build?.git) || ignoreRules.length > 0;

  const [toolsEl, setToolsEl] = useState<HTMLElement | null>(null);
  useEffect(() => {
    if (active) setToolsEl(document.getElementById("detail-tab-tools"));
  }, [active]);

  const topTools =
    active && toolsEl
      ? createPortal(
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
          </>,
          toolsEl,
        )
      : null;

  const genDialog = (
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

  if (viewMode === "json") {
    const rawJson = JSON.stringify(draft, null, 2);
    const jsonVal = jsonEdit?.text ?? rawJson;
    const activeTab =
      codeTab === "json" ||
      (codeTab === "compose" && isCompose) ||
      (codeTab.startsWith("file:") && Number(codeTab.slice(5)) < files.length)
        ? codeTab
        : "json";

    const handleJsonChange = (text: string) => {
      try {
        const parsed = JSON.parse(text) as Partial<ServiceSpec>;
        if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
          setJsonEdit({ text, err: "根节点必须是 JSON 对象" });
          return;
        }
        if (parsed.server !== draft.server) {
          setJsonEdit({ text, err: "不允许直接修改 server 字段，请保持为 " + draft.server });
          return;
        }
        if (!parsed.source || typeof parsed.source !== "object") {
          setJsonEdit({ text, err: "缺少有效的 source 配置" });
          return;
        }
        setJsonEdit({ text, err: null });
        set(parsed);
      } catch (e) {
        setJsonEdit({ text, err: (e as Error).message });
      }
    };

    return (
      <div className="space-y-4 min-w-0">
        {genDialog}
        {topTools}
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
      </div>
    );
  }

  const sections: AnchorSection[] = [
    { id: "svc-sec-source", label: isImage ? "镜像" : isCompose ? "compose.yaml" : "代码", dirty: dirty(["source"]) },
    { id: "svc-sec-basic", label: "基础信息", dirty: dirty(["display_name", "group", "hidden", "primary_domain"]) },
    { id: "svc-sec-net", label: "端口与网络", dirty: dirty(["ports", "lan", "use_egress"]) },
    { id: "svc-sec-env", label: "环境变量", dirty: dirty(["container", "env"]) },
    { id: "svc-sec-files", label: "配置文件", dirty: dirty(["files"]) },
    {
      id: "svc-sec-limits",
      label: "资源上限",
      dirty: dirty(["limits", "container_limits"]),
    },
    {
      id: "svc-sec-auto",
      label: "更新与重启",
      dirty: dirty([
        "auto_update",
        "auto_update_policy",
        "auto_update_allow_stateful",
        "auto_update_backup",
        "update_ignore",
        "crash_guard",
        "restart_schedule",
      ]),
    },
    {
      id: "svc-sec-adv",
      label: "高级",
      dirty: dirty(["init_cmd", "start_timeout_secs", "stop_grace_secs", "self_refs"]),
    },
    { id: "svc-sec-danger", label: "危险操作" },
  ];

  const sourceTitle = isImage ? "镜像" : isCompose ? "compose.yaml" : "代码";
  const targetPicker =
    isCompose && composeInfo.services.length > 1 ? (
      <span className="inline-flex items-center gap-1.5 text-body text-muted-foreground">
        加到
        <AppSelect
          ariaLabel="作用的容器"
          value={draft.container ?? "__none__"}
          onValueChange={(v) => set({ container: v === "__none__" ? undefined : v })}
          className="w-32"
          options={[
            { value: "__none__", label: "默认容器" },
            ...composeInfo.services.map((c) => ({ value: c, label: c })),
          ]}
        />
      </span>
    ) : null;

  return (
    <div className="space-y-4">
      {genDialog}
      {topTools}
      {repackOpen && <Repack svc={svc} onClose={() => setRepackOpen(false)} />}

      <AnchorSettingsLayout sections={sections} initialActive={initialSection}>
        {/* 部署来源 */}
        <section id="svc-sec-source" className={FORM_SECTION}>
          <SectionTitle>{sourceTitle}</SectionTitle>
          <Panel className="p-5 space-y-3 text-body">
            {isImage ? (
              <div className="flex flex-wrap sm:flex-nowrap items-center gap-2">
                <Input
                  id="service-image"
                  className={cn(monoInput, "min-w-0 flex-1")}
                  value={source.image}
                  onChange={(e) => set({ source: { image: e.target.value } })}
                />
                <Button
                  type="button"
                  variant="outline"
                  size="sm"
                  onClick={() =>
                    actions.plan({
                      title: `检查 ${svc.name} 镜像更新`,
                      changes: [{ op: "refresh_images", name: svc.name }],
                    })
                  }
                >
                  <RefreshCwIcon className="size-3.5" />
                  检查更新
                </Button>
              </div>
            ) : isCompose ? (
              <div className="space-y-3">
                <ComposeField
                  id="service-compose"
                  value={compose}
                  onChange={(value) =>
                    set({
                      source: { compose: { ...source.compose, content: value } },
                    })
                  }
                  info={composeInfo}
                />
              </div>
            ) : build?.git ? (
              <div className="space-y-3">
                <Field label="仓库" htmlFor="service-repo">
                  <Input
                    id="service-repo"
                    className={monoInput}
                    value={build.git.repo}
                    onChange={(e) =>
                      set({
                        source: {
                          build: {
                            ...build,
                            git: { ...build.git!, repo: e.target.value },
                          },
                        },
                      })
                    }
                  />
                </Field>
                <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
                  <Field label="分支 / 标签" htmlFor="service-ref">
                    <Input
                      id="service-ref"
                      className={monoInput}
                      value={build.git.ref}
                      onChange={(e) =>
                        set({
                          source: {
                            build: {
                              ...build,
                              git: { ...build.git!, ref: e.target.value },
                            },
                          },
                        })
                      }
                    />
                  </Field>
                  <Field label="目录" htmlFor="service-path">
                    <Input
                      id="service-path"
                      className={monoInput}
                      placeholder="/"
                      value={build.path ?? ""}
                      onChange={(e) =>
                        set({
                          source: {
                            build: {
                              ...build,
                              path: e.target.value || undefined,
                            },
                          },
                        })
                      }
                    />
                  </Field>
                </div>
              </div>
            ) : (
              build && (
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <span>
                    代码包{" "}
                    <code className="font-mono text-meta">
                      {"build" in svc.spec.source &&
                        svc.spec.source.build.upload?.slice(0, 12)}
                    </code>
                  </span>
                  <Button
                    type="button"
                    variant="outline"
                    size="sm"
                    onClick={() => setRepackOpen(true)}
                  >
                    更新代码包
                  </Button>
                </div>
              )
            )}

            {isCompose &&
              composeInfo.images.filter((i) => !i.includes("@") && !i.includes("$"))
                .length > 0 && (
                <div className="divide-y border-t -mx-5 -mb-5 mt-3">
                  {Array.from(
                    new Set(
                      composeInfo.images.filter(
                        (i) => !i.includes("@") && !i.includes("$"),
                      ),
                    ),
                  ).map((image) => {
                    const svcUpdate = status?.updates?.services[svc.name];
                    const imageTags = upgradeTagsForImage(svcUpdate?.tags, image);
                    const hasDigest = Boolean(svcUpdate?.newer_images?.includes(image));
                    const containers =
                      composeInfo.services.length > 1
                        ? Array.from(
                            new Set(
                              composeInfo.serviceImages
                                .filter((entry) => entry.image === image)
                                .map((entry) => entry.service),
                            ),
                          )
                        : [];
                    return (
                      <div
                        key={image}
                        className="flex flex-wrap sm:flex-nowrap items-center justify-between gap-3 px-5 py-2 text-body"
                      >
                        <div className="flex items-center gap-2 min-w-0 flex-1">
                          {containers.length > 0 && (
                            <Tag>{containers.join(" / ")}</Tag>
                          )}
                          <span
                            className="min-w-0 flex-1 font-mono text-meta text-muted-foreground truncate"
                            title={image}
                          >
                            {image}
                          </span>
                          {hasDigest && <Tag tone="info">同标签更新</Tag>}
                        </div>
                        <div className="flex items-center gap-1.5 shrink-0">
                            {imageTags.length === 1 && (
                              <Button
                                type="button"
                                variant="outline"
                                size="sm"
                                onClick={() =>
                                  actions.plan({
                                    title: `${svc.name} 升级到 ${imageTags[0].tag}`,
                                    changes: [
                                      {
                                        op: "retag_image",
                                        name: svc.name,
                                        image,
                                        tag: imageTags[0].tag,
                                      },
                                    ],
                                  })
                                }
                              >
                                升级到 {imageTags[0].tag}
                              </Button>
                            )}
                            {imageTags.length > 1 && (
                              <DropdownMenu modal={false}>
                                <DropdownMenuTrigger asChild>
                                  <Button
                                    type="button"
                                    variant="outline"
                                    size="sm"
                                    className="gap-1"
                                  >
                                    升级版本
                                    <ChevronDownIcon className="size-3.5" />
                                  </Button>
                                </DropdownMenuTrigger>
                                <DropdownMenuContent align="end" className="w-52 text-body">
                                  {imageTags.map((t) => (
                                    <DropdownMenuItem
                                      key={t.tag}
                                      onSelect={() =>
                                        actions.plan({
                                          title: `${svc.name} 升级到 ${t.tag}`,
                                          changes: [
                                            {
                                              op: "retag_image",
                                              name: svc.name,
                                              image,
                                              tag: t.tag,
                                            },
                                          ],
                                        })
                                      }
                                    >
                                      升级到 {upgradeTagLabel(t)}
                                    </DropdownMenuItem>
                                  ))}
                                </DropdownMenuContent>
                              </DropdownMenu>
                            )}
                            <Button
                              type="button"
                              variant="ghost"
                              size="sm"
                              className="text-muted-foreground"
                              onClick={() =>
                                actions.plan({
                                  title: `检查 ${svc.name} 的 ${image} 更新`,
                                  changes: [
                                    {
                                      op: "refresh_images",
                                      name: svc.name,
                                      image,
                                    },
                                  ],
                                })
                              }
                            >
                              检查更新
                            </Button>
                          </div>
                        </div>
                      );
                    })}
                </div>
              )}

            {build && (
              <BuildEditor
                value={how}
                onChange={(value) => {
                  setHow(value);
                  set({
                    source: {
                      build: {
                        git: build.git,
                        path: build.path,
                        ...cleanHow(value),
                      },
                    },
                  });
                }}
              />
            )}

            {svc.import && (
              <div className="text-meta text-muted-foreground">
                {importText(svc.import)}
              </div>
            )}
          </Panel>
        </section>

        {/* 基础信息 */}
        <section id="svc-sec-basic" className={FORM_SECTION}>
          <SectionTitle>基础信息</SectionTitle>
          <Panel className="divide-y text-body">
            <div className="grid grid-cols-1 sm:grid-cols-2 gap-3 p-5">
              <Field label="展示名称" htmlFor="svc-display-name">
                <Input
                  id="svc-display-name"
                  className="h-8 text-body"
                  placeholder={svc.name}
                  value={draft.display_name ?? ""}
                  onChange={(e) =>
                    set({ display_name: e.target.value || undefined })
                  }
                />
              </Field>
              <Field label="服务组" htmlFor="svc-group">
                <Input
                  id="svc-group"
                  className="h-8 text-body"
                  placeholder="apps"
                  value={draft.group ?? ""}
                  onChange={(e) => set({ group: e.target.value || undefined })}
                />
              </Field>
            </div>
            <Line label="在首页默认隐藏">
              <Switch
                checked={Boolean(draft.hidden)}
                onCheckedChange={(v) => set({ hidden: v ? true : undefined })}
                aria-label="在首页默认隐藏"
              />
            </Line>
            {(() => {
              const domainChoices = serviceRegularRoutes(status, svc).filter(isSelectablePrimaryRoute);
              if (domainChoices.length < 2 && !draft.primary_domain) return null;
              return (
                <Line label="主域名">
                  <AppSelect
                    ariaLabel="主域名"
                    className="w-60"
                    value={draft.primary_domain ?? "__none__"}
                    onValueChange={(v) => set({ primary_domain: v === "__none__" ? undefined : v })}
                    options={[
                      { value: "__none__", label: "默认（首个域名）" },
                      ...domainChoices.map((r) => ({
                        value: r.spec.hostname,
                        label: r.spec.hostname,
                      })),
                    ]}
                  />
                </Line>
              );
            })()}
          </Panel>
        </section>

        {/* 端口与网络 */}
        <section id="svc-sec-net" className={FORM_SECTION}>
          <SectionTitle
            action={
              <Button
                type="button"
                variant="ghost"
                size="sm"
                className="text-muted-foreground"
                onClick={() =>
                  updatePorts([
                    ...ports,
                    { name: ports.length ? `p${ports.length + 1}` : "http" },
                  ])
                }
              >
                <PlusIcon className="size-3.5" />
                端口
              </Button>
            }
          >
            端口与网络
          </SectionTitle>
          <Panel className="divide-y text-body">
            {ports.length > 0 && (
              <div className="px-5 py-4 space-y-2">
                <div
                  className={cn(
                    "hidden sm:grid gap-2 text-meta text-muted-foreground",
                    isCompose
                      ? "grid-cols-[9rem_9rem_3rem_2rem]"
                      : "grid-cols-[9rem_9rem_9rem_3rem_2rem]",
                  )}
                >
                  <span>名称</span>
                  {!isCompose && <span>容器端口</span>}
                  <span>宿主机端口</span>
                  <span>UDP</span>
                  <span />
                </div>
                {ports.map((p, i) => {
                  const setP = (patch: Partial<PortSpec>) =>
                    updatePorts(
                      ports.map((x, j) => (j === i ? { ...x, ...patch } : x)),
                    );
                  const dup = ports.filter((x) => x.name === p.name).length > 1;
                  return (
                    <div
                      key={i}
                      className={cn(
                        "grid grid-cols-2 gap-2 items-center",
                        isCompose
                          ? "sm:grid-cols-[9rem_9rem_3rem_2rem]"
                          : "sm:grid-cols-[9rem_9rem_9rem_3rem_2rem]",
                      )}
                    >
                      <Input
                        value={p.name}
                        placeholder="http"
                        onChange={(e) => setP({ name: toName(e.target.value) })}
                        className={cn(monoInput, (!p.name || dup) && "border-destructive")}
                      />
                      {!isCompose && (
                        <Input
                          type="number"
                          value={p.container ?? ""}
                          placeholder="8080"
                          onChange={(e) => setP({ container: portNum(e.target.value) })}
                          className={cn(monoInput, p.container == null && "border-destructive")}
                        />
                      )}
                      <Input
                        type="number"
                        value={p.host ?? (isCompose ? p.container : undefined) ?? ""}
                        placeholder={isCompose ? "" : "自动"}
                        onChange={(e) =>
                          setP({
                            host: portNum(e.target.value),
                            ...(isCompose && { container: undefined }),
                          })
                        }
                        className={cn(monoInput, isCompose && p.host == null && "border-destructive")}
                      />
                      <Checkbox
                        checked={Boolean(p.udp)}
                        onCheckedChange={(v) => setP({ udp: v === true || undefined })}
                        aria-label="UDP"
                      />
                      <Button
                        type="button"
                        variant="ghost"
                        size="icon-xs"
                        aria-label="移除端口"
                        onClick={() => updatePorts(ports.filter((_, j) => j !== i))}
                      >
                        <Trash2Icon className="size-3.5 text-muted-foreground" />
                      </Button>
                    </div>
                  );
                })}
              </div>
            )}

            {!isCompose && (
              <div className="px-5 py-3 space-y-2">
                <div className="flex items-center justify-between gap-3 min-h-8">
                  <span className="text-body">局域网地址</span>
                  <Segmented
                    value={draft.lan == null ? "inherit" : String(draft.lan)}
                    onChange={(v) =>
                      set({
                        lan: v === "inherit" ? undefined : v === "true",
                      })
                    }
                    options={[
                      ["inherit", "跟服务器"],
                      ["true", "必绑"],
                      ["false", "不绑"],
                    ]}
                  />
                </div>
                {draft.lan !== false && serverLanAddrs.length > 0 && (
                  <div className="flex flex-wrap justify-end gap-1.5 font-mono text-meta text-muted-foreground">
                    {serverLanAddrs.map((ip) => (
                      <span key={ip} className="rounded border px-1.5">
                        {ip}
                      </span>
                    ))}
                  </div>
                )}
              </div>
            )}

            <Line label="外网出口">
              <AppSelect
                ariaLabel="外网出口"
                value={draft.use_egress ? "default" : "off"}
                onValueChange={(v) => set({ use_egress: v === "default" ? true : undefined })}
                className="w-48"
                options={[
                  { value: "off", label: "不走出口" },
                  { value: "default", label: "经服务器默认出口" },
                ]}
              />
            </Line>
          </Panel>
        </section>

        {/* 环境变量 */}
        <section id="svc-sec-env" className={FORM_SECTION}>
          <SectionTitle
            action={
              <span className="inline-flex flex-wrap items-center gap-2">
                {targetPicker}
                <Button
                  type="button"
                  variant="ghost"
                  size="sm"
                  className="text-muted-foreground"
                  onClick={() => setEnvMode((m) => (m === "kv" ? "text" : "kv"))}
                >
                  {envMode === "kv" ? "粘贴 .env" : "逐行编辑"}
                </Button>
                {envMode === "kv" && (
                  <Button
                    type="button"
                    variant="ghost"
                    size="sm"
                    className="text-muted-foreground"
                    onClick={() => syncEnvRows([...envRows, { key: "", value: "" }])}
                  >
                    <PlusIcon className="size-3.5" />
                    添加变量
                  </Button>
                )}
              </span>
            }
          >
            环境变量
          </SectionTitle>
          <Panel className="divide-y text-body">
            <div className="p-5 space-y-2">
              {envMode === "kv" ? (
                <KvRows
                  rows={envRows}
                  onChange={syncEnvRows}
                  keyPlaceholder="KEY"
                  valuePlaceholder="值，或输入 [[ 引用"
                  secretRefs
                  addLabel=""
                  emptyText="还没有环境变量"
                />
              ) : (
                <div className="space-y-1.5">
                  <label className="sr-only" htmlFor="service-env">
                    环境变量
                  </label>
                  <CodeEditor
                    id="service-env"
                    lang="env"
                    secrets
                    className="min-h-32"
                    placeholder={"KEY=value\nTOKEN=[[MY_SECRET]]"}
                    value={envText}
                    onChange={syncEnvText}
                  />
                </div>
              )}
            </div>
          </Panel>
        </section>

        {/* 配置文件 */}
        <section id="svc-sec-files" className={FORM_SECTION}>
          <SectionTitle
            action={
              <Button
                type="button"
                variant="ghost"
                size="sm"
                className="text-muted-foreground"
                onClick={() => {
                  const next = [...files, { path: "/etc/app/config.yaml", content: "" }];
                  set({ files: next });
                  setCfgIdx(next.length - 1);
                }}
              >
                <PlusIcon className="size-3.5" />
                文件
              </Button>
            }
          >
            配置文件
          </SectionTitle>
          <ConfigFiles
            files={files}
            selectedIdx={cfgIdx}
            onSelectIdx={setCfgIdx}
            onChange={(next) => set({ files: next.length ? next : undefined })}
          />
          {!files.every((f) => filePathOk(f.path)) && (
            <p className="mt-2 text-meta text-destructive">
              配置文件路径必须为容器内绝对路径且不能重复
            </p>
          )}
        </section>

        {/* 资源上限 */}
        <section id="svc-sec-limits" className={FORM_SECTION}>
          <SectionTitle
            action={
              <span className="inline-flex flex-wrap items-center gap-2">
                {isCompose && composeInfo.services.length > 1 && (
                  <Segmented
                    value={component}
                    onChange={(v) => {
                      setSelectedComponent(v);
                      setLimitText(null);
                    }}
                    options={composeInfo.services.map((c) => [c, c] as [string, string])}
                  />
                )}
                {((isCompose && usage?.memory_peak) || peakMemBytes > 0) && (
                  <Button
                    type="button"
                    variant="ghost"
                    size="sm"
                    className="text-muted-foreground"
                    onClick={fillSuggestedLimits}
                  >
                    按近 7 天峰值填充
                  </Button>
                )}
              </span>
            }
          >
            资源上限
          </SectionTitle>
          <Panel className="p-5">
            <LimitsFields
              value={inputs}
              disabled={isCompose && !component}
              onChange={updateLimits}
              peakMem={
                isCompose
                  ? usage?.memory_peak != null
                    ? bytes(usage.memory_peak)
                    : undefined
                  : peakMemBytes > 0
                    ? bytes(peakMemBytes)
                    : undefined
              }
              peakCpu={
                isCompose
                  ? usage?.cpu_peak != null
                    ? `${usage.cpu_peak.toFixed(1)}%`
                    : undefined
                  : peakCpuPct > 0
                    ? `${peakCpuPct.toFixed(1)}%`
                    : undefined
              }
            />
          </Panel>
        </section>

        {/* 更新与重启 */}
        <section id="svc-sec-auto" className={FORM_SECTION}>
          <SectionTitle>更新与重启</SectionTitle>
          <Panel className="divide-y text-body">
            {canAutoUpdate && (
              <>
                <Line label="自动更新">
                  <div className="flex items-center gap-3">
                    {draft.auto_update && (
                      <AppSelect
                        ariaLabel="自动更新策略"
                        value={draft.auto_update_policy ?? "digest"}
                        onValueChange={(v) =>
                          set({
                            auto_update_policy: v as ServiceSpec["auto_update_policy"],
                          })
                        }
                        className="w-40"
                        options={[
                          { value: "digest", label: "只跟当前标签" },
                          { value: "patch", label: "到补丁版本" },
                          { value: "minor", label: "到小版本" },
                        ]}
                      />
                    )}
                    <Switch
                      checked={Boolean(draft.auto_update)}
                      onCheckedChange={(checked) =>
                        set({ auto_update: checked ? true : undefined })
                      }
                      aria-label="自动更新"
                    />
                  </div>
                </Line>
                {draft.auto_update && (
                  <>
                    <Line label="有数据也自动更新">
                      <Switch
                        checked={Boolean(draft.auto_update_allow_stateful)}
                        onCheckedChange={(v) =>
                          set({
                            auto_update_allow_stateful: v ? true : undefined,
                          })
                        }
                        aria-label="有数据也自动更新"
                      />
                    </Line>
                    <Line label="更新前先自动备份">
                      <Switch
                        checked={Boolean(draft.auto_update_backup)}
                        onCheckedChange={(v) =>
                          set({ auto_update_backup: v ? true : undefined })
                        }
                        aria-label="更新前先自动备份"
                      />
                    </Line>
                  </>
                )}
              </>
            )}
            {showUpdateIgnore && (
              <>
                <Line label="忽略更新">
                  <AppSelect
                    ariaLabel="忽略更新"
                    value={wholeIgnoreScope ?? "none"}
                    onValueChange={(v) =>
                      set({
                        update_ignore: setServiceWideIgnore(
                          draft.update_ignore,
                          draft.source,
                          v === "none" ? null : (v as UpdateIgnoreScope),
                          allIgnoreImageNames,
                        ),
                      })
                    }
                    className="w-40"
                    options={
                      build
                        ? [
                            { value: "none", label: "正常提醒" },
                            { value: "all", label: "忽略全部更新" },
                          ]
                        : [
                            { value: "none", label: "正常提醒" },
                            { value: "major", label: "忽略大版本" },
                            { value: "all", label: "忽略全部更新" },
                          ]
                    }
                  />
                </Line>
                {isCompose &&
                  ignoreImages.length > 1 &&
                  wholeIgnoreScope !== "all" && (
                    <div className="px-5 py-3 space-y-2.5">
                      <div className="text-meta text-muted-foreground">按容器忽略</div>
                      <div className="space-y-2">
                        {ignoreImages.map((entry) => {
                          const direct = directImageIgnoreScope(
                            ignoreRules,
                            entry.image,
                            allIgnoreImageNames,
                          );
                          const value =
                            wholeIgnoreScope === "major"
                              ? direct === "all"
                                ? "all"
                                : "none"
                              : (direct ?? "none");
                          const label = entry.containers.join(" / ") || entry.image;
                          return (
                            <div
                              key={entry.image}
                              className="flex flex-wrap sm:flex-nowrap items-center justify-between gap-2"
                            >
                              <div className="min-w-0 flex-1">
                                <div className="font-medium truncate">{label}</div>
                                {entry.containers.length > 0 && (
                                  <div
                                    className="font-mono text-meta text-muted-foreground truncate"
                                    title={entry.image}
                                  >
                                    {entry.image}
                                  </div>
                                )}
                              </div>
                              <AppSelect
                                ariaLabel={`忽略 ${label} 更新`}
                                value={value}
                                onValueChange={(v) =>
                                  set({
                                    update_ignore: setContainerImageIgnore(
                                      draft.update_ignore,
                                      entry.image,
                                      allIgnoreImageNames,
                                      v === "none" ? null : (v as UpdateIgnoreScope),
                                    ),
                                  })
                                }
                                className="w-44 shrink-0"
                                options={
                                  wholeIgnoreScope === "major"
                                    ? [
                                        { value: "none", label: "跟随整服务（忽略大版本）" },
                                        { value: "all", label: "忽略全部更新" },
                                      ]
                                    : [
                                        { value: "none", label: "正常提醒" },
                                        { value: "major", label: "忽略大版本" },
                                        { value: "all", label: "忽略全部更新" },
                                      ]
                                }
                              />
                            </div>
                          );
                        })}
                      </div>
                    </div>
                  )}
                {extraIgnoreRules.length > 0 && (
                  <div className="px-5 py-3 space-y-2">
                    <div className="text-meta text-muted-foreground">其他忽略规则</div>
                    <div className="space-y-1.5">
                      {extraIgnoreRules.map((rule) => (
                        <div
                          key={rule.image}
                          className="flex items-center justify-between gap-2"
                        >
                          <div className="flex items-center gap-2 min-w-0">
                            <span
                              className="font-mono text-meta truncate"
                              title={rule.image}
                            >
                              {rule.image}
                            </span>
                            <Tag>{rule.scope === "all" ? "全部" : "大版本"}</Tag>
                          </div>
                          <Button
                            type="button"
                            variant="ghost"
                            size="xs"
                            className="text-muted-foreground shrink-0"
                            onClick={() =>
                              set({
                                update_ignore: setUpdateIgnoreRule(
                                  draft.update_ignore,
                                  rule.image,
                                  null,
                                ),
                              })
                            }
                          >
                            移除
                          </Button>
                        </div>
                      ))}
                    </div>
                  </div>
                )}
              </>
            )}
            <Line label="崩溃后停止自动拉起">
              <Switch
                checked={Boolean(draft.crash_guard)}
                onCheckedChange={(v) => set({ crash_guard: v ? true : undefined })}
                aria-label="崩溃后停止自动拉起"
              />
            </Line>
            <Line label="定时重启">
              <span className="flex items-center gap-3">
                {restartHuman && (
                  <span className="text-meta text-muted-foreground">{restartHuman}</span>
                )}
                <Input
                  id="svc-restart-cron"
                  className={cn(monoInput, "w-48")}
                  placeholder="0 4 * * *"
                  value={restartCron}
                  onChange={(e) => {
                    const val = e.target.value;
                    set({
                      restart_schedule: val.trim()
                        ? {
                            cron: val,
                            skip_if_stopped:
                              draft.restart_schedule?.skip_if_stopped ?? true,
                          }
                        : undefined,
                    });
                  }}
                />
              </span>
            </Line>
            {restartCron.trim() && (
              <Line label="服务已停止时跳过本次重启">
                <Switch
                  checked={draft.restart_schedule?.skip_if_stopped ?? true}
                  onCheckedChange={(v) =>
                    set({
                      restart_schedule: {
                        cron: restartCron,
                        skip_if_stopped: v === true,
                      },
                    })
                  }
                  aria-label="服务已停止时跳过本次重启"
                />
              </Line>
            )}
            <div className="px-5 py-3 flex flex-wrap gap-2 text-body">
              <Button
                type="button"
                variant="outline"
                size="sm"
                onClick={() => setParams({ tab: "metrics" })}
              >
                配置健康检查
              </Button>
              <Button
                type="button"
                variant="outline"
                size="sm"
                onClick={() => setParams({ tab: "data", sub: "backup" })}
              >
                配置自动备份
              </Button>
            </div>
          </Panel>
        </section>

        {/* 高级（默认收起） */}
        <section id="svc-sec-adv" className={FORM_SECTION}>
          <button
            type="button"
            onClick={() => setAdvOpen((o) => !o)}
            className="mb-2.5 flex items-center gap-1 min-h-8 text-body font-medium text-muted-foreground hover:text-foreground cursor-pointer"
          >
            <ChevronRightIcon
              className={cn("size-4 transition-transform", advOpen && "rotate-90")}
            />
            高级
          </button>
          {advOpen && (
            <Panel className="divide-y text-body">
              <div className="p-5">
                <Field label="部署前初始化命令（init_cmd）" htmlFor="service-init-cmd">
                  <Input
                    id="service-init-cmd"
                    className={monoInput}
                    placeholder="alembic upgrade head"
                    value={draft.init_cmd ?? ""}
                    onChange={(e) => set({ init_cmd: e.target.value || undefined })}
                  />
                </Field>
              </div>
              <Line label="启动等待超时秒数">
                <Input
                  id="service-start-timeout"
                  type="number"
                  min={5}
                  placeholder="120"
                  className={cn(monoInput, "w-28 text-right")}
                  value={draft.start_timeout_secs?.toString() ?? ""}
                  onChange={(e) =>
                    set({
                      start_timeout_secs: e.target.value
                        ? Number(e.target.value)
                        : undefined,
                    })
                  }
                />
              </Line>
              <Line label="优雅停机等待秒数">
                <Input
                  id="service-stop-grace"
                  type="number"
                  min={1}
                  max={600}
                  placeholder="默认"
                  className={cn(monoInput, "w-28 text-right")}
                  value={draft.stop_grace_secs?.toString() ?? ""}
                  onChange={(e) =>
                    set({
                      stop_grace_secs: e.target.value
                        ? Number(e.target.value)
                        : undefined,
                    })
                  }
                />
              </Line>
              <Line label="允许引用自身运行信息">
                <Switch
                  checked={Boolean(draft.self_refs)}
                  onCheckedChange={(v) => set({ self_refs: v ? true : undefined })}
                  aria-label="允许引用自身运行信息"
                />
              </Line>
            </Panel>
          )}
        </section>

        {/* 危险操作 */}
        <section id="svc-sec-danger" className={FORM_SECTION}>
          <SectionTitle>危险操作</SectionTitle>
          <Panel className="border-destructive/30 divide-y text-body">
            <Line label={svc.spec.stopped ? "启动服务" : "停止服务"}>
              <Button
                type="button"
                variant="outline"
                size="sm"
                onClick={() => actions.setStopped(svc, !svc.spec.stopped)}
              >
                {svc.spec.stopped ? "启动" : "停止"}
              </Button>
            </Line>
            <Line label="迁移到其他服务器">
              <Button
                type="button"
                variant="outline"
                size="sm"
                onClick={() => actions.move(svc)}
              >
                迁移
              </Button>
            </Line>
            <Line label="删除服务">
              <Button
                type="button"
                variant="destructive"
                size="sm"
                onClick={() => actions.remove(svc.name)}
              >
                删除
              </Button>
            </Line>
          </Panel>
        </section>
      </AnchorSettingsLayout>
    </div>
  );
}
