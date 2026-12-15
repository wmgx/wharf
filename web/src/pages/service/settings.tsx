import { useEffect, useMemo, useState } from "react";
import { useLocation, useSearchParams } from "react-router-dom";
import { DownloadIcon, RefreshCwIcon } from "lucide-react";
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
import { ComposeField, MirrorHint, composePorts, parseCompose } from "@/components/compose";
import { Field, Line, PortsEditor, formatEnv, parseEnv, portsFor } from "@/components/fields";
import { Panel, Row, Rows } from "@/components/kit";
import { bytes } from "@/components/metrics";
import { Button } from "@/components/ui/button";
import { Checkbox } from "@/components/ui/checkbox";
import { Input } from "@/components/ui/input";
import { Switch } from "@/components/ui/switch";
import { cleanHow, howOf, type BuildHow } from "@/lib/build-how";
import { useStatus } from "@/status";
import type {
  Limits,
  PortSpec,
  ServiceComposeExport,
  ServiceRenderView,
  ServiceSpec,
  ServiceView,
  UsageRow,
} from "@/types";
import { ConfigFiles, filePathOk } from "./config-files";
import { Repack } from "./repack";
import { importText } from "./status-text";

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

  const [env, setEnv] = useState(formatEnv(draft.env));
  const [ports, setPorts] = useState<PortSpec[]>(() =>
    isCompose && !draft.ports?.length
      ? composePorts(composeInfo)
      : (draft.ports ?? []),
  );
  const [how, setHow] = useState<BuildHow>(howOf(build));
  const [repackOpen, setRepackOpen] = useState(false);

  const saved = svc.spec;
  const savedEnv = formatEnv(saved.env);
  const savedPorts = JSON.stringify(saved.ports ?? []);
  const savedHow = JSON.stringify(
    howOf("build" in saved.source ? saved.source.build : null),
  );

  useEffect(() => {
    if (!dirty(["env"])) setEnv(savedEnv);
  }, [dirty, savedEnv]);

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
    isCompose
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
    const pids = parsedNum(next.pids);
    const limits: Limits = {
      memory_mb: suggestedMem,
      cpu_milli: Math.round(suggestedCpu * 1000),
      pids,
    };
    if (!isCompose) {
      set({ limits });
    } else if (component) {
      const container_limits = {
        ...draft.container_limits,
        [component]: limits,
      };
      set({
        container_limits,
        ...(component === legacyTarget ? { limits: undefined } : {}),
      });
    }
  };

  const files = draft.files ?? [];

  const sections: AnchorSection[] = [
    {
      id: "svc-sec-basic",
      label: "基础信息",
      dirty: dirty(["display_name", "group", "hidden"]),
    },
    { id: "svc-sec-source", label: "部署来源", dirty: dirty(["source"]) },
    {
      id: "svc-sec-net",
      label: "端口与网络",
      dirty: dirty(["ports", "lan", "use_egress"]),
    },
    {
      id: "svc-sec-env",
      label: "环境变量",
      dirty: dirty(["container", "env", "self_refs"]),
    },
    { id: "svc-sec-files", label: "配置文件", dirty: dirty(["files"]) },
    {
      id: "svc-sec-limits",
      label: "资源上限与启动",
      dirty: dirty([
        "limits",
        "container_limits",
        "init_cmd",
        "start_timeout_secs",
        "stop_grace_secs",
        "crash_guard",
      ]),
    },
    {
      id: "svc-sec-auto",
      label: "更新与重启计划",
      dirty: dirty([
        "auto_update",
        "auto_update_policy",
        "auto_update_allow_stateful",
        "auto_update_backup",
        "restart_schedule",
      ]),
    },
    { id: "svc-sec-render", label: "渲染预览与导出" },
    { id: "svc-sec-danger", label: "危险操作" },
  ];

  const restartCron = draft.restart_schedule?.cron ?? "";
  const canAutoUpdate =
    ((isImage && !source.image.includes("@")) ||
      Boolean(build?.git) ||
      (isCompose &&
        composeInfo.images.some(
          (i) => !i.includes("@") && !i.includes("$"),
        ))) &&
    true;

  return (
    <AnchorSettingsLayout
      sections={sections}
      initialActive={initialSection}
    >
      {repackOpen && (
        <Repack svc={svc} onClose={() => setRepackOpen(false)} />
      )}

      <section id="svc-sec-basic" className={FORM_SECTION}>
        <SectionTitle>基础信息</SectionTitle>
        <Panel className="divide-y">
          <div className="grid gap-3 p-5 sm:grid-cols-2">
            <Field label="展示名称" htmlFor="svc-display-name">
              <Input
                id="svc-display-name"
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
                placeholder="例如 apps"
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
        </Panel>
      </section>

      <section id="svc-sec-source" className={FORM_SECTION}>
        <SectionTitle>部署来源</SectionTitle>
        <Panel className="grid gap-3 p-5">
          {isImage ? (
            <Field label="镜像" htmlFor="service-image">
              <Input
                id="service-image"
                className="font-mono"
                value={source.image}
                onChange={(e) => set({ source: { image: e.target.value } })}
              />
            </Field>
          ) : isCompose ? (
            <details className="min-w-0 text-body" open={initialSection === "svc-sec-source" || undefined}>
              <summary className="cursor-pointer">
                <span className="font-mono">compose.yaml</span>
                <span className="ml-2 text-meta text-muted-foreground">
                  {composeInfo.services.length} 个服务 · {composeInfo.volumes.length} 处挂载
                </span>
                {composeInfo.errors.length > 0 && <span className="ml-2 text-meta text-destructive">语法有误</span>}
              </summary>
              <label className="sr-only" htmlFor="service-compose">compose.yaml</label>
              <div className="mt-3 grid gap-2">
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
            </details>
          ) : build?.git ? (
            <div className="grid gap-3 sm:grid-cols-[minmax(0,1fr)_9rem]">
              <Field label="Git 仓库" htmlFor="service-repo">
                <Input
                  id="service-repo"
                  className="font-mono"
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
              <Field label="分支 / 标签" htmlFor="service-ref">
                <Input
                  id="service-ref"
                  className="font-mono"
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
            </div>
          ) : (
            build && (
              <div className="flex flex-wrap items-center gap-2 text-body">
                <span>
                  代码包{" "}
                  <code className="font-mono text-xs">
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

          {(isImage || isCompose) && (
            <MirrorHint
              server={status?.servers.find((s) => s.name === svc.spec.server)}
              images={isImage ? [source.image] : composeInfo.images}
            />
          )}

          {isCompose &&
            composeInfo.images.filter(
              (i) => !i.includes("@") && !i.includes("$"),
            ).length > 1 && (
              <details className="space-y-1.5 border-t pt-2 text-body">
                <summary className="cursor-pointer">逐个检查镜像更新</summary>
                {composeInfo.images
                  .filter((i) => !i.includes("@") && !i.includes("$"))
                  .map((image) => (
                    <div
                      key={image}
                      className="flex items-center justify-between gap-2"
                    >
                      <span className="min-w-0 break-all font-mono text-xs">
                        {image}
                      </span>
                      <Button
                        type="button"
                        variant="outline"
                        size="xs"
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
                  ))}
              </details>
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

      <section id="svc-sec-net" className={FORM_SECTION}>
        <SectionTitle>端口与网络</SectionTitle>
        <Panel className="divide-y">
          <div className="grid gap-3 p-5">
            {!isCompose && (
              <Field label="局域网绑定" htmlFor="service-lan">
                <AppSelect
                  ariaLabel="局域网绑定"
                  className="h-9 w-full sm:w-64"
                  value={draft.lan == null ? "inherit" : String(draft.lan)}
                  onValueChange={(v) =>
                    set({
                      lan: v === "inherit" ? undefined : v === "true",
                    })
                  }
                  options={[
                    { value: "inherit", label: "继承服务器" },
                    { value: "true", label: "启用" },
                    { value: "false", label: "关闭" },
                  ]}
                />
              </Field>
            )}
            <PortsEditor
              ports={ports}
              compose={isCompose}
              onChange={(value) => {
                setPorts(value);
                set({ ports: portsFor(value, isCompose) });
              }}
            />
          </div>
          <Line label="外网出口">
            <div className="flex items-center gap-2">
              <span className="text-meta text-muted-foreground">经服务器默认出口访问</span>
              <Switch
                checked={Boolean(draft.use_egress)}
                onCheckedChange={(v) => set({ use_egress: v ? true : undefined })}
                aria-label="外网出口"
              />
            </div>
          </Line>
        </Panel>
      </section>

      <section id="svc-sec-env" className={FORM_SECTION}>
        <SectionTitle>环境变量</SectionTitle>
        <Panel className="divide-y">
          <div className="grid gap-3 p-5">
            {isCompose && composeInfo.services.length > 1 && (
              <Field label="作用的容器" htmlFor="service-container">
                <AppSelect
                  ariaLabel="作用的容器"
                  className="h-9 w-full sm:w-64"
                  value={draft.container ?? "__none__"}
                  onValueChange={(v) =>
                    set({ container: v === "__none__" ? undefined : v })
                  }
                  options={[
                    { value: "__none__", label: "选择容器" },
                    ...composeInfo.services.map((c) => ({ value: c, label: c })),
                  ]}
                />
              </Field>
            )}
            <Field
              label={
                isCompose
                  ? "注入到目标容器的环境变量（勿与 compose 已有键重复）"
                  : undefined
              }
              htmlFor="service-env"
            >
              <CodeEditor
                id="service-env"
                lang="env"
                secrets
                className="min-h-32"
                placeholder={"KEY=value\nTOKEN=[[MY_SECRET]]"}
                value={env}
                onChange={(value) => {
                  setEnv(value);
                  set({ env: parseEnv(value) });
                }}
              />
            </Field>
          </div>
          <Line label="允许配置中引用自身端口地址">
            <Switch
              checked={Boolean(draft.self_refs)}
              onCheckedChange={(v) => set({ self_refs: v ? true : undefined })}
              aria-label="允许配置中引用自身端口地址"
            />
          </Line>
        </Panel>
      </section>

      <section id="svc-sec-files" className={FORM_SECTION}>
        <SectionTitle>配置文件</SectionTitle>
        <Panel className="p-5 space-y-2">
          <ConfigFiles
            files={files}
            onChange={(next) =>
              set({ files: next.length ? next : undefined })
            }
          />
          {!files.every((f) => filePathOk(f.path)) && (
            <p className="text-meta text-destructive">
              配置文件路径必须为容器内绝对路径且不能重复
            </p>
          )}
        </Panel>
      </section>

      <section id="svc-sec-limits" className={FORM_SECTION}>
        <SectionTitle
          action={
            ((isCompose && usage?.memory_peak) || peakMemBytes > 0) ? (
              <Button
                type="button"
                variant="ghost"
                size="sm"
                className="text-muted-foreground"
                onClick={fillSuggestedLimits}
              >
                按近 7 天峰值填充推荐上限
              </Button>
            ) : undefined
          }
        >
          资源上限与启动行为
        </SectionTitle>
        <Panel className="divide-y">
          <div className="grid gap-3 p-5 sm:grid-cols-2">
          {isCompose && (
            <div className="sm:col-span-2">
              <Field label="目标容器" htmlFor="limits-component">
                <AppSelect
                  ariaLabel="目标容器"
                  className="h-9 w-full sm:w-64"
                  value={component}
                  onValueChange={(v) => {
                    setSelectedComponent(v);
                    setLimitText(null);
                  }}
                  options={composeInfo.services.map((c) => ({ value: c, label: c }))}
                />
              </Field>
            </div>
          )}
          <Field label="内存（MB）" htmlFor="service-memory">
            <Input
              id="service-memory"
              type="number"
              min={32}
              step={1}
              value={inputs.memory}
              disabled={isCompose && !component}
              onChange={(e) => updateLimits("memory", e.target.value)}
            />
            {isCompose ? (
              <span className="text-meta text-muted-foreground">
                近 7 天最高{" "}
                {usage?.memory_peak == null ? "—" : bytes(usage.memory_peak)}
              </span>
            ) : (
              peakMemBytes > 0 && (
                <span className="text-meta text-muted-foreground">
                  近 7 天最高 {bytes(peakMemBytes)}
                </span>
              )
            )}
          </Field>
          <Field label="CPU（核）" htmlFor="service-cpu">
            <Input
              id="service-cpu"
              type="number"
              min={0.01}
              step={0.01}
              value={inputs.cpu}
              disabled={isCompose && !component}
              onChange={(e) => updateLimits("cpu", e.target.value)}
            />
          </Field>
          <Field label="PID 上限" htmlFor="service-pids">
            <Input
              id="service-pids"
              type="number"
              min={1}
              step={1}
              value={inputs.pids}
              disabled={isCompose && !component}
              onChange={(e) => updateLimits("pids", e.target.value)}
            />
          </Field>
          <Field label="启动等待超时（秒）" htmlFor="service-start-timeout">
            <Input
              id="service-start-timeout"
              type="number"
              min={5}
              placeholder="默认 120"
              value={draft.start_timeout_secs?.toString() ?? ""}
              onChange={(e) =>
                set({
                  start_timeout_secs: e.target.value
                    ? Number(e.target.value)
                    : undefined,
                })
              }
            />
          </Field>
          <Field label="优雅停机等待（秒）" htmlFor="service-stop-grace">
            <Input
              id="service-stop-grace"
              type="number"
              min={1}
              max={600}
              placeholder="默认使用 Docker 默认值"
              value={draft.stop_grace_secs?.toString() ?? ""}
              onChange={(e) =>
                set({
                  stop_grace_secs: e.target.value
                    ? Number(e.target.value)
                    : undefined,
                })
              }
            />
          </Field>
          <div className="sm:col-span-2">
              <Field label="部署前初始化命令（init_cmd）" htmlFor="service-init-cmd">
                <Input
                  id="service-init-cmd"
                  className="font-mono"
                  placeholder="例如 alembic upgrade head"
                  value={draft.init_cmd ?? ""}
                  onChange={(e) =>
                    set({ init_cmd: e.target.value || undefined })
                  }
                />
              </Field>
            </div>
          </div>
          <Line label="崩溃保护（连续崩溃自动停机）">
            <Switch
              checked={Boolean(draft.crash_guard)}
              onCheckedChange={(v) => set({ crash_guard: v ? true : undefined })}
              aria-label="崩溃保护"
            />
          </Line>
        </Panel>
      </section>

      <section id="svc-sec-auto" className={FORM_SECTION}>
        <SectionTitle>自动更新与定时重启</SectionTitle>
        <Panel className="divide-y">
          {canAutoUpdate && (
            <>
              <Line label="每日凌晨自动更新">
                <div className="flex items-center gap-2">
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
                    aria-label="每日凌晨自动更新"
                  />
                </div>
              </Line>
              {draft.auto_update && (
                <div className="px-5 py-3 grid gap-2">
                  <label className="flex items-center gap-2 text-body cursor-pointer">
                    <Checkbox
                      checked={Boolean(draft.auto_update_allow_stateful)}
                      onCheckedChange={(v) =>
                        set({
                          auto_update_allow_stateful: v ? true : undefined,
                        })
                      }
                    />
                    允许带数据卷的服务自动更新（不自动回滚）
                  </label>
                  <label className="flex items-center gap-2 text-body cursor-pointer">
                    <Checkbox
                      checked={Boolean(draft.auto_update_backup)}
                      onCheckedChange={(v) =>
                        set({ auto_update_backup: v ? true : undefined })
                      }
                    />
                    更新前先自动备份，备份失败则中止更新
                  </label>
                </div>
              )}
            </>
          )}
          <div className="p-5 grid gap-2 sm:grid-cols-2">
            <Field label="定时重启 Cron（留空不定时重启）" htmlFor="svc-restart-cron">
              <Input
                id="svc-restart-cron"
                className="font-mono"
                placeholder="例如 0 4 * * *"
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
            </Field>
            {restartCron.trim() && (
              <div className="flex items-end pb-1.5">
                <label className="flex items-center gap-2 text-body cursor-pointer">
                  <Checkbox
                    checked={draft.restart_schedule?.skip_if_stopped ?? true}
                    onCheckedChange={(v) =>
                      set({
                        restart_schedule: {
                          cron: restartCron,
                          skip_if_stopped: v === true,
                        },
                      })
                    }
                  />
                  服务已停止时跳过本次重启
                </label>
              </div>
            )}
          </div>
          <div className="px-5 py-3 flex flex-wrap gap-2 text-body">
            <Button
              type="button"
              variant="outline"
              size="sm"
              onClick={() => setParams({ tab: "metrics" })}
            >
              到监控页配置健康检查
            </Button>
            <Button
              type="button"
              variant="outline"
              size="sm"
              onClick={() => setParams({ tab: "data", sub: "backup" })}
            >
              到数据页配置自动备份
            </Button>
          </div>
        </Panel>
      </section>

      <section id="svc-sec-render" className={FORM_SECTION}>
        <SectionTitle
          action={
            <div className="flex flex-wrap gap-1.5">
              <Button
                type="button"
                variant="ghost"
                size="sm"
                className="text-muted-foreground"
                disabled={renderLoading}
                onClick={() => void loadRender()}
              >
                <RefreshCwIcon className="size-3.5" />
                {renderView ? "刷新渲染" : "查看后端实际渲染"}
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
          }
        >
          渲染预览与导出
        </SectionTitle>
        {renderView ? (
          <CodeBlock
            title={`后端实际渲染 (${renderView.server}) · 密钥已脱敏`}
            lang="yaml"
            code={renderView.compose}
            maxHeightClass="max-h-72"
          />
        ) : (
          <Panel className="p-5 text-body text-muted-foreground">
            点击上方按钮查看当前已保存配置的实际 Compose 渲染结果。
          </Panel>
        )}
      </section>

      <section id="svc-sec-danger" className={FORM_SECTION}>
        <SectionTitle>危险操作</SectionTitle>
        <Panel className="border-destructive/30">
          <Rows>
            <Row>
              <div className="flex-1">
                <div>{svc.spec.stopped ? "启动服务" : "停止服务"}</div>
                <div className="text-meta text-muted-foreground">
                  {svc.spec.stopped
                    ? "按当前已保存配置重新拉起容器。"
                    : "保留容器但停止运行，域名将暂时不可访问。"}
                </div>
              </div>
              <Button
                type="button"
                variant="outline"
                onClick={() =>
                  actions.setStopped(svc, !svc.spec.stopped)
                }
              >
                {svc.spec.stopped ? "启动" : "停止"}
              </Button>
            </Row>
            <Row>
              <div className="flex-1">
                <div>迁移到其他服务器</div>
                <div className="text-meta text-muted-foreground">
                  同步数据并在新服务器启动，域名入口自动切流。
                </div>
              </div>
              <Button
                type="button"
                variant="outline"
                onClick={() => actions.move(svc)}
              >
                迁移
              </Button>
            </Row>
            <Row>
              <div className="flex-1">
                <div>删除服务</div>
                <div className="text-meta text-muted-foreground">
                  停止容器并移除绑定域名（数据目录默认保留；不可逆操作不提供自动回滚）。
                </div>
              </div>
              <Button
                type="button"
                variant="destructive"
                onClick={() => actions.remove(svc.name)}
              >
                删除
              </Button>
            </Row>
          </Rows>
        </Panel>
        <details className="mt-4 text-meta">
          <summary className="cursor-pointer text-muted-foreground">
            查看原始配置 JSON
          </summary>
          <div className="mt-2">
            <CodeBlock
              lang="json"
              code={JSON.stringify(svc.spec, null, 2)}
              maxHeightClass="max-h-72"
            />
          </div>
        </details>
      </section>
    </AnchorSettingsLayout>
  );
}
