import { useEffect, useMemo, useState } from "react";
import { createPortal } from "react-dom";
import { useLocation, useSearchParams } from "react-router-dom";
import { toast } from "sonner";
import { api, usePoll } from "@/api";
import { useActions } from "@/components/actions";
import { AnchorSettingsLayout } from "@/components/AnchorSettingsLayout";
import { composePorts, parseCompose } from "@/components/compose";
import { formatEnv, parseEnv, portsFor } from "@/components/fields";
import { howOf, type BuildHow } from "@/lib/build-how";
import {
  extraUpdateIgnoreRules,
  serviceCheckableImages,
  wholeServiceIgnoreScope,
} from "@/lib/serviceUpdates";
import { cronText } from "@/pages/tasks/model";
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
import { Repack } from "./repack";
import {
  type ViewMode,
  type EnvMode,
  type EnvRow,
  envRowsFrom,
  envObjFrom,
  parsedNum,
  settingsSections,
} from "./settings/helpers";
import { TopTools, GeneratedDialog, CodePanel } from "./settings/code";
import { SourceSection } from "./settings/source";
import { BasicSection, AdvancedSection, DangerSection } from "./settings/general";
import { NetworkSection } from "./settings/network";
import { EnvironmentSection, FilesSection } from "./settings/environment";
import { LimitsSection } from "./settings/limits";
import { UpdatesSection } from "./settings/updates";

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

  const [viewMode, setViewMode] = useState<ViewMode>("form");
  const [codeTab, setCodeTab] = useState<string>("json");
  const [jsonEdit, setJsonEdit] = useState<{ text: string; err: string | null } | null>(null);
  const [genOpen, setGenOpen] = useState(false);

  const [envMode, setEnvMode] = useState<EnvMode>("kv");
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
          <TopTools {...{ openGeneratedDialog, viewMode, setViewMode, setJsonEdit }} />,
          toolsEl,
        )
      : null;

  const genDialog = (
    <GeneratedDialog
      {...{
        svc, genOpen, setGenOpen, renderLoading, renderView, loadRender, exportCompose,
      }}
    />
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
        <CodePanel
          {...{
            svc, set, isCompose, compose, composeInfo, files, activeTab, setCodeTab,
            jsonVal, jsonEdit, setJsonEdit, handleJsonChange, exportCompose,
          }}
        />
      </div>
    );
  }

  const sections = settingsSections(isImage, isCompose, dirty);

  const sourceTitle = isImage ? "镜像" : isCompose ? "compose.yaml" : "代码";

  return (
    <div className="space-y-4">
      {genDialog}
      {topTools}
      {repackOpen && <Repack svc={svc} onClose={() => setRepackOpen(false)} />}

      <AnchorSettingsLayout sections={sections} initialActive={initialSection}>
        {/* 部署来源 */}
        <SourceSection
          {...{
            svc, set, actions, status, sourceTitle, source, isImage, isCompose, compose,
            composeInfo, build, setRepackOpen, how, setHow,
          }}
        />

        {/* 基础信息 */}
        <BasicSection {...{ svc, draft, set, status }} />

        {/* 端口与网络 */}
        <NetworkSection {...{ draft, set, isCompose, ports, updatePorts, serverLanAddrs }} />

        {/* 环境变量 */}
        <EnvironmentSection
          {...{
            draft, set, isCompose, composeInfo, envMode, setEnvMode, envRows, envText,
            syncEnvRows, syncEnvText,
          }}
        />

        {/* 配置文件 */}
        <FilesSection {...{ set, files, cfgIdx, setCfgIdx }} />

        {/* 资源上限 */}
        <LimitsSection
          {...{
            isCompose, composeInfo, component, setSelectedComponent, setLimitText, usage,
            peakMemBytes, peakCpuPct, fillSuggestedLimits, inputs, updateLimits,
          }}
        />

        {/* 更新与重启 */}
        <UpdatesSection
          {...{
            draft, set, canAutoUpdate, showUpdateIgnore, build, isCompose, ignoreImages,
            ignoreRules, allIgnoreImageNames, wholeIgnoreScope, extraIgnoreRules,
            restartCron, restartHuman, setParams,
          }}
        />

        {/* 高级 */}
        <AdvancedSection {...{ draft, set }} />

        {/* 危险操作 */}
        <DangerSection {...{ svc, actions }} />
      </AnchorSettingsLayout>
    </div>
  );
}
