import { useEffect, useMemo, useRef, useState } from "react";
import { PlusIcon, RocketIcon, XIcon } from "lucide-react";
import { toast } from "sonner";
import { api, usePoll } from "@/api";
import { bytes } from "@/components/metrics";
import { useActions } from "@/components/actions";
import { AppSelect } from "@/components/AppSelect";
import { BuildEditor } from "@/components/build-editor";
import { CodePackageField, type CodePackage } from "@/components/code-package";
import { CodeEditor } from "@/components/code-editor";
import { ComposeField, composePorts, parseCompose, type ComposeInfo } from "@/components/compose";
import { EntryField, useEntry } from "@/components/entry";
import {
  DomainChips,
  Field,
  PortsEditor,
  formatEnv,
  nameFromImage,
  nameFromRepo,
  parseEnv,
  portsValid,
  serverOptions,
  toName,
} from "@/components/fields";
import { SecretVarInput } from "@/components/SecretVarInput";
import { Button } from "@/components/ui/button";
import { Checkbox } from "@/components/ui/checkbox";
import {
  Dialog,
  DialogBody,
  DialogContent,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from "@/components/ui/dialog";
import { Input } from "@/components/ui/input";
import { Textarea } from "@/components/ui/textarea";
import { cn } from "@/lib/utils";
import { howOf, howReady, type BuildHow } from "@/lib/build-how";
import {
  buildCopiedFormDefaults,
  buildDeployServiceChanges,
  canPreviewCopiedCompose,
  inspectComposeCopyRisks,
} from "@/lib/copyService";
import {
  normalizeRecipeId,
  resolveRecipePatch,
  type RecipePresetPatch,
  type ServicePresetField,
} from "@/lib/servicePreset";
import { useShell, type ServicePreset } from "@/store/shell-store";
import { useStatus } from "@/status";
import type {
  AccountView,
  ImportPreview,
  PortSpec,
  RecipeView,
  ServiceDraft,
  ServiceSpec,
  Unmanaged,
  VolumeSpec,
} from "@/types";

type ServerCapacity = {
  server: string;
  mem_total_bytes: number;
  mem_current_bytes: number;
  disk_total_bytes: number;
  disk_free_bytes: number;
};

type Kind = "image" | "git" | "compose" | "docker-run" | "package" | "import";

const SOURCES: [Kind, string][] = [
  ["image", "Docker 镜像"],
  ["compose", "Compose YAML"],
  ["docker-run", "docker run 解析"],
  ["git", "Git 构建"],
  ["package", "代码包"],
  ["import", "已有容器"],
];

const targetOfUnmanaged = (u: Unmanaged) => u.project ?? u.container ?? "";

/** 全局「部署 / 复制 / 纳管」弹窗，提交预览时保留弹窗与草稿，仅在 Plan 执行完成后关闭 */
export function ServiceNewDialogHost() {
  const { newService, setNewService } = useShell();
  if (!newService) return null;
  return (
    <ServiceNewDialog
      key={JSON.stringify(newService)}
      preset={newService}
      onClose={() => setNewService(null)}
    />
  );
}

export function ServiceNewDialog({
  preset,
  onClose,
}: {
  preset: ServicePreset;
  onClose: () => void;
}) {
  const { status } = useStatus();
  const actions = useActions();
  const { data: accounts } = usePoll<AccountView[]>("/api/accounts", 60000);
  const { data: recipes } = usePoll<RecipeView[]>("/api/recipes", 120000);

  const servers = status?.servers ?? [];
  const { data: capacity } = usePoll<{ servers: ServerCapacity[] }>("/api/capacity?days=1", null);
  const targets = servers.map((s) => {
    const sample = capacity?.servers.find((row) => row.server === s.name);
    const memory = sample?.mem_total_bytes && sample.mem_current_bytes > 0
      ? Math.max(0, sample.mem_total_bytes - sample.mem_current_bytes) : undefined;
    const disk = s.report?.disk?.free ?? (sample?.disk_total_bytes ? sample.disk_free_bytes : undefined);
    const free = (value?: number) => value == null ? "未知" : bytes(value);
    return {
      value: s.name,
      label: s.name,
      disabled: !s.online,
      hint: s.online ? "可用内存 " + free(memory) + " · 磁盘 " + free(disk) : "离线",
    };
  });
  const copy = useMemo(
    () => (preset.copy ? status?.services.find((s) => s.name === preset.copy) : undefined),
    [preset.copy, status?.services],
  );
  const copySrc = copy?.spec.source;

  const initialKind: Kind = preset.import
    ? "import"
    : copySrc && "compose" in copySrc
      ? "compose"
      : copySrc && "build" in copySrc
        ? copySrc.build.git
          ? "git"
          : "package"
        : "image";

  const initialRecipeId = normalizeRecipeId(preset.recipe);
  const [kind, setKind] = useState<Kind>(initialKind);
  const [recipeId, setRecipeId] = useState(initialRecipeId);
  const editedFieldsRef = useRef<Set<ServicePresetField>>(new Set());
  const appliedPresetRecipeRef = useRef<string | null>(null);
  const markEdited = (field: ServicePresetField) => {
    editedFieldsRef.current.add(field);
  };
  const [image, setImage] = useState(
    copySrc && "image" in copySrc ? copySrc.image : "",
  );
  const [repo, setRepo] = useState(
    copySrc && "build" in copySrc && copySrc.build.git ? copySrc.build.git.repo : "",
  );
  const [gitRef, setGitRef] = useState(
    copySrc && "build" in copySrc && copySrc.build.git ? copySrc.build.git.ref : "main",
  );
  const [path, setPath] = useState(
    copySrc && "build" in copySrc ? (copySrc.build.path ?? "") : "",
  );
  const [how, setHow] = useState<BuildHow>(() =>
    copySrc && "build" in copySrc ? howOf(copySrc.build) : {},
  );
  const [pkg, setPkg] = useState<CodePackage | null>(() =>
    copySrc && "build" in copySrc && copySrc.build.upload
      ? {
          sha256: copySrc.build.upload,
          files: 0,
          size: 0,
          label: `复制自 ${copy?.name ?? ""} (${copySrc.build.upload.slice(0, 10)})`,
          stem: `${copy?.name ?? "app"}-copy`,
        }
      : null,
  );
  const copiedDefaults = useMemo(
    () => (copy ? buildCopiedFormDefaults(copy) : null),
    [copy],
  );
  const sourceComposeText = copiedDefaults?.sourceComposeText ?? "";
  const copyIsCompose = copiedDefaults?.copyIsCompose ?? false;
  const sourceComposeInfo = useMemo(
    () => (copyIsCompose && sourceComposeText ? parseCompose(sourceComposeText) : null),
    [copyIsCompose, sourceComposeText],
  );
  const [composeState, setComposeState] = useState<{ text: string; info: ComposeInfo }>(() => ({
    text: sourceComposeText,
    info: parseCompose(sourceComposeText),
  }));
  const compose = composeState.text;
  const composeInfo = composeState.info;
  const [composeAckServer, setComposeAckServer] = useState<string | null>(null);
  const [dockerRunCmd, setDockerRunCmd] = useState("");
  const [parsingRun, setParsingRun] = useState(false);

  const defaultServer =
    preset.server ||
    copy?.spec.server ||
    serverOptions(servers)[0]?.value ||
    "";
  const [server, setServer] = useState(defaultServer);
  const chosenServer = server || serverOptions(servers)[0]?.value || "";

  const [name, setName] = useState(
    preset.import || (copiedDefaults ? copiedDefaults.name : ""),
  );
  const [nameTouched, setNameTouched] = useState(Boolean(preset.import || copy));
  const [displayName, setDisplayName] = useState("");
  const [group, setGroup] = useState(copiedDefaults?.group ?? "");
  const [ports, setPorts] = useState<PortSpec[]>(() =>
    copiedDefaults
      ? copiedDefaults.ports
      : [{ name: "http", container: 80 }],
  );
  const [portsTouched, setPortsTouched] = useState(Boolean(copy));
  const [lan, setLan] = useState<boolean | undefined>(
    copiedDefaults ? copiedDefaults.lan : undefined,
  );
  const [container, setContainer] = useState(copiedDefaults?.container ?? "");
  const [envText, setEnvText] = useState(copiedDefaults?.envText ?? "");
  const [envMode, setEnvMode] = useState<"kv" | "text">("kv");
  const [envRows, setEnvRows] = useState<{ key: string; value: string }[]>(() => {
    const parsed = Object.entries(parseEnv(copiedDefaults?.envText ?? "")).map(([key, value]) => ({ key, value }));
    return parsed.length ? parsed : [{ key: "", value: "" }];
  });
  const [volumes, setVolumes] = useState<VolumeSpec[]>(() => copiedDefaults?.volumes ?? []);
  const [limits, setLimits] = useState<ServiceSpec["limits"]>(
    copiedDefaults?.limits ?? null,
  );
  const [hostname, setHostname] = useState("");
  const [discardOpen, setDiscardOpen] = useState(false);
  const [submitting, setSubmitting] = useState(false);

  const [unmanagedList, setUnmanagedList] = useState<Unmanaged[]>([]);
  const [unmanagedTarget, setUnmanagedTarget] = useState(preset.import ?? "");

  useEffect(() => {
    if (kind !== "import" || !chosenServer) return;
    let cancelled = false;
    api
      .get<Unmanaged[]>(`/api/servers/${encodeURIComponent(chosenServer)}/unmanaged`)
      .then((list) => {
        if (cancelled) return;
        const active = list.filter((u) => !u.ignored);
        setUnmanagedList(active);
        if (
          unmanagedTarget &&
          !active.some((u) => targetOfUnmanaged(u) === unmanagedTarget)
        ) {
          const hit = active.find((u) => u.name === preset.import);
          setUnmanagedTarget(hit ? targetOfUnmanaged(hit) : "");
        }
      })
      .catch(() => {
        if (!cancelled) setUnmanagedList([]);
      });
    return () => {
      cancelled = true;
    };
  }, [kind, chosenServer, preset.import]); // eslint-disable-line react-hooks/exhaustive-deps

  const updateCompose = (text: string, syncPorts = false) => {
    const info = parseCompose(text);
    setComposeState({ text, info });
    setComposeAckServer(null);
    if (syncPorts && !portsTouched) setPorts(composePorts(info));
  };
  const onCompose = (text: string) => updateCompose(text, true);

  const svcName = nameTouched
    ? name
    : kind === "image"
      ? nameFromImage(image)
      : kind === "git"
        ? nameFromRepo(repo)
        : kind === "package"
          ? toName(pkg?.stem ?? "")
          : name;

  const entry = useEntry(chosenServer);

  const suggestions = useMemo(() => {
    const suffixes = new Set<string>();
    status?.routes.forEach((r) => {
      const i = r.spec.hostname.indexOf(".");
      if (i > 0) suffixes.add(r.spec.hostname.slice(i + 1));
    });
    accounts?.forEach((a) => a.zones.forEach((z) => suffixes.add(z)));
    return svcName ? [...suffixes].map((s) => `${svcName}.${s}`) : [];
  }, [status, accounts, svcName]);

  const snapshotValue = JSON.stringify({
    kind,
    image,
    repo,
    gitRef,
    path,
    how,
    pkgSha: pkg?.sha256,
    compose,
    dockerRunCmd,
    server,
    name,
    displayName,
    group,
    ports,
    lan,
    container,
    volumes,
    limits,
    envText,
    hostname,
    unmanagedTarget,
  });
  const initialRef = useRef(snapshotValue);
  const dirty = snapshotValue !== initialRef.current;

  useEffect(() => {
    if (!dirty) return;
    const onBeforeUnload = (e: BeforeUnloadEvent) => {
      e.preventDefault();
      e.returnValue = true;
    };
    window.addEventListener("beforeunload", onBeforeUnload);
    return () => window.removeEventListener("beforeunload", onBeforeUnload);
  }, [dirty]);

  const syncEnvFromText = (text: string) => {
    setEnvText(text);
    const parsed = Object.entries(parseEnv(text)).map(([key, value]) => ({ key, value }));
    setEnvRows(parsed.length ? parsed : [{ key: "", value: "" }]);
  };

  const syncEnvFromRows = (rows: { key: string; value: string }[]) => {
    setEnvRows(rows);
    const obj: Record<string, string> = {};
    for (const r of rows) {
      const k = r.key.trim();
      if (k) obj[k] = r.value;
    }
    setEnvText(formatEnv(obj));
  };

  const requestClose = () => {
    if (dirty) setDiscardOpen(true);
    else onClose();
  };

  const applyRecipePatch = (patch: RecipePresetPatch) => {
    setKind(patch.kind);
    if (patch.image !== undefined) setImage(patch.image);
    if (patch.compose !== undefined) updateCompose(patch.compose, false);
    if (patch.ports !== undefined) {
      setPorts(patch.ports);
      setPortsTouched(true);
    }
    if (patch.envText !== undefined) syncEnvFromText(patch.envText);
    if (patch.name !== undefined && !nameTouched) setName(patch.name);
    if (patch.displayName !== undefined) setDisplayName(patch.displayName);
    if (patch.group !== undefined) setGroup(patch.group);
    if (patch.volumes !== undefined) setVolumes(patch.volumes);
    if (patch.limits !== undefined) setLimits(patch.limits);
  };

  useEffect(() => {
    if (!preset.recipe || copy || preset.import) return;
    const targetId = normalizeRecipeId(preset.recipe);
    if (targetId === "custom" || appliedPresetRecipeRef.current === targetId) return;
    const res = resolveRecipePatch(targetId, recipes, editedFieldsRef.current);
    if (res.status === "loading") return;
    appliedPresetRecipeRef.current = targetId;
    if (res.status === "ready") {
      applyRecipePatch(res.patch);
      return;
    }
    if (res.status === "missing") {
      setRecipeId("custom");
      toast.error(`未找到配方 ${preset.recipe}，已切回自定义配置`);
    }
  }, [preset.recipe, preset.import, copy, recipes]); // eslint-disable-line react-hooks/exhaustive-deps

  const handleRecipeChange = (val: string) => {
    setRecipeId(val);
    appliedPresetRecipeRef.current = val;
    if (val === "custom") return;
    const res = resolveRecipePatch(val, recipes, new Set());
    if (res.status === "ready") {
      applyRecipePatch(res.patch);
    }
  };

  const handleKindChange = (k: Kind) => {
    markEdited("kind");
    setKind(k);
    setComposeAckServer(null);
    const untouched =
      !editedFieldsRef.current.has("ports") &&
      ports.length === 1 &&
      ports[0].name === "http" &&
      !ports[0].udp &&
      !ports[0].host &&
      [80, 8080].includes(ports[0].container ?? 0);
    if (untouched && k !== "compose") {
      setPorts([{ name: "http", container: k === "image" ? 80 : 8080 }]);
    }
    if (untouched && k === "compose") setPorts([]);
  };

  const parseDockerRun = async () => {
    const cmd = dockerRunCmd.trim();
    if (!cmd || parsingRun) return;
    setParsingRun(true);
    try {
      const draft = await api.post<ServiceDraft>("/api/convert/docker-run", {
        command: cmd,
        name: nameTouched ? name : undefined,
      });
      setName(draft.name);
      setNameTouched(true);
      setPorts(draft.ports ?? []);
      setPortsTouched(true);
      if ("image" in draft.source) {
        setKind("image");
        setImage(draft.source.image);
        syncEnvFromText(formatEnv(draft.env));
        setVolumes(draft.volumes ?? []);
        setLimits(draft.limits ?? null);
      } else if ("compose" in draft.source) {
        setKind("compose");
        updateCompose(draft.source.compose.content ?? "", false);
        setContainer("");
        syncEnvFromText(formatEnv(draft.env));
        setVolumes([]);
        setLimits(null);
      }
      if (draft.warnings?.length) {
        toast.info(draft.warnings[0]);
      } else {
        toast.success("已识别 docker run 参数");
      }
    } catch (e) {
      toast.error((e as Error).message);
    } finally {
      setParsingRun(false);
    }
  };

  const multiCompose = kind === "compose" && composeInfo.services.length > 1;
  const selectedContainer =
    multiCompose && composeInfo.services.includes(container)
      ? container
      : undefined;
  const sourceValue =
    kind === "image"
      ? image.trim()
      : kind === "git"
        ? repo.trim()
        : kind === "package"
          ? (pkg?.sha256 ?? "")
          : compose.trim();

  const repoOk =
    kind === "git"
      ? /^https:\/\/[^\s@]+$/.test(repo.trim()) &&
        !!gitRef.trim() &&
        howReady(how)
      : kind === "package"
        ? howReady(how)
        : true;
  const isComposeCopy = Boolean(copy && copyIsCompose && kind === "compose");
  const composeAcked = composeAckServer !== null && composeAckServer === chosenServer;
  const composeCopyRisks = useMemo(
    () =>
      isComposeCopy
        ? inspectComposeCopyRisks(composeInfo, sourceComposeInfo, {
            targetServer: chosenServer,
            sourceServer: copy?.spec.server,
          })
        : { items: [], hardCollisions: [], parseErrors: [], sameServer: true },
    [isComposeCopy, composeInfo, sourceComposeInfo, chosenServer, copy?.spec.server],
  );
  const composeCopyGate = useMemo(
    () =>
      isComposeCopy
        ? canPreviewCopiedCompose(composeCopyRisks, composeAcked)
        : ({ allowed: true } as const),
    [isComposeCopy, composeCopyRisks, composeAcked],
  );

  const portsOk = portsValid(ports, kind === "compose");
  const pickedUnmanaged = unmanagedList.find(
    (u) => targetOfUnmanaged(u) === unmanagedTarget,
  );
  const ready =
    kind === "import"
      ? Boolean(pickedUnmanaged && chosenServer && !submitting)
      : (!multiCompose || !envText.trim() || !!selectedContainer) &&
        Boolean(svcName && sourceValue && repoOk && chosenServer && portsOk) &&
        (kind !== "compose" || composeInfo.errors.length === 0) &&
        composeCopyGate.allowed &&
        (!hostname.trim() || entry.ready) &&
        !submitting;

  const submitPreview = async () => {
    if (!ready) return;
    if (kind === "import" && pickedUnmanaged) {
      setSubmitting(true);
      try {
        const cleanName = toName(name || pickedUnmanaged.name);
        const preview = await api.post<ImportPreview>("/api/import", {
          server: chosenServer,
          project: pickedUnmanaged.project,
          container: pickedUnmanaged.container,
          name: cleanName,
        });
        actions.plan({
          title: `纳管 ${preview.name}`,
          changes: [
            {
              op: "upsert_service",
              name: preview.name,
              spec: preview.spec,
              adopt: preview.adopt,
            },
          ],
          back: () => {},
          onApplied: () => onClose(),
        });
      } catch (e) {
        toast.error((e as Error).message);
      } finally {
        setSubmitting(false);
      }
      return;
    }

    if (status?.services.some((s) => s.name === svcName)) {
      toast.error(`服务 ${svcName} 已存在，请换一个名称`);
      return;
    }

    if (kind === "import" || kind === "docker-run") return;
    const changes = buildDeployServiceChanges({
      kind,
      chosenServer,
      svcName,
      displayName,
      group,
      sourceValue,
      gitRef,
      path,
      how,
      ports,
      lan,
      envText,
      selectedContainer,
      volumes,
      limits,
      copiedLimits: copy?.spec.limits,
      copiedContainerLimits: copy?.spec.container_limits,
      hostname,
      resolveEntry: () => entry.resolve(),
    });
    actions.plan({
      title: copy ? `复制并部署 ${svcName}` : `部署 ${svcName}`,
      changes,
      back: () => {},
      onApplied: () => onClose(),
    });
  };

  const recipeOptions = [
    { value: "custom", label: "自定义镜像" },
    { value: "builtin:nginx", label: "Nginx · 静态示例" },
    { value: "builtin:redis", label: "Redis · 内存缓存" },
    ...(recipes ?? []).map((r) => ({
      value: r.name,
      label: r.name,
      hint: r.description ?? undefined,
    })),
  ];

  const placement = (
    <div className="grid gap-3 sm:grid-cols-2">
      <Field label="服务标识（英文）" htmlFor="new-svc-name">
        <Input
          id="new-svc-name"
          className="h-8 font-mono text-body"
          value={svcName}
          placeholder={
            kind === "git"
              ? "自动取仓库名"
              : kind === "package"
                ? "自动取文件名"
                : "例如：my-notes"
          }
          onChange={(e) => {
            markEdited("name");
            setNameTouched(true);
            setName(toName(e.target.value));
          }}
        />
      </Field>
      <Field label="目标服务器" htmlFor="new-svc-server">
        <AppSelect
          id="new-svc-server"
          ariaLabel="目标服务器"
          searchable
          className="w-full"
          value={chosenServer}
          onValueChange={(v) => {
            setServer(v);
            setComposeAckServer(null);
          }}
          options={targets}
        />
      </Field>
    </div>
  );

  return (
    <Dialog open onOpenChange={(open) => !open && requestClose()}>
      <DialogContent
        aria-describedby={undefined}
        className="flex max-h-[min(86dvh,45rem)] flex-col gap-0 overflow-hidden p-0 sm:max-w-2xl"
        onInteractOutside={(event) => {
          if (document.querySelector('[data-slot="sheet-content"]')) {
            event.preventDefault();
          }
        }}
        onEscapeKeyDown={(event) => {
          if (document.querySelector('[data-slot="sheet-content"]')) {
            event.preventDefault();
          }
        }}
      >
        <DialogHeader className="shrink-0 border-b px-5 py-3.5 pr-12 text-left">
          <DialogTitle className="flex items-center gap-2 text-base">
            <RocketIcon className="size-4 text-primary shrink-0" />
            <span>
              {kind === "import"
                ? "纳管已有容器"
                : copy
                  ? `复制服务 · ${copy.name}`
                  : "部署新服务"}
            </span>
          </DialogTitle>
        </DialogHeader>

        <DialogBody className="space-y-3.5 overflow-y-auto px-5 py-4 text-body">
          {copy && placement}
          {copy && kind !== "import" && (
            <div className="space-y-2">
              <p className="text-meta text-muted-foreground">
                {isComposeCopy
                  ? "未复制独立域名和独立环境变量。原服务不变，来源为 "
                  : "已清空域名、独立环境变量、数据目录、固定宿主端口及额外局域网暴露。原服务不变，来源为 "}
                <span className="font-mono">{copy.name}</span>
              </p>
              {isComposeCopy && composeCopyRisks.items.length > 0 && (
                <div className="rounded-lg border border-warning/40 bg-warning/5 p-3 text-xs space-y-2">
                  <div className="font-medium text-foreground">
                    需复核 {composeCopyRisks.items.length} 项 · 同机冲突 {composeCopyRisks.hardCollisions.length} 项
                  </div>
                  <ul className="max-h-36 overflow-y-auto list-disc pl-4 space-y-0.5 wrap-anywhere text-muted-foreground">
                    {composeCopyRisks.items.map((item) => {
                      const hard = composeCopyRisks.hardCollisions.some((h) => h.id === item.id);
                      return (
                        <li key={item.id} className={hard ? "text-destructive font-medium" : undefined}>
                          {item.label}
                          {hard ? "（与原服务冲突）" : ""}
                        </li>
                      );
                    })}
                  </ul>
                  {!composeCopyGate.allowed && composeCopyGate.reason === "invalid_yaml" ? (
                    <p className="text-destructive font-medium">
                      Compose YAML 存在语法错误或超出别名限制，请修正后再预览部署。
                    </p>
                  ) : !composeCopyGate.allowed && composeCopyGate.reason === "hard_collision" ? (
                    <p className="text-destructive font-medium">
                      当前配置与原服务冲突，无法预览。
                      <Button
                        type="button"
                        variant="link"
                        size="xs"
                        onClick={() => document.getElementById("new-svc-compose")?.focus()}
                      >
                        编辑 Compose
                      </Button>
                    </p>
                  ) : (
                    <label className="flex items-center gap-2 cursor-pointer text-foreground">
                      <Checkbox
                        checked={composeAcked}
                        onCheckedChange={(v) =>
                          setComposeAckServer(v === true ? chosenServer : null)
                        }
                      />
                      <span>我已复核上述 Compose 中的环境变量、端口、挂载或动态配置</span>
                    </label>
                  )}
                </div>
              )}
            </div>
          )}

          <section className="space-y-3">
            <div className="flex flex-wrap gap-1.5">
              {SOURCES.map(([id, label]) => (
                <button
                  key={id}
                  type="button"
                  onClick={() => handleKindChange(id)}
                  className={cn(
                    "px-2.5 py-1.5 rounded-lg border text-xs cursor-pointer transition-colors",
                    kind === id
                      ? "border-primary bg-accent font-medium text-foreground"
                      : "bg-background text-muted-foreground hover:text-foreground",
                  )}
                >
                  {label}
                </button>
              ))}
            </div>

            {kind === "image" && (
              <div className="grid gap-3 sm:grid-cols-[12rem_minmax(0,1fr)]">
                {!copy && (
                  <Field label="应用配方">
                    <AppSelect
                      ariaLabel="应用配方"
                      className="w-full"
                      value={recipeId}
                      options={recipeOptions}
                      onValueChange={handleRecipeChange}
                    />
                  </Field>
                )}
                <Field label="容器镜像" htmlFor="new-svc-image">
                  <Input
                    id="new-svc-image"
                    className="h-8 font-mono text-body"
                    placeholder="nginx:alpine 或 ghcr.io/owner/app:1.0"
                    value={image}
                    onChange={(e) => {
                      markEdited("image");
                      setRecipeId("custom");
                      setImage(e.target.value);
                    }}
                  />
                </Field>
              </div>
            )}

            {kind === "git" && (
              <>
                <Field label="Git 仓库" htmlFor="new-svc-repo">
                  <Input
                    id="new-svc-repo"
                    className="font-mono"
                    placeholder="https://github.com/owner/app"
                    value={repo}
                    onChange={(e) => setRepo(e.target.value)}
                  />
                </Field>
                <div className="grid gap-3 sm:grid-cols-2">
                  <Field label="分支 / 标签" htmlFor="new-svc-ref">
                    <Input
                      id="new-svc-ref"
                      className="font-mono"
                      value={gitRef}
                      onChange={(e) => setGitRef(e.target.value)}
                    />
                  </Field>
                  <Field label="构建子目录" htmlFor="new-svc-path">
                    <Input
                      id="new-svc-path"
                      className="font-mono"
                      placeholder="仓库根目录"
                      value={path}
                      onChange={(e) => setPath(e.target.value)}
                    />
                  </Field>
                </div>
                <BuildEditor value={how} onChange={setHow} />
              </>
            )}

            {kind === "package" && (
              <>
                <Field label="代码包">
                  <CodePackageField value={pkg} onChange={setPkg} />
                </Field>
                <BuildEditor value={how} onChange={setHow} />
              </>
            )}

            {kind === "compose" && (
              <div className="space-y-2">
                {!copy && (recipes?.length ?? 0) > 0 && (
                  <Field label="应用配方">
                    <AppSelect
                      ariaLabel="应用配方"
                      className="sm:w-64"
                      value={recipeId}
                      options={recipeOptions}
                      onValueChange={handleRecipeChange}
                    />
                  </Field>
                )}
                <Field label="compose.yaml" htmlFor="new-svc-compose">
                  <ComposeField
                    id="new-svc-compose"
                    placeholder={
                      "services:\n  app:\n    image: nginx:alpine\n    ports:\n      - 127.0.0.1:8080:80"
                    }
                    value={compose}
                    onChange={(text) => {
                      markEdited("compose");
                      onCompose(text);
                    }}
                    info={composeInfo}
                  />
                </Field>
              </div>
            )}

            {kind === "docker-run" && (
              <div className="space-y-2">
                <Field label="粘贴 docker run 命令" htmlFor="new-svc-dockerrun">
                  <Textarea
                    id="new-svc-dockerrun"
                    className="min-h-24 font-mono text-xs"
                    placeholder="docker run -d --name app -p 8080:80 nginx:alpine"
                    value={dockerRunCmd}
                    onChange={(e) => setDockerRunCmd(e.target.value)}
                  />
                </Field>
                <div className="flex justify-end">
                  <Button
                    type="button"
                    variant="outline"
                    size="sm"
                    disabled={!dockerRunCmd.trim() || parsingRun}
                    onClick={parseDockerRun}
                  >
                    {parsingRun ? "解析中…" : "解析命令"}
                  </Button>
                </div>
              </div>
            )}

            {kind === "import" && (
              <Field label="服务器上的未纳管容器">
                <AppSelect
                  ariaLabel="已有容器"
                  placeholder={
                    unmanagedList.length
                      ? "选择要纳管的容器或项目"
                      : "当前机器没有未纳管的容器"
                  }
                  value={unmanagedTarget}
                  options={unmanagedList.map((u) => ({
                    value: targetOfUnmanaged(u),
                    label: targetOfUnmanaged(u),
                    hint: u.containers.map((c) => c.image).join(", "),
                  }))}
                  onValueChange={(val) => {
                    setUnmanagedTarget(val);
                    const hit = unmanagedList.find(
                      (u) => targetOfUnmanaged(u) === val,
                    );
                    if (hit && !nameTouched) setName(hit.name);
                  }}
                />
              </Field>
            )}
          </section>

          <section className="space-y-3">
            {!copy && placement}

            {kind !== "import" && kind !== "docker-run" && (
              <>
                <div className="grid gap-3 sm:grid-cols-2">
                  <Field label="展示名称" htmlFor="new-svc-display">
                    <Input
                      id="new-svc-display"
                      className="h-8 text-body"
                      value={displayName}
                      placeholder={svcName || "例如：个人笔记"}
                      onChange={(e) => {
                        markEdited("displayName");
                        setDisplayName(e.target.value);
                      }}
                    />
                  </Field>
                  <Field label="所属服务组（可选）" htmlFor="new-svc-group">
                    <Input
                      id="new-svc-group"
                      className="h-8 text-body"
                      value={group}
                      placeholder="留空为独立服务"
                      onChange={(e) => {
                        markEdited("group");
                        setGroup(e.target.value);
                      }}
                    />
                  </Field>
                </div>

                <Field
                  label={
                    <>
                      端口（可选）
                      {kind === "compose" &&
                        !portsTouched &&
                        composeInfo.ports.length > 0 && (
                          <span className="ml-1.5 font-normal text-muted-foreground">
                            已从 compose 识别
                          </span>
                        )}
                    </>
                  }
                >
                  <PortsEditor
                    ports={ports}
                    compose={kind === "compose"}
                    onChange={(p) => {
                      markEdited("ports");
                      setPortsTouched(true);
                      setPorts(p);
                    }}
                  />
                </Field>

                {kind !== "compose" && (
                  <details open={lan !== undefined} className="space-y-2 text-body">
                    <summary className="cursor-pointer text-muted-foreground">
                      局域网绑定 · {lan == null ? "继承服务器" : lan ? "启用" : "关闭"}
                    </summary>
                    <Field label="局域网绑定" htmlFor="new-svc-lan">
                      <AppSelect
                        id="new-svc-lan"
                        ariaLabel="局域网绑定"
                        className="w-full sm:w-64"
                        value={lan === undefined ? "__inherit__" : String(lan)}
                        onValueChange={(v) =>
                          setLan(v === "__inherit__" ? undefined : v === "true")
                        }
                        options={[
                          { value: "__inherit__", label: "继承服务器" },
                          { value: "true", label: "启用" },
                          { value: "false", label: "关闭" },
                        ]}
                      />
                    </Field>
                  </details>
                )}

                {multiCompose && (
                  <Field label="目标容器" htmlFor="new-svc-container">
                    <AppSelect
                      id="new-svc-container"
                      ariaLabel="目标容器"
                      className="w-full sm:w-64"
                      placeholder="请选择"
                      value={selectedContainer ?? ""}
                      onValueChange={setContainer}
                      options={composeInfo.services.map((c) => ({
                        value: c,
                        label: c,
                      }))}
                    />
                  </Field>
                )}

                {kind === "image" && volumes.length > 0 && (
                  <Field label="数据卷">
                    <div className="grid gap-1 text-meta">
                      {volumes.map((v) => (
                        <div key={v.name} className="flex items-center gap-2">
                          <span className="font-mono">
                            /srv/{svcName || "<服务>"}/{v.name} → {v.target}
                          </span>
                          <Button
                            type="button"
                            variant="ghost"
                            size="xs"
                            className="ml-auto"
                            onClick={() => {
                              markEdited("volumes");
                              setVolumes(
                                volumes.filter((x) => x.name !== v.name),
                              );
                            }}
                          >
                            移除
                          </Button>
                        </div>
                      ))}
                    </div>
                  </Field>
                )}

                <div className="space-y-1.5">
                  <div className="flex items-center justify-between gap-2">
                    <label htmlFor="new-svc-env" className="text-body font-medium">
                      环境变量
                    </label>
                    <button
                      type="button"
                      onClick={() => setEnvMode((m) => (m === "kv" ? "text" : "kv"))}
                      className="text-meta text-muted-foreground hover:text-foreground cursor-pointer"
                    >
                      {envMode === "kv" ? "粘贴 .env" : "逐行编辑"}
                    </button>
                  </div>
                  {envMode === "kv" ? (
                    <div className="space-y-1.5">
                      {envRows.map((ev, idx) => (
                        <div key={idx} className="flex items-center gap-1.5">
                          <Input
                            value={ev.key}
                            onChange={(e) => {
                              markEdited("envText");
                              syncEnvFromRows(
                                envRows.map((x, j) =>
                                  j === idx ? { ...x, key: e.target.value } : x,
                                ),
                              );
                            }}
                            placeholder="变量名，如 API_KEY"
                            className="h-8 w-44 shrink-0 font-mono text-xs"
                          />
                          <SecretVarInput
                            value={ev.value}
                            onChange={(val) => {
                              markEdited("envText");
                              syncEnvFromRows(
                                envRows.map((x, j) =>
                                  j === idx ? { ...x, value: val } : x,
                                ),
                              );
                            }}
                            placeholder="值，或输入 [[ 引用密钥"
                            className="h-8 font-mono text-xs"
                          />
                          <Button
                            type="button"
                            variant="ghost"
                            size="icon-xs"
                            aria-label="删除环境变量"
                            onClick={() => {
                              markEdited("envText");
                              const next = envRows.filter((_, j) => j !== idx);
                              syncEnvFromRows(next.length ? next : [{ key: "", value: "" }]);
                            }}
                          >
                            <XIcon className="size-3.5 text-muted-foreground" />
                          </Button>
                        </div>
                      ))}
                      <Button
                        type="button"
                        variant="outline"
                        size="sm"
                        className="h-7 text-xs"
                        onClick={() => setEnvRows((prev) => [...prev, { key: "", value: "" }])}
                      >
                        <PlusIcon className="size-3.5" />
                        加一行
                      </Button>
                    </div>
                  ) : (
                    <CodeEditor
                      id="new-svc-env"
                      lang="env"
                      secrets
                      className="min-h-20"
                      placeholder={"KEY=value\nTOKEN=[[MY_SECRET]]"}
                      value={envText}
                      onChange={(val) => {
                        markEdited("envText");
                        syncEnvFromText(val);
                      }}
                    />
                  )}
                </div>

                <Field label="域名（可选）" htmlFor="new-svc-hostname">
                  <Input
                    id="new-svc-hostname"
                    className="h-8 font-mono text-body"
                    placeholder="例如 app.example.com，留空仅内网访问"
                    value={hostname}
                    onChange={(e) => setHostname(e.target.value)}
                  />
                  {!hostname && suggestions.length > 0 && (
                    <DomainChips
                      suggestions={suggestions}
                      onPick={setHostname}
                    />
                  )}
                </Field>
                {hostname.trim() && <EntryField entry={entry} />}
              </>
            )}
          </section>
        </DialogBody>

        <DialogFooter className="shrink-0 flex-row items-center justify-end gap-2 border-t px-5 py-2.5">
          {!composeCopyGate.allowed && (
            <span className="mr-auto text-xs text-warning">
              {composeCopyGate.reason === "invalid_yaml"
                ? "Compose YAML 语法有误，请修正后再预览"
                : composeCopyGate.reason === "hard_collision"
                  ? "请先修改冲突的 Compose 端口/挂载/容器名"
                  : "请先在上方勾选确认 Compose 配置"}
            </span>
          )}
          <Button type="button" variant="outline" size="sm" onClick={requestClose}>
            取消
          </Button>
          {kind === "docker-run" ? (
            <Button
              type="button"
              size="sm"
              disabled={!dockerRunCmd.trim() || parsingRun}
              onClick={parseDockerRun}
            >
              {parsingRun ? "解析中…" : "解析命令"}
            </Button>
          ) : (
            <Button type="button" size="sm" disabled={!ready} onClick={submitPreview}>
              {submitting
                ? "准备中…"
                : kind === "import"
                  ? "预览纳管"
                  : "预览后部署"}
            </Button>
          )}
        </DialogFooter>

        <Dialog open={discardOpen} onOpenChange={setDiscardOpen}>
          <DialogContent aria-describedby={undefined}>
            <DialogHeader>
              <DialogTitle>放弃未保存的改动？</DialogTitle>
            </DialogHeader>
            <DialogFooter>
              <Button
                type="button"
                variant="outline"
                onClick={() => setDiscardOpen(false)}
              >
                继续编辑
              </Button>
              <Button type="button" variant="destructive" onClick={onClose}>
                放弃改动
              </Button>
            </DialogFooter>
          </DialogContent>
        </Dialog>
      </DialogContent>
    </Dialog>
  );
}
