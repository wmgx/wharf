import {
  forwardRef,
  useCallback,
  useEffect,
  useImperativeHandle,
  useMemo,
  useState,
} from "react";
import { createPortal } from "react-dom";
import { PlusIcon, Trash2Icon } from "lucide-react";
import { toast } from "sonner";
import { api, usePoll } from "@/api";
import { useActions } from "@/components/actions";
import { ArgInput } from "@/components/ActionRunDialog";
import { AnchorSettingsLayout, FORM_SECTION } from "@/components/AnchorSettingsLayout";
import { AppSelect } from "@/components/AppSelect";
import { CodeBlock } from "@/components/CodeHighlight";
import { ErrorNote, SectionTitle } from "@/components/common";
import { CodeEditor } from "@/components/code-editor";
import {
  Field,
  Line,
  Picker,
  Segmented,
  formatEnv,
  monoInput,
  parseEnv,
  serverOptions,
  toName,
} from "@/components/fields";
import { Panel } from "@/components/kit";
import { SecretVarInput } from "@/components/SecretVarInput";
import { Button } from "@/components/ui/button";
import { Checkbox } from "@/components/ui/checkbox";
import { Dialog, DialogContent, DialogHeader, DialogTitle } from "@/components/ui/dialog";
import { Input } from "@/components/ui/input";
import { Skeleton } from "@/components/ui/skeleton";
import { Switch } from "@/components/ui/switch";
import { Textarea } from "@/components/ui/textarea";
import { actionEffectLabel, sensitiveArg, sortedActionArgs } from "@/lib/serviceActions";
import { cn } from "@/lib/utils";
import { useStatus } from "@/status";
import { runtimeLabels } from "./runtimes";
import type { ActionCatalog, ScriptRuntime, TaskKind, TaskRuntime, TaskSpec, TaskView } from "@/types";
import { KIND, cronText } from "./model";

type Kind = TaskSpec["kind"];
const DESCRIPTIONS: Partial<Record<Kind, string>> = {
  exec: "使用已有服务的容器。",
  container: "用一个镜像起容器跑一次，跑完就删。",
  host: "直接在服务器上执行，要先在服务器设置里开启命令执行。",
  ping: "任务由外部执行，未按时报到时通知。",
  script: "直接写代码，在一次性容器里执行。",
};

type ActionTask = Extract<TaskKind, { kind: "action" }>;

function actionDraft(s?: TaskSpec, service = ""): ActionTask {
  if (s?.kind !== "action") return { kind: "action", service, action: "" };
  return { kind: s.kind, service: s.service, action: s.action, args: s.args, notify_fields: s.notify_fields };
}

function actionArgs(draft: ActionTask) {
  const args: NonNullable<ActionTask["args"]> = Object.create(null);
  for (const [key, value] of Object.entries(draft.args ?? {})) {
    if (Array.isArray(value)) {
      const items = value.filter((v) => v !== "");
      if (items.length) args[key] = items;
    } else if (value !== "") args[key] = value;
  }
  return args;
}

export interface TaskFormHandle {
  save: () => void;
  discard: () => void;
}

export function NewTaskDialog({
  server,
  service,
  onClose,
  onCreated,
}: {
  server?: string;
  service?: string;
  onClose: () => void;
  onCreated?: (name: string) => void;
}) {
  const { status } = useStatus();
  const { data, error } = usePoll<TaskView[]>("/api/tasks", null);
  return (
    <Dialog open onOpenChange={(open) => !open && onClose()}>
      <DialogContent
        aria-describedby={undefined}
        className="flex flex-col gap-0 overflow-hidden p-0 sm:max-w-2xl"
      >
        <DialogHeader className="border-b px-5 py-4 pr-12 text-left">
          <DialogTitle>新建任务</DialogTitle>
        </DialogHeader>
        {error && !data ? (
          <div className="p-5">
            <ErrorNote error={error} />
          </div>
        ) : !data || !status ? (
          <Skeleton className="m-5 h-36" />
        ) : (
          <TaskForm
            task={null}
            server={server}
            service={service}
            taken={data.map((t) => t.name)}
            onSaved={(name) => {
              onClose();
              window.dispatchEvent(new Event("wharf:tasks"));
              onCreated?.(name);
            }}
            onCancel={onClose}
          />
        )}
      </DialogContent>
    </Dialog>
  );
}

export const TaskForm = forwardRef<
  TaskFormHandle,
  {
    task: TaskView | null;
    server?: string;
    service?: string;
    active?: boolean;
    taken: string[];
    onSaved: (name: string) => void;
    onCancel?: () => void;
    onDirtyChange?: (sections: string[]) => void;
    onDelete?: () => void;
  }
>(function TaskForm(
  { task, server: fixed, service: presetService, active = true, taken, onSaved, onCancel, onDirtyChange, onDelete },
  ref,
) {
  const actions = useActions();
  const { status } = useStatus();
  const s = task?.spec;
  const servers = status?.servers ?? [];
  const defaultServer =
    task?.target_server ?? s?.server ?? fixed ?? servers[0]?.name ?? "";

  const [server, setServer] = useState(defaultServer);
  const [migrateData, setMigrateData] = useState(true);
  const [name, setName] = useState(task?.name ?? "");
  const [kind, setKind] = useState<Kind>(s?.kind ?? "exec");
  const [schedule, setSchedule] = useState(s?.schedule ?? "0 4 * * *");
  const [service, setService] = useState(s?.kind === "exec" ? s.service : (presetService ?? ""));
  const [action, setAction] = useState(() => actionDraft(s, presetService));
  const [skipStopped, setSkipStopped] = useState(!!s?.skip_if_stopped);
  const [catchUp, setCatchUp] = useState(String(s?.catch_up_mins ?? ""));
  const bindings = usePoll<{ name: string }[]>(kind === "action" ? "/api/actions" : null, 30000);
  const catalog = usePoll<ActionCatalog>(
    kind === "action" && action.service ? `/api/services/${encodeURIComponent(action.service)}/actions` : null,
    30000,
  );
  const available: ActionCatalog["actions"] = catalog.data?.name === action.service ? catalog.data.actions : {};
  const choices = Object.entries(available)
    .filter(([, info]) => info.response !== "file" && !Object.values(info.args).some((arg) => arg.type === "file"));
  const actionInfo = choices.find(([key]) => key === action.action)?.[1];
  const notifyFields = action.notify_fields ?? [];
  const [container, setContainer] = useState(
    s?.kind === "exec" ? s.container ?? "" : "",
  );
  const [image, setImage] = useState(s?.kind === "container" ? s.image : "");
  const [runtime, setRuntime] = useState<ScriptRuntime>(
    s?.kind === "script" ? s.runtime : "python",
  );
  const [runtimeEnv, setRuntimeEnv] = useState(s?.kind === "script" ? s.runtime_env : undefined);
  const runtimes = usePoll<TaskRuntime[]>(kind === "script" && active ? "/api/task-runtimes" : null, 30000);
  const runtimeUnsupported = runtimes.error?.status === 404;
  const custom = runtimeUnsupported ? [] : (runtimes.data ?? []).filter((r) => !r.built_in);
  const selected = custom.find((r) => r.name === runtimeEnv);
  const [deps, setDeps] = useState(s?.kind === "script" ? s.deps ?? "" : "");
  const [code, setCode] = useState(s?.kind === "script" ? s.code : "");
  const [scriptImage, setScriptImage] = useState(
    s?.kind === "script" ? s.image ?? "" : "",
  );
  const [hook, setHook] = useState(s?.kind === "script" && s.hook != null);
  const initialBackup = s?.kind === "script" ? s.backup ?? null : null;
  const [backupEnabled, setBackupEnabled] = useState(Boolean(initialBackup));
  const [backupTo, setBackupTo] = useState(initialBackup?.to ?? "");
  const [backupExclude, setBackupExclude] = useState(
    (initialBackup?.exclude ?? []).join("\n"),
  );
  const [backupDaily, setBackupDaily] = useState(
    String(initialBackup?.retention?.daily ?? 7),
  );
  const [backupWeekly, setBackupWeekly] = useState(
    String(initialBackup?.retention?.weekly ?? 4),
  );
  const [backupMonthly, setBackupMonthly] = useState(
    String(initialBackup?.retention?.monthly ?? 6),
  );
  const [grace, setGrace] = useState(
    String(s?.kind === "ping" ? s.grace_mins : 60),
  );
  const [command, setCommand] = useState(
    s && (s.kind === "exec" || s.kind === "host")
      ? s.command
      : s?.kind === "container"
        ? s.command ?? ""
        : "",
  );
  const [env, setEnv] = useState(
    s?.kind === "container" || s?.kind === "script" ? formatEnv(s.env) : "",
  );
  const [mounts, setMounts] = useState(
    s?.kind === "container" ? (s.mounts ?? []).join("\n") : "",
  );
  const normalTimeout = useState(String(s?.timeout_secs ?? 600));
  const actionTimeout = useState(String(s?.timeout_secs ?? 30));
  const [timeout, setTimeout_] = kind === "action" ? actionTimeout : normalTimeout;
  const [enabled, setEnabled] = useState(s?.enabled ?? true);
  const [notify, setNotify] = useState(s?.notify ?? true);
  const [useEgress, setUseEgress] = useState(Boolean(s?.use_egress));
  const [notifyOnChange, setNotifyOnChange] = useState(
    Boolean(s?.notify_on_change),
  );
  const [warnIfEmpty, setWarnIfEmpty] = useState(Boolean(s?.warn_if_empty));
  const [expectOutput, setExpectOutput] = useState(s?.expect_output ?? "");
  const [expectRegex, setExpectRegex] = useState(Boolean(s?.expect_regex));
  const [artifactsMaxMb, setArtifactsMaxMb] = useState(
    s?.artifacts_max_mb != null ? String(s.artifacts_max_mb) : "",
  );
  const [artifactsKeep, setArtifactsKeep] = useState(
    s?.artifacts_keep != null ? String(s.artifacts_keep) : "",
  );
  const [saving, setSaving] = useState(false);
  const [error, setError] = useState<unknown>(null);

  const services = status?.services ?? [];
  const clash = !task && taken.includes(name);
  const manualOnly = (kind === "script" || kind === "action") && !schedule.trim();
  const validSchedule =
    manualOnly ||
    schedule.trim().split(/\s+/).length === 5;

  const spec = useCallback((): TaskSpec => {
    if (kind === "action") return {
      ...action,
      args: actionArgs(action),
      notify_fields: action.notify_fields?.length ? action.notify_fields : undefined,
      server: s?.kind === "action" && s.service === action.service ? s.server : "",
      schedule: schedule.trim(),
      timeout_secs: Number(timeout),
      enabled,
      notify,
      notify_after: s?.notify_after,
      skip_if_stopped: skipStopped || undefined,
      catch_up_mins: Number(catchUp) || undefined,
    };
    const base = {
      server,
      schedule: schedule.trim(),
      timeout_secs: Number(timeout) || 600,
      enabled,
      notify,
      notify_after: s?.notify_after,
      skip_if_stopped: s?.skip_if_stopped,
      catch_up_mins: s?.catch_up_mins,
      limits: s?.limits,
      inherit_server_limits: s?.inherit_server_limits,
      use_egress: useEgress || undefined,
      notify_on_change: notifyOnChange || undefined,
      warn_if_empty: warnIfEmpty || undefined,
      expect_output: expectOutput.trim() || undefined,
      expect_regex: expectRegex || undefined,
      artifacts_max_mb: artifactsMaxMb.trim()
        ? Number(artifactsMaxMb)
        : undefined,
      artifacts_keep: artifactsKeep.trim() ? Number(artifactsKeep) : undefined,
    };
    if (kind === "script") {
      const baseRetention =
        s?.kind === "script" && s.backup?.retention
          ? s.backup.retention
          : { daily: 7, weekly: 4, monthly: 6 };
      const nextRetention = {
        daily: Number(backupDaily),
        weekly: Number(backupWeekly),
        monthly: Number(backupMonthly),
      };
      const retentionChanged =
        nextRetention.daily !== baseRetention.daily ||
        nextRetention.weekly !== baseRetention.weekly ||
        nextRetention.monthly !== baseRetention.monthly;
      const excludeList = backupExclude
        .split("\n")
        .map((r) => r.trim())
        .filter(Boolean);
      const backupSpec =
        backupEnabled && backupTo
          ? {
              to: backupTo,
              exclude: excludeList,
              retention: retentionChanged
                ? nextRetention
                : s?.kind === "script"
                  ? s.backup?.retention ?? undefined
                  : undefined,
            }
          : null;
      return {
        ...base,
        kind,
        runtime,
        runtime_env: runtimeEnv,
        code,
        deps: runtimeEnv || runtime === "shell" ? undefined : deps,
        image: runtimeEnv ? undefined : scriptImage.trim() || undefined,
        env: parseEnv(env),
        hook: hook ? (s?.kind === "script" ? s.hook ?? "" : "") : undefined,
        backup: backupSpec,
      };
    }
    if (kind === "exec")
      return {
        ...base,
        server: services.find((v) => v.name === service)?.spec.server ?? server,
        kind,
        service,
        container: container.trim() || undefined,
        command,
      };
    if (kind === "host") return { ...base, kind, command };
    if (kind === "ping")
      return { ...base, kind, grace_mins: Number(grace) || 60 };
    return {
      ...base,
      kind,
      image: image.trim(),
      command: command.trim() || undefined,
      env: parseEnv(env),
      mounts: mounts
        .split("\n")
        .map((m) => m.trim())
        .filter(Boolean),
    };
  }, [
    action,
    skipStopped,
    catchUp,
    server,
    schedule,
    timeout,
    enabled,
    notify,
    s,
    useEgress,
    notifyOnChange,
    warnIfEmpty,
    expectOutput,
    expectRegex,
    artifactsMaxMb,
    artifactsKeep,
    kind,
    runtime,
    runtimeEnv,
    code,
    deps,
    scriptImage,
    env,
    hook,
    backupEnabled,
    backupTo,
    backupExclude,
    backupDaily,
    backupWeekly,
    backupMonthly,
    services,
    service,
    container,
    command,
    grace,
    image,
    mounts,
  ]);

  const [initial] = useState(() => JSON.stringify(spec()));
  const currentJson = JSON.stringify(spec());
  const isDirty = Boolean(task) && currentJson !== initial;
  const basicSection = kind === "action" ? "服务动作" : "命令与配置";

  const dirtySections = useMemo(() => {
    if (!task) return [];
    const baseSpec = JSON.parse(initial) as TaskSpec;
    const cur = JSON.parse(currentJson) as TaskSpec;
    const out: string[] = [];
    if (
      cur.schedule !== baseSpec.schedule ||
      cur.timeout_secs !== baseSpec.timeout_secs ||
      cur.catch_up_mins !== baseSpec.catch_up_mins ||
      cur.skip_if_stopped !== baseSpec.skip_if_stopped ||
      (cur.kind === "ping" &&
        baseSpec.kind === "ping" &&
        cur.grace_mins !== baseSpec.grace_mins)
    ) {
      out.push("何时运行");
    }
    if (cur.enabled !== baseSpec.enabled || cur.notify !== baseSpec.notify) {
      out.push("运行开关");
    }
    if (
      cur.use_egress !== baseSpec.use_egress ||
      cur.notify_on_change !== baseSpec.notify_on_change ||
      cur.warn_if_empty !== baseSpec.warn_if_empty ||
      cur.expect_output !== baseSpec.expect_output ||
      cur.expect_regex !== baseSpec.expect_regex ||
      cur.artifacts_max_mb !== baseSpec.artifacts_max_mb ||
      cur.artifacts_keep !== baseSpec.artifacts_keep
    ) {
      out.push("高级选项");
    }
    if (currentJson !== initial && out.length === 0) {
      out.push(basicSection);
    } else if (
      JSON.stringify({
        ...cur,
        schedule: baseSpec.schedule,
        timeout_secs: baseSpec.timeout_secs,
        catch_up_mins: baseSpec.catch_up_mins,
        skip_if_stopped: baseSpec.skip_if_stopped,
        enabled: baseSpec.enabled,
        notify: baseSpec.notify,
        use_egress: baseSpec.use_egress,
        notify_on_change: baseSpec.notify_on_change,
        warn_if_empty: baseSpec.warn_if_empty,
        expect_output: baseSpec.expect_output,
        expect_regex: baseSpec.expect_regex,
        artifacts_max_mb: baseSpec.artifacts_max_mb,
        artifacts_keep: baseSpec.artifacts_keep,
      }) !== initial &&
      !out.includes(basicSection)
    ) {
      out.unshift(basicSection);
    }
    return out;
  }, [task, initial, currentJson, basicSection]);

  useEffect(() => {
    onDirtyChange?.(dirtySections);
  }, [dirtySections, onDirtyChange]);

  const discard = useCallback(() => {
    setServer(defaultServer);
    setName(task?.name ?? "");
    setKind(s?.kind ?? "exec");
    setSchedule(s?.schedule ?? "0 4 * * *");
    setService(s?.kind === "exec" ? s.service : "");
    setAction(actionDraft(s, presetService));
    setSkipStopped(!!s?.skip_if_stopped);
    setCatchUp(String(s?.catch_up_mins ?? ""));
    setContainer(s?.kind === "exec" ? s.container ?? "" : "");
    setImage(s?.kind === "container" ? s.image : "");
    setRuntime(s?.kind === "script" ? s.runtime : "python");
    setRuntimeEnv(s?.kind === "script" ? s.runtime_env : undefined);
    setDeps(s?.kind === "script" ? s.deps ?? "" : "");
    setCode(s?.kind === "script" ? s.code : "");
    setScriptImage(s?.kind === "script" ? s.image ?? "" : "");
    setHook(s?.kind === "script" && s.hook != null);
    const prevBackup = s?.kind === "script" ? s.backup ?? null : null;
    setBackupEnabled(Boolean(prevBackup));
    setBackupTo(prevBackup?.to ?? "");
    setBackupExclude((prevBackup?.exclude ?? []).join("\n"));
    setBackupDaily(String(prevBackup?.retention?.daily ?? 7));
    setBackupWeekly(String(prevBackup?.retention?.weekly ?? 4));
    setBackupMonthly(String(prevBackup?.retention?.monthly ?? 6));
    setGrace(String(s?.kind === "ping" ? s.grace_mins : 60));
    setCommand(
      s && (s.kind === "exec" || s.kind === "host")
        ? s.command
        : s?.kind === "container"
          ? s.command ?? ""
          : "",
    );
    setEnv(
      s?.kind === "container" || s?.kind === "script" ? formatEnv(s.env) : "",
    );
    setMounts(s?.kind === "container" ? (s.mounts ?? []).join("\n") : "");
    setTimeout_(String(s?.timeout_secs ?? 600));
    setEnabled(s?.enabled ?? true);
    setNotify(s?.notify ?? true);
    setUseEgress(Boolean(s?.use_egress));
    setNotifyOnChange(Boolean(s?.notify_on_change));
    setWarnIfEmpty(Boolean(s?.warn_if_empty));
    setExpectOutput(s?.expect_output ?? "");
    setExpectRegex(Boolean(s?.expect_regex));
    setArtifactsMaxMb(
      s?.artifacts_max_mb != null ? String(s.artifacts_max_mb) : "",
    );
    setArtifactsKeep(s?.artifacts_keep != null ? String(s.artifacts_keep) : "");
    setMigrateData(true);
    setError(null);
  }, [defaultServer, s, task?.name, presetService, setTimeout_]);

  useEffect(() => {
    setMigrateData(true);
  }, [task?.name, s?.server]);

  const movingScriptServer = Boolean(
    task && s?.kind === "script" && kind === "script" && server && server !== s.server,
  );

  const backupRetentionValid =
    !backupEnabled ||
    (/^\d+$/.test(backupDaily) &&
      /^\d+$/.test(backupWeekly) &&
      /^\d+$/.test(backupMonthly) &&
      Number(backupDaily) <= 365 &&
      Number(backupWeekly) <= 104 &&
      Number(backupMonthly) <= 60 &&
      Number(backupDaily) + Number(backupWeekly) + Number(backupMonthly) > 0);
  const backupSameServer = Boolean(
    kind === "script" && backupEnabled && backupTo && backupTo === server,
  );
  const backupValid =
    kind !== "script" ||
    !backupEnabled ||
    (Boolean(backupTo) && !backupSameServer && backupRetentionValid);

  const ready =
    name &&
    (kind === "action" || server) &&
    !clash &&
    validSchedule &&
    backupValid &&
    (kind === "action"
      ? actionInfo && Number(timeout) >= 1 && Number(timeout) <= 30
      : kind === "exec"
        ? service && command.trim()
        : kind === "host"
          ? command.trim()
          : kind === "ping"
            ? Number(grace) > 0
            : kind === "script"
              ? code.trim()
              : image.trim());

  const save = useCallback(async () => {
    if (!ready || saving) return;
    const body = spec();
    if (movingScriptServer) {
      setError(null);
      actions.plan({
        title: `迁移任务 ${name} 到 ${server}`,
        taskMove: {
          task: name,
          to: server,
          migrate_data: migrateData,
          spec: body,
        },
        allowArmed: false,
        onApplied: () => {
          window.dispatchEvent(new Event("wharf:tasks"));
          onSaved(name);
        },
      });
      return;
    }
    setSaving(true);
    setError(null);
    try {
      if (body.kind === "action" && actionInfo?.effect === "write") delete body.catch_up_mins;
      await api.put(`/api/tasks/${encodeURIComponent(name)}`, body);
      toast.success("已保存");
      onSaved(name);
    } catch (e) {
      setError(e);
    } finally {
      setSaving(false);
    }
  }, [actionInfo, actions, migrateData, movingScriptServer, name, onSaved, ready, saving, server, spec]);

  useImperativeHandle(
    ref,
    () => ({
      save: () => void save(),
      discard,
    }),
    [save, discard],
  );

  const presets: [string, string][] = [
    ["每小时", "0 * * * *"],
    ["每天 03:00", "0 3 * * *"],
    ["每周一 03:00", "0 3 * * 1"],
    ["每月 1 号 03:00", "0 3 1 * *"],
  ];

  const [viewMode, setViewMode] = useState<"form" | "json">("form");
  const [toolsEl, setToolsEl] = useState<HTMLElement | null>(null);
  useEffect(() => {
    if (task && active) {
      setToolsEl(document.getElementById("detail-tab-tools"));
    }
  }, [task, active]);

  const topTools =
    task && kind !== "action" && active && toolsEl
      ? createPortal(
          <Segmented
            value={viewMode}
            onChange={setViewMode}
            options={[
              ["form", "表单"],
              ["json", "JSON"],
            ]}
          />,
          toolsEl,
        )
      : null;

  const mainFields = (
    <div className="grid min-w-0 grid-cols-1 gap-4">
      <Field label="任务类型">
        {task ? (
          <span className="text-body">{KIND[kind]}</span>
        ) : (
          <div className="flex flex-wrap gap-1.5">
            {(Object.keys(KIND) as Kind[]).map((value) => (
              <Button
                key={value}
                type="button"
                size="sm"
                variant={kind === value ? "secondary" : "outline"}
                className={
                  kind === value
                    ? "border-primary/50 bg-primary/10 text-primary"
                    : undefined
                }
                aria-pressed={kind === value}
                onClick={() => setKind(value)}
              >
                {KIND[value]}
              </Button>
            ))}
          </div>
        )}
        {!task && DESCRIPTIONS[kind] && (
          <span className="text-xs text-muted-foreground">
            {DESCRIPTIONS[kind]}
          </span>
        )}
      </Field>
      <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
        <Field
          label="名称"
          htmlFor="task-name"
          help={clash ? "名称已被占用" : undefined}
        >
          <Input
            id="task-name"
            disabled={!!task}
            value={name}
            onChange={(e) => setName(toName(e.target.value))}
            className={monoInput}
          />
        </Field>
        {kind !== "exec" && kind !== "action" && (
          <Field label="服务器" htmlFor="task-server">
            <Picker
              id="task-server"
              value={server}
              options={serverOptions(servers)}
              onChange={setServer}
            />
          </Field>
        )}
        {kind === "exec" && (
          <Field label="服务" htmlFor="task-service">
            <Picker
              id="task-service"
              value={service}
              options={services.map((v) => ({ value: v.name, label: v.name }))}
              onChange={setService}
            />
          </Field>
        )}
        {kind === "action" && (
          <Field label="服务" htmlFor="task-service">
            <AppSelect
              id="task-service"
              ariaLabel="服务"
              className="w-full"
              value={action.service}
              disabled={!bindings.data?.length}
              placeholder={bindings.data?.length === 0 ? "暂无已绑定动作的服务" : "请选择"}
              options={(bindings.data ?? []).map(({ name }) => ({ value: name, label: name }))}
              onValueChange={(value) => {
                if (value !== action.service) {
                  setAction(actionDraft(undefined, value));
                  setCatchUp("");
                }
              }}
            />
            <ErrorNote error={bindings.error} />
          </Field>
        )}
      </div>
      {kind === "action" && (
        <>
          <Field label="动作" htmlFor="task-action" help={actionInfo?.about}>
            <AppSelect
              id="task-action"
              ariaLabel="动作"
              className="w-full"
              value={action.action}
              disabled={!choices.length}
              placeholder={catalog.data && !choices.length ? "暂无可用动作" : "请选择"}
              options={choices.map(([value, info]) => ({
                value, label: value, hint: actionEffectLabel(info.effect).text,
              }))}
              onValueChange={(value) => {
                if (value !== action.action) {
                  setAction({ kind, service: action.service, action: value });
                  setCatchUp("");
                }
              }}
            />
            <ErrorNote error={catalog.error} />
          </Field>
          {actionInfo && sortedActionArgs(actionInfo.args).map(({ name, required, about }) => {
            const arg = actionInfo.args[name];
            const raw = action.args && Object.hasOwn(action.args, name) ? action.args[name] : undefined;
            const values = Array.isArray(raw) ? raw : [raw ?? ""];
            const replace = (next: (string | number)[]) =>
              setAction({ ...action, args: { ...action.args, [name]: arg.repeat ? next : next[0] } });
            return (
              <Field
                key={name}
                label={<><span className="font-mono break-all">{name}</span>
                  {required && arg.default == null && <span className="text-primary">必填</span>}
                </>}
                help={about}
                note={arg.repeat && (
                  <Button variant="ghost" size="sm" onClick={() => replace([...values, ""])}>
                    <PlusIcon className="size-3.5" />添加
                  </Button>
                )}
              >
                {values.map((value, index) => {
                  const change = (v: string) => replace(values.map((x, i) => i === index ? v : x));
                  return (
                    <div key={index} className="flex items-center gap-2">
                      {arg.type === "string" ? (
                        <SecretVarInput ariaLabel={name} onlySecrets={sensitiveArg(name)} value={String(value)} onChange={change} />
                      ) : (
                        <ArgInput name={name} arg={arg} value={String(value)} onChange={change} />
                      )}
                      {arg.repeat && (
                        <Button size="icon-sm" variant="ghost" aria-label="删除" onClick={() => replace(values.filter((_, i) => i !== index))}>
                          <Trash2Icon className="size-3.5" />
                        </Button>
                      )}
                    </div>
                  );
                })}
              </Field>
            );
          })}
          {actionInfo && Object.keys(action.args ?? {}).filter((key) => !Object.hasOwn(actionInfo.args, key)).map((key) => (
            <Line key={key} label={`已失效参数 ${key}`}>
              <Button variant="outline" size="sm" onClick={() => {
                const args = { ...action.args };
                delete args[key];
                setAction({ ...action, args });
              }}>移除</Button>
            </Line>
          ))}
          {actionInfo && (!!actionInfo.returns?.length || !!notifyFields.length) && (
            <Field label="推送返回字段">
              <div className="flex flex-wrap gap-4 text-sm">
                {[...new Set([...(actionInfo.returns ?? []), ...notifyFields])].map((field) => (
                  <label key={field} className="flex items-center gap-2 break-all">
                    <Checkbox
                      aria-label={field}
                      checked={notifyFields.includes(field)}
                      disabled={notifyFields.length >= 20 && !notifyFields.includes(field)}
                      onCheckedChange={(checked) => setAction({
                        ...action,
                        notify_fields: checked ? [...notifyFields, field] : notifyFields.filter((f) => f !== field),
                      })}
                    />
                    {field}
                  </label>
                ))}
              </div>
            </Field>
          )}
        </>
      )}
      {kind === "exec" &&
        (services.find((v) => v.name === service)?.containers?.length ?? 0) >
          1 && (
          <Field label="容器" htmlFor="task-container">
            <Input
              id="task-container"
              value={container}
              onChange={(e) => setContainer(e.target.value)}
              placeholder="默认第一个容器"
              className={monoInput}
            />
          </Field>
        )}
      {kind === "container" && (
        <Field label="镜像" htmlFor="task-image">
          <Input
            id="task-image"
            value={image}
            onChange={(e) => setImage(e.target.value)}
            className={monoInput}
          />
        </Field>
      )}
      {kind === "script" && (
        <>
          <Field label="运行环境" note={runtimeUnsupported ? "当前控制面不支持独立运行环境" : selected?.spec.base}>
            <AppSelect
              ariaLabel="运行环境"
              className="w-full"
              value={runtimeEnv ?? runtime}
              options={[
                ...Object.entries(runtimeLabels).map(([value, label]) => ({ value, label })),
                ...custom.map((r) => ({ value: r.name, label: r.name + " · " + runtimeLabels[r.spec.lang], hint: r.spec.base })),
                ...(runtimeEnv && !selected ? [{ value: runtimeEnv, label: runtimeEnv + (runtimes.loading ? "" : " · 不可用") }] : []),
              ]}
              onValueChange={(value) => {
                const env = custom.find((r) => r.name === value);
                if (!env && !Object.hasOwn(runtimeLabels, value)) return;
                setRuntime(env?.spec.lang ?? value as ScriptRuntime);
                setRuntimeEnv(env?.name);
              }}
            />
            {!runtimeUnsupported && <ErrorNote error={runtimes.error} />}
          </Field>
          <Field label="代码" htmlFor="task-code">
            {runtime === "shell" ? (
              <CodeEditor
                id="task-code"
                lang="shell"
                value={code}
                onChange={setCode}
                className="min-h-64"
              />
            ) : (
              <Textarea
                id="task-code"
                rows={12}
                spellCheck={false}
                value={code}
                onChange={(e) => setCode(e.target.value)}
                className="min-h-64 font-mono text-xs"
              />
            )}
          </Field>
          {!runtimeEnv && runtime !== "shell" && (
            <Field label="依赖" htmlFor="task-deps">
              <Textarea
                id="task-deps"
                rows={4}
                spellCheck={false}
                value={deps}
                onChange={(e) => setDeps(e.target.value)}
                className="font-mono text-xs"
              />
            </Field>
          )}
          {!runtimeEnv && (
            <Field label="镜像" htmlFor="task-script-image">
              <Input
                id="task-script-image"
                value={scriptImage}
                onChange={(e) => setScriptImage(e.target.value)}
                className={monoInput}
              />
            </Field>
          )}
          {!task && (
            <label className="flex items-center gap-2 text-sm">
              <Checkbox checked={hook} onCheckedChange={(v) => setHook(!!v)} />
              可以用网址触发
            </label>
          )}
        </>
      )}
      {kind !== "ping" && kind !== "script" && kind !== "action" && (
        <Field label="命令" htmlFor="task-command">
          <CodeEditor
            id="task-command"
            lang="shell"
            value={command}
            onChange={setCommand}
            heightClass="h-28"
          />
        </Field>
      )}
      {(kind === "container" || kind === "script") && (
        <div className="grid gap-4 sm:grid-cols-2">
          <Field label="环境变量" htmlFor="task-env">
            <Textarea
              id="task-env"
              value={env}
              onChange={(e) => setEnv(e.target.value)}
              className="min-h-16 font-mono text-xs"
              placeholder="KEY=VALUE"
            />
          </Field>
          {kind === "container" && (
            <Field label="挂载" htmlFor="task-mounts">
              <Textarea
                id="task-mounts"
                value={mounts}
                onChange={(e) => setMounts(e.target.value)}
                className="min-h-16 font-mono text-xs"
                placeholder="/srv/app:/data:ro"
              />
            </Field>
          )}
        </div>
      )}
    </div>
  );

  const actionOptions = kind === "action" && (
    <>
      <Line label="服务停用时跳过">
        <Switch checked={skipStopped} onCheckedChange={setSkipStopped} aria-label="服务停用时跳过" />
      </Line>
      {actionInfo?.effect === "read" && (
        <Line label="错过补跑（分钟）">
          <Input
            aria-label="错过补跑（分钟）"
            inputMode="numeric"
            className={cn(monoInput, "w-32 text-right")}
            placeholder="不补跑"
            value={catchUp}
            onChange={(e) => setCatchUp(e.target.value.replace(/\D/g, ""))}
          />
        </Line>
      )}
    </>
  );
  const timeoutLabel = kind === "action" ? "超时（1–30 秒）" : "超时（秒）";
  const scheduleBlock = (
    <div className="grid min-w-0 grid-cols-1 gap-4 sm:grid-cols-[minmax(0,1fr)_12rem]">
      <Field
        label={kind === "ping" ? "预期运行时间" : "时间"}
        htmlFor="task-schedule"
        note={
          <span className={validSchedule ? undefined : "text-destructive"}>
            {manualOnly
              ? "只手动运行"
              : validSchedule
                ? `${cronText(schedule) ? `${cronText(schedule)} · ` : ""}北京时间`
                : "要 5 段"}
          </span>
        }
      >
        <Input
          id="task-schedule"
          value={schedule}
          onChange={(e) => setSchedule(e.target.value)}
          placeholder="0 3 * * *"
          className={cn(monoInput, !validSchedule && "border-destructive")}
        />
        <div className="flex flex-wrap gap-1.5">
          {presets.map(([label, value]) => (
            <button
              type="button"
              key={value}
              className="h-6 rounded-full border px-2.5 text-meta text-muted-foreground hover:border-primary hover:text-primary cursor-pointer"
              onClick={() => setSchedule(value)}
            >
              {label}
            </button>
          ))}
        </div>
      </Field>
      {kind === "ping" ? (
        <Field label="宽限（分钟）" htmlFor="task-grace">
          <Input
            id="task-grace"
            inputMode="numeric"
            className={monoInput}
            value={grace}
            onChange={(e) => setGrace(e.target.value.replace(/\D/g, ""))}
          />
        </Field>
      ) : (
        <Field label={timeoutLabel} htmlFor="task-timeout">
          <Input
            id="task-timeout"
            inputMode="numeric"
            className={monoInput}
            value={timeout}
            onChange={(e) => setTimeout_(e.target.value.replace(/\D/g, ""))}
          />
        </Field>
      )}
    </div>
  );

  if (task) {
    if (viewMode === "json") {
      const rawJson = JSON.stringify(spec(), null, 2);
      return (
        <>
          {topTools}
          <Panel>
            <div className="flex items-center justify-between border-b px-4 py-2.5 text-body">
              <span className="font-mono text-meta text-muted-foreground">
                {task.name}.json
              </span>
              <Button
                type="button"
                variant="ghost"
                size="sm"
                className="text-muted-foreground"
                onClick={() => {
                  navigator.clipboard?.writeText(rawJson);
                  toast.success("已复制");
                }}
              >
                复制 JSON
              </Button>
            </div>
            <div className="p-3">
              <CodeBlock lang="json" code={rawJson} maxHeightClass="max-h-[70vh]" />
            </div>
          </Panel>
        </>
      );
    }

    const cronPresetValue = presets.some(([, c]) => c === schedule.trim())
      ? schedule.trim()
      : kind === "script" && !schedule.trim()
        ? "__manual"
        : "__custom";

    const basicTitle = kind === "action" ? "基本信息与动作" : "基本信息与命令";
    return (
      <>
        {topTools}
        <AnchorSettingsLayout
          sections={[
            {
              id: "tsk-sec-basic",
              label: basicTitle,
              dirty: dirtySections.includes(basicSection),
            },
            ...(kind === "script"
              ? [{ id: "tsk-sec-backup", label: "数据备份" }]
              : []),
            {
              id: "tsk-sec-when",
              label: "何时运行",
              dirty:
                dirtySections.includes("何时运行") ||
                dirtySections.includes("运行开关"),
            },
            ...(kind === "action" ? [] : [{
              id: "tsk-sec-result",
              label: "失败与通知",
              dirty: dirtySections.includes("高级选项"),
            }]),
            ...(onDelete ? [{ id: "tsk-sec-danger", label: "危险操作" }] : []),
          ]}
        >
          <section id="tsk-sec-basic" className={FORM_SECTION}>
            <SectionTitle>{basicTitle}</SectionTitle>
            <Panel className="divide-y text-body">
              <div className="p-5">{mainFields}</div>
              {kind === "script" && (
                <Line label="可以用网址触发">
                  <Switch
                    checked={hook}
                    onCheckedChange={setHook}
                    aria-label="可以用网址触发"
                  />
                </Line>
              )}
            </Panel>
          </section>

          {kind === "script" && (
            <section id="tsk-sec-backup" className={FORM_SECTION}>
              <SectionTitle>数据备份</SectionTitle>
              <Panel className="divide-y text-body">
                <Line label="自动备份 /data 目录">
                  <Switch
                    checked={backupEnabled}
                    onCheckedChange={(checked) => {
                      setBackupEnabled(checked);
                      if (checked && !backupTo) {
                        const candidate = (status?.servers ?? []).find(
                          (sv) => sv.joined && sv.name !== server,
                        );
                        if (candidate) setBackupTo(candidate.name);
                      }
                    }}
                    aria-label="自动备份 /data 目录"
                  />
                </Line>
                {backupEnabled && (
                  <div className="p-5 grid gap-4">
                    <Field
                      label="备份目标服务器"
                      note={
                        backupSameServer ? (
                          <span className="text-destructive">
                            备份目标不能与任务执行服务器相同
                          </span>
                        ) : (
                          "每天自动把 /data 增量备份到目标服务器"
                        )
                      }
                    >
                      <AppSelect
                        ariaLabel="备份目标服务器"
                        value={backupTo}
                        placeholder="请选择备份服务器"
                        className="w-full font-mono"
                        onValueChange={setBackupTo}
                        options={(status?.servers ?? [])
                          .filter((sv) => sv.joined && sv.name !== server)
                          .map((sv) => ({ value: sv.name, label: sv.name }))}
                      />
                    </Field>
                    <fieldset className="space-y-1.5">
                      <legend className="text-meta text-muted-foreground">
                        保留策略
                      </legend>
                      <div className="flex flex-wrap gap-3">
                        <label className="flex items-center gap-1">
                          <Input
                            className="w-16 px-1 text-center font-mono"
                            inputMode="numeric"
                            aria-label="保留天数"
                            value={backupDaily}
                            onChange={(e) =>
                              setBackupDaily(e.target.value.replace(/\D/g, ""))
                            }
                          />
                          天
                        </label>
                        <label className="flex items-center gap-1">
                          <Input
                            className="w-16 px-1 text-center font-mono"
                            inputMode="numeric"
                            aria-label="保留周数"
                            value={backupWeekly}
                            onChange={(e) =>
                              setBackupWeekly(e.target.value.replace(/\D/g, ""))
                            }
                          />
                          周
                        </label>
                        <label className="flex items-center gap-1">
                          <Input
                            className="w-16 px-1 text-center font-mono"
                            inputMode="numeric"
                            aria-label="保留月数"
                            value={backupMonthly}
                            onChange={(e) =>
                              setBackupMonthly(e.target.value.replace(/\D/g, ""))
                            }
                          />
                          月
                        </label>
                      </div>
                      {!backupRetentionValid && (
                        <span className="text-meta text-destructive">
                          上限为 365 天、104 周、60 月，不能全为 0
                        </span>
                      )}
                    </fieldset>
                    <Field label="不备份的路径（每行一条）" htmlFor="task-backup-exclude">
                      <Textarea
                        id="task-backup-exclude"
                        rows={2}
                        placeholder="cache/"
                        className="font-mono text-body"
                        value={backupExclude}
                        onChange={(e) => setBackupExclude(e.target.value)}
                      />
                    </Field>
                  </div>
                )}
              </Panel>
            </section>
          )}

          <section id="tsk-sec-when" className={FORM_SECTION}>
            <SectionTitle>何时运行</SectionTitle>
            <Panel className="divide-y text-body">
              <div className="px-5 py-4 grid min-w-0 grid-cols-1 sm:grid-cols-[minmax(0,1fr)_12rem] gap-3">
                <Field
                  label={kind === "ping" ? "预期运行时间" : "排期"}
                  htmlFor="task-schedule"
                  note={
                    <span className={validSchedule ? undefined : "text-destructive"}>
                      {kind === "script" && !schedule.trim()
                        ? "只手动运行"
                        : validSchedule
                          ? `${cronText(schedule) ? `${cronText(schedule)} · ` : ""}北京时间`
                          : "要 5 段"}
                    </span>
                  }
                >
                  <Input
                    id="task-schedule"
                    value={schedule}
                    onChange={(e) => setSchedule(e.target.value)}
                    placeholder="0 3 * * *"
                    className={cn(monoInput, !validSchedule && "border-destructive")}
                  />
                </Field>
                <Field label="常用">
                  <AppSelect
                    ariaLabel="常用 Cron 排期"
                    value={cronPresetValue}
                    onValueChange={(v) => {
                      if (v === "__custom") return;
                      setSchedule(v === "__manual" ? "" : v);
                    }}
                    className="w-full"
                    options={[
                      { value: "__custom", label: "自定义 Cron" },
                      ...presets.map(([label, value]) => ({ value, label })),
                      ...(kind === "script"
                        ? [{ value: "__manual", label: "只手动运行" }]
                        : []),
                    ]}
                  />
                </Field>
              </div>
              {kind === "ping" ? (
                <Line label="宽限（分钟）">
                  <Input
                    id="task-grace"
                    inputMode="numeric"
                    className={cn(monoInput, "w-32 text-right")}
                    value={grace}
                    onChange={(e) => setGrace(e.target.value.replace(/\D/g, ""))}
                  />
                </Line>
              ) : (
                <Line label={timeoutLabel}>
                  <Input
                    id="task-timeout"
                    inputMode="numeric"
                    className={cn(monoInput, "w-32 text-right")}
                    value={timeout}
                    onChange={(e) => setTimeout_(e.target.value.replace(/\D/g, ""))}
                  />
                </Line>
              )}
              <Line label="启用">
                <Switch
                  checked={enabled}
                  onCheckedChange={setEnabled}
                  aria-label="启用"
                />
              </Line>
              {kind === "action" && (
                <Line label="通知">
                  <Switch checked={notify} onCheckedChange={setNotify} aria-label="通知" />
                </Line>
              )}
              {actionOptions}
            </Panel>
          </section>

          {kind !== "action" && <section id="tsk-sec-result" className={FORM_SECTION}>
            <SectionTitle>失败与通知</SectionTitle>
            <Panel className="divide-y text-body">
              <Line label="失败时通知">
                <Switch
                  checked={notify}
                  onCheckedChange={setNotify}
                  aria-label="失败时通知"
                />
              </Line>
              <Line label="仅输出变化时通知">
                <Switch
                  checked={notifyOnChange}
                  onCheckedChange={setNotifyOnChange}
                  aria-label="仅输出变化时通知"
                />
              </Line>
              <Line label="输出为空时告警">
                <Switch
                  checked={warnIfEmpty}
                  onCheckedChange={setWarnIfEmpty}
                  aria-label="输出为空时告警"
                />
              </Line>
              {kind !== "ping" && kind !== "host" && (
                <Line label="走服务器出口出网">
                  <Switch
                    checked={useEgress}
                    onCheckedChange={setUseEgress}
                    aria-label="走服务器出口出网"
                  />
                </Line>
              )}
              <Line label="期望输出">
                <Input
                  id="task-expect"
                  value={expectOutput}
                  onChange={(e) => setExpectOutput(e.target.value)}
                  className={cn(monoInput, "w-72 max-w-full")}
                  placeholder="留空不校验"
                />
              </Line>
              {expectOutput.trim() && (
                <Line label="期望输出按正则匹配">
                  <Switch
                    checked={expectRegex}
                    onCheckedChange={setExpectRegex}
                    aria-label="期望输出按正则匹配"
                  />
                </Line>
              )}
              <Line label="产物大小上限 (MB)">
                <Input
                  id="task-art-mb"
                  inputMode="numeric"
                  className={cn(monoInput, "w-32 text-right")}
                  placeholder="默认"
                  value={artifactsMaxMb}
                  onChange={(e) =>
                    setArtifactsMaxMb(e.target.value.replace(/\D/g, ""))
                  }
                />
              </Line>
              <Line label="保留产物份数">
                <Input
                  id="task-art-keep"
                  inputMode="numeric"
                  className={cn(monoInput, "w-32 text-right")}
                  placeholder="默认"
                  value={artifactsKeep}
                  onChange={(e) =>
                    setArtifactsKeep(e.target.value.replace(/\D/g, ""))
                  }
                />
              </Line>
            </Panel>
          </section>}

          {onDelete && (
            <section id="tsk-sec-danger" className={FORM_SECTION}>
              <SectionTitle>危险操作</SectionTitle>
              <Panel className="border-destructive/30 divide-y text-body">
                <div className="flex items-center justify-between gap-3 px-5 py-3 min-h-14">
                  <span>删除任务</span>
                  <Button
                    type="button"
                    variant="outline"
                    size="sm"
                    className="text-destructive"
                    onClick={onDelete}
                  >
                    <Trash2Icon className="size-3.5" />
                    删除
                  </Button>
                </div>
              </Panel>
            </section>
          )}

          <div>
            <ErrorNote error={error} />
            <div className="flex flex-wrap items-center justify-end gap-2">
              {movingScriptServer && (
                <label className="mr-auto flex items-center gap-2 text-body">
                  <Checkbox
                    checked={migrateData}
                    onCheckedChange={(v) => setMigrateData(!!v)}
                  />
                  <span>迁移 /data 持久目录（默认开启）</span>
                </label>
              )}
              {isDirty && (
                <Button
                  type="button"
                  variant="outline"
                  disabled={saving}
                  onClick={discard}
                >
                  放弃改动
                </Button>
              )}
              <Button
                type="button"
                disabled={!ready || saving || (!isDirty && !(task.action_issue && actionInfo?.effect === "write"))}
                onClick={() => void save()}
              >
                {saving ? "保存中…" : movingScriptServer ? "预览迁移计划" : "保存"}
              </Button>
            </div>
          </div>
        </AnchorSettingsLayout>
      </>
    );
  }

  return (
    <div className="flex min-h-0 flex-col">
      <div className="min-h-0 overflow-y-auto p-4 sm:p-5">
        {mainFields}
        <SectionTitle>什么时候</SectionTitle>
        {scheduleBlock}
        <SectionTitle>其他</SectionTitle>
        <div className="flex flex-wrap gap-4 text-sm">
          <label className="flex items-center gap-2">
            <Checkbox
              checked={enabled}
              onCheckedChange={(v) => setEnabled(!!v)}
            />
            启用
          </label>
          <label className="flex items-center gap-2">
            <Checkbox checked={notify} onCheckedChange={(v) => setNotify(!!v)} />
            {kind === "action" ? "通知" : "失败时通知"}
          </label>
        </div>
        {kind === "action" ? (
          <Panel className="mt-3 divide-y text-body">{actionOptions}</Panel>
        ) : <>
        <SectionTitle>高级选项</SectionTitle>
        <div className="grid gap-3 text-sm">
          <div className="flex flex-wrap gap-4">
            <label className="flex items-center gap-2">
              <Checkbox
                checked={notifyOnChange}
                onCheckedChange={(v) => setNotifyOnChange(!!v)}
              />
              仅输出变化时通知
            </label>
            <label className="flex items-center gap-2">
              <Checkbox
                checked={warnIfEmpty}
                onCheckedChange={(v) => setWarnIfEmpty(!!v)}
              />
              输出为空时告警
            </label>
            {kind !== "ping" && kind !== "host" && (
              <label className="flex items-center gap-2">
                <Checkbox
                  checked={useEgress}
                  onCheckedChange={(v) => setUseEgress(!!v)}
                />
                走服务器出口出网
              </label>
            )}
          </div>
          <div className="grid gap-3 sm:grid-cols-2">
            <Field label="期望输出" htmlFor="task-expect">
              <Input
                id="task-expect"
                value={expectOutput}
                onChange={(e) => setExpectOutput(e.target.value)}
                className="font-mono text-xs"
                placeholder="留空不校验"
              />
            </Field>
            <div className="flex items-end pb-2">
              <label className="flex items-center gap-2">
                <Checkbox
                  checked={expectRegex}
                  onCheckedChange={(v) => setExpectRegex(!!v)}
                />
                期望输出按正则匹配
              </label>
            </div>
            <Field label="产物大小上限 (MB)" htmlFor="task-art-mb">
              <Input
                id="task-art-mb"
                inputMode="numeric"
                value={artifactsMaxMb}
                onChange={(e) =>
                  setArtifactsMaxMb(e.target.value.replace(/\D/g, ""))
                }
              />
            </Field>
            <Field label="保留产物份数" htmlFor="task-art-keep">
              <Input
                id="task-art-keep"
                inputMode="numeric"
                value={artifactsKeep}
                onChange={(e) =>
                  setArtifactsKeep(e.target.value.replace(/\D/g, ""))
                }
              />
            </Field>
          </div>
        </div>
        </>}
      </div>
      <div className="shrink-0 border-t px-5 py-3">
        <ErrorNote error={error} />
        <div className="flex flex-wrap items-center justify-end gap-2">
          {onCancel && (
            <Button variant="ghost" disabled={saving} onClick={onCancel}>
              取消
            </Button>
          )}
          <Button
            disabled={!ready || saving}
            onClick={() => void save()}
          >
            {saving ? "保存中…" : "保存"}
          </Button>
        </div>
      </div>
    </div>
  );
});
