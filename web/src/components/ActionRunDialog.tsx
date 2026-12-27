import { useEffect, useLayoutEffect, useRef, useState } from "react";
import { CheckIcon, CopyIcon, EyeIcon, EyeOffIcon, LoaderCircleIcon, PlusIcon, Trash2Icon, UploadIcon, XIcon } from "lucide-react";
import { ActionResultView, hasResultData } from "@/components/ActionResultView";
import { Notice } from "@/components/common";
import { Field, monoInput } from "@/components/fields";
import { ConfirmDialog, Facts } from "@/components/kit";
import { bytes } from "@/components/metrics";
import { Tag } from "@/components/StatusBits";
import { Button } from "@/components/ui/button";
import { Dialog, DialogBody, DialogContent, DialogFooter, DialogHeader, DialogTitle } from "@/components/ui/dialog";
import { Input } from "@/components/ui/input";
import {
  actionEffectLabel, ActionChanged, ActionError, actionLabel, initialActionFields, invokeAction, prepareAction,
  sensitiveArg, sortedActionArgs, type ActionResult, type SavedFile,
} from "@/lib/serviceActions";
import type { ActionArg, ActionInfo } from "@/types";

export function ArgInput({ name, arg, value, onChange }: {
  name: string;
  arg: ActionArg;
  value: string;
  onChange: (s: string) => void;
}) {
  const input = useRef<HTMLInputElement>(null);
  const [show, setShow] = useState(false);
  const sensitive = sensitiveArg(name);
  const Eye = show ? EyeOffIcon : EyeIcon;
  // 只更新输入框的当前值，避免把参数写进 HTML 的 value 属性。
  useLayoutEffect(() => {
    if (input.current && input.current.value !== value) input.current.value = value;
  }, [value]);
  return (
    <>
      <Input
        ref={input}
        aria-label={name}
        type={sensitive && !show ? "password" : "text"}
        inputMode={arg.type === "int" ? "numeric" : undefined}
        className={monoInput}
        placeholder={arg.type === "bytes" ? "如 50GiB" : arg.type === "time_ms" ? "如 30d 或 2026-12-31" : undefined}
        autoComplete="off"
        spellCheck={false}
        onChange={(e) => onChange(e.target.value)}
      />
      {sensitive && (
        <Button type="button" variant="ghost" size="icon-sm" aria-label={show ? "隐藏" : "显示"} onClick={() => setShow(!show)}>
          <Eye className="size-4" />
        </Button>
      )}
    </>
  );
}

function Parameters({ collapsed, children }: { collapsed: boolean; children: React.ReactNode }) {
  if (!collapsed) return children;
  return (
    <details className="space-y-4">
      <summary className="cursor-pointer">参数</summary>
      {children}
    </details>
  );
}

type State = "idle" | "confirm" | "running" | "cancelled" | "uncertain" | ActionError | ActionResult | SavedFile;

export function ActionRunDialog({ service, actionName, info: initialInfo, runnable, autoRun, onClose }: {
  service: string;
  actionName: string;
  info: ActionInfo;
  runnable: boolean;
  autoRun?: { onChanged: () => void };
  onClose: () => void;
}) {
  const [info] = useState(initialInfo);
  const [fields, setFields] = useState(() => initialActionFields(info));
  const [file, setFile] = useState<File>();
  const [submitted, setSubmitted] = useState(false);
  const [state, setState] = useState<State>("idle");
  const [progress, setProgress] = useState("");
  const [percent, setPercent] = useState<number>();
  const [copied, setCopied] = useState(false);
  const fileInput = useRef<HTMLInputElement>(null);
  const inFlight = useRef<AbortController | null>(null);
  const downloadUrl = useRef<string | undefined>(undefined);
  const write = info.effect === "write";
  const effect = actionEffectLabel(info.effect);
  const label = write ? "执行修改" : actionLabel(info);
  const rows = sortedActionArgs(info.args);
  const { args, header, errors } = prepareAction(info, fields, file);
  const invalid = Object.keys(errors).length > 0;
  const invalidFile = !!file && rows.some(({ name }) => info.args[name].type === "file" && errors[name]);
  const [automatic] = useState(() => autoRun && runnable && !invalid
    && info.effect === "read" && info.response === "json" && !Object.values(info.args).some((arg) => arg.type === "file"));
  const form = (state === "idle" && !automatic) || state === "confirm";
  const running = state === "running" || (state === "idle" && automatic);
  const reply = typeof state === "object" && "result" in state ? state : undefined;
  const saved = typeof state === "object" && "filename" in state ? state : undefined;
  const fileLabel = file && `${file.name}（${bytes(file.size)}）`;

  function release() {
    inFlight.current?.abort();
    if (downloadUrl.current) URL.revokeObjectURL(downloadUrl.current);
    downloadUrl.current = undefined;
  }
  useEffect(() => release, []);
  // 以刚拉取的详情和表单校验为准。StrictMode 第一次挂载的清理会撤销待执行的任务。
  const autoRan = useRef(false);
  useEffect(() => {
    if (!automatic || autoRan.current) return;
    const timer = window.setTimeout(() => {
      autoRan.current = true;
      void run(true);
    }, 0);
    return () => window.clearTimeout(timer);
  }, []);
  function close() {
    release();
    onClose();
  }

  async function run(auto = false) {
    if (inFlight.current || !runnable || invalid) return;
    const controller = new AbortController();
    inFlight.current = controller;
    setState("running");
    setCopied(false);
    setPercent(file && info.response !== "file" ? 0 : undefined);
    setProgress(file ? `正在上传 ${fileLabel}` : info.response === "file" ? "正在下载…" : "正在执行…");
    try {
      const result = await invokeAction(service, actionName, info, args, file, header, controller.signal, (loaded, total, uploading) => {
        const size = bytes(loaded) + (total == null ? "" : "/" + bytes(total));
        if (uploading && file) {
          const pct = total ? Math.floor(100 * loaded / total) : 100;
          setPercent(pct);
          setProgress(pct === 100 ? "已上传，等待应用响应…" : `正在上传 ${file.name} · ${size} (${pct}%)`);
        } else {
          setProgress(`正在下载 · ${size}`);
        }
      }, auto);
      if ("objectUrl" in result && result.objectUrl) {
        const url = result.objectUrl;
        downloadUrl.current = url;
        setTimeout(() => {
          URL.revokeObjectURL(url);
          if (downloadUrl.current === url) downloadUrl.current = undefined;
        }, 1000);
      }
      controller.signal.throwIfAborted();
      setState(result);
    } catch (err) {
      if (controller.signal.aborted || (err instanceof DOMException && err.name === "AbortError")) {
        setState("cancelled");
      } else if (auto && autoRun && err instanceof ActionChanged) {
        autoRun.onChanged();
      } else {
        const error = err instanceof ActionError ? err : new ActionError("请求超时或连接中断", true);
        setState(write && error.uncertain ? "uncertain" : error);
      }
    } finally {
      inFlight.current = null;
    }
  }

  function submit() {
    setSubmitted(true);
    if (!invalid && runnable) {
      if (write) setState("confirm");
      else void run();
    }
  }

  return (
    <Dialog open onOpenChange={(open) => !open && close()}>
      <DialogContent
        aria-describedby={undefined}
        className="flex flex-col gap-0 overflow-hidden p-0 sm:max-w-2xl"
        onKeyDownCapture={(event) => {
          if (event.repeat && (event.key === "Enter" || (event.key === " " && event.target instanceof HTMLButtonElement))) event.preventDefault();
        }}
      >
        <DialogHeader className="border-b px-5 py-4 pr-12 text-left">
          <DialogTitle className="flex flex-wrap items-center gap-2 break-all">
            <span className="font-mono">{service}</span> / <span className="font-mono">{actionName}</span>
            <Tag tone={effect.tone}>{effect.text}</Tag>
          </DialogTitle>
          {info.about && <div className="text-meta text-muted-foreground wrap-anywhere">{info.about}</div>}
        </DialogHeader>
        {(!form || rows.length > 0) && (
          <DialogBody className="p-5 space-y-4">
            {(form || (automatic && !running && rows.length > 0)) && (
              <Parameters collapsed={!form}>
                {rows.map(({ name, about, required }) => {
                  const arg = info.args[name];
                  const values = fields[name];
                  const replace = (next: string[]) => setFields({ ...fields, [name]: next });
                  return (
                    <Field
                      key={name}
                      label={<><span className="font-mono break-all">{name}</span>{required && <span className="text-primary">必填</span>}</>}
                      help={about}
                      note={arg.repeat && (
                        <Button variant="ghost" size="sm" onClick={() => replace([...values, ""])}>
                          <PlusIcon className="size-3.5" />添加
                        </Button>
                      )}
                    >
                      {arg.type === "file" ? (
                        <div className="flex items-center gap-2">
                          <input type="file" hidden ref={fileInput} onChange={(e) => {
                            setFile(e.target.files?.[0]);
                            e.target.value = "";
                          }} />
                          <Button variant="outline" size="sm" onClick={() => fileInput.current?.click()}>
                            <UploadIcon />选择文件
                          </Button>
                          {file && <>
                            <span className="min-w-0 text-meta break-all">{fileLabel}</span>
                            <Button size="icon-xs" variant="ghost" aria-label="清除文件" onClick={() => setFile(undefined)}><XIcon /></Button>
                          </>}
                        </div>
                      ) : values.map((value, index) => (
                        <div key={index} className="flex items-center gap-2">
                          <ArgInput name={name} arg={arg} value={value} onChange={(v) => replace(values.map((x, i) => i === index ? v : x))} />
                          {arg.repeat && (
                            <Button size="icon-sm" variant="ghost" aria-label="删除" onClick={() => replace(values.filter((_, i) => i !== index))}>
                              <Trash2Icon className="size-3.5" />
                            </Button>
                          )}
                        </div>
                      ))}
                      {errors[name] && (submitted || (arg.type === "file" && file)) && (
                        <div className="text-xs text-destructive">{errors[name]}</div>
                      )}
                    </Field>
                  );
                })}
              </Parameters>
            )}
            {running && (
              <Notice kind="info" className="space-y-2">
                <div className="flex items-center gap-2 break-all">
                  <LoaderCircleIcon className="size-4 shrink-0 animate-spin" />{progress || "正在执行…"}
                </div>
                {percent != null && (
                  <div className="h-1.5 rounded-full bg-secondary overflow-hidden">
                    <div className="h-full bg-primary" style={{ width: percent + "%" }} />
                  </div>
                )}
              </Notice>
            )}
            {state === "cancelled" && <Notice kind="warn">{write ? "已取消；修改请求可能已送达应用，结果未知" : "已取消"}</Notice>}
            {state === "uncertain" && (
              <Notice kind="warn">
                <div className="font-medium">结果未知</div>
                未能确认执行结果，修改可能已生效。请先用查询动作核对现状。
              </Notice>
            )}
            {state instanceof ActionError && <Notice kind="bad" className="break-all">{state.message}{state.hint && <div>{state.hint}</div>}</Notice>}
            {saved && <Notice kind="ok" className="break-all">已开始保存文件：{saved.filename}（{bytes(saved.size)}）</Notice>}
            {reply?.warning && <Notice kind="warn">{reply.warning}</Notice>}
            {reply && <ActionResultView result={reply.result} returns={info.returns} />}
          </DialogBody>
        )}
        <DialogFooter className="border-t px-5 py-3">
          <Button variant="ghost" onClick={running ? () => inFlight.current?.abort() : close}>{running ? "取消" : "关闭"}</Button>
          {reply && typeof reply.result === "object" && hasResultData(reply.result) && (
            <Button variant="outline" onClick={async () => {
              try {
                await navigator.clipboard.writeText(JSON.stringify(reply.result, null, 2));
                setCopied(true);
              } catch { setCopied(false); }
            }}>
              {copied ? <CheckIcon /> : <CopyIcon />}复制 JSON
            </Button>
          )}
          {(form || running) ? (
            <Button disabled={running || !runnable || invalidFile} onClick={submit}>{label}</Button>
          ) : !write ? (
            <Button disabled={!runnable} onClick={submit}>{saved ? "重新下载" : "重新运行"}</Button>
          ) : !reply && !saved && (
            <Button variant="outline" onClick={() => setState("idle")}>返回表单</Button>
          )}
        </DialogFooter>
        {state === "confirm" && (
          <ConfirmDialog
            open title="确认执行修改动作" danger={false} confirmText="确认执行"
            busy={!runnable} onConfirm={() => run()} onCancel={() => setState("idle")}
          >
            <Facts className="max-h-60 overflow-auto text-left break-all" items={[
              ["服务", service], ["动作", actionName],
              ["参数", rows.map(({ name }) => {
                const value = info.args[name].type === "file" ? fileLabel : args[name];
                return value && <div key={name}>{name} = {sensitiveArg(name) ? "***" : Array.isArray(value) ? value.join(", ") : value}</div>;
              })],
            ]} />
          </ConfirmDialog>
        )}
      </DialogContent>
    </Dialog>
  );
}
