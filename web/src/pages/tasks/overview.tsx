import { Link } from "react-router-dom";
import { usePoll } from "@/api";
import { CodeBlock, CopyButton, SectionTitle, StatusBadge } from "@/components/common";
import { Facts, Panel, Row, Rows } from "@/components/kit";
import { Tag } from "@/components/StatusBits";
import { Button } from "@/components/ui/button";
import { Card } from "@/components/ui/card";
import { actionEffectLabel } from "@/lib/serviceActions";
import type { TaskRunView, TaskView } from "@/types";
import { KIND, cronText, runStatusDisplay, targetServer, where } from "./model";

export function Overview({ task, onRuns, onSettings }: { task: TaskView; onRuns: () => void; onSettings?: () => void }) {
  const { data } = usePoll<TaskRunView[]>(
    `/api/tasks/${encodeURIComponent(task.name)}/runs?limit=50`,
    10000,
  );
  const s = task.spec;
  const recent = (data ?? []).filter(
    (r) => r.status !== "skipped" && r.status !== "running" && r.status !== "cancelled",
  );
  const durations = recent
    .filter((r) => r.ended_at)
    .map((r) => new Date(r.ended_at!).getTime() - new Date(r.started_at).getTime())
    .sort((a, b) => a - b);
  const middle = Math.floor(durations.length / 2);
  const median = durations.length
    ? (durations[middle] + durations[Math.floor((durations.length - 1) / 2)]) / 2
    : null;
  const peaks = recent.flatMap((r) => (r.mem_peak == null ? [] : [r.mem_peak]));
  const triggers: Record<string, string> = {
    schedule: "定时",
    catch_up: "补跑",
    scheduled: "定时",
    manual: "手动",
    hook: "网址",
    ping: "报到",
    late: "迟到",
  };
  const friendly = cronText(s.schedule);
  const effect = task.action_effect && actionEffectLabel(task.action_effect);

  return (
    <div className="grid grid-cols-1 lg:grid-cols-3 gap-4 items-start">
      <div className="lg:col-span-2 min-w-0 space-y-4">
        {s.kind === "action" && (
          <Panel className="p-4 space-y-3">
            <h2 className="text-title font-semibold">服务动作</h2>
            <Facts className="break-all" items={[
              ["服务", <Link className="hover:underline" to={`/services/${encodeURIComponent(s.service)}`}>{s.service}</Link>],
              ["动作", <span className="flex flex-wrap items-center gap-2">
                <span className="font-mono">{s.action}</span>
                {effect && <Tag tone={effect.tone}>{effect.text}</Tag>}
              </span>],
              ["参数", Object.keys(s.args ?? {}).length ? Object.entries(s.args ?? {}).map(([key, value]) => (
                <div key={key} className="font-mono">{key} = {Array.isArray(value) ? value.join("、") : value}</div>
              )) : "无"],
              ["推送返回字段", s.notify_fields?.join("、") || "无"],
            ]} />
          </Panel>
        )}
        {s.kind === "ping" && task.ping_url && (
          <Panel className="grid gap-2 p-4">
            <h2 className="text-title font-semibold">报到地址</h2>
            {[task.ping_url, `${task.ping_url}/fail`].map((url) => (
              <div key={url} className="flex min-w-0 items-center gap-2">
                <span className="min-w-0 flex-1 break-all font-mono text-xs">{url}</span>
                <CopyButton text={url} />
              </div>
            ))}
            <div className="flex min-w-0 items-start gap-2">
              <CodeBlock className="min-w-0 flex-1 break-all">
                {`curl -fsS -m 10 ${task.ping_url}`}
              </CodeBlock>
              <CopyButton text={`curl -fsS -m 10 ${task.ping_url}`} />
            </div>
          </Panel>
        )}
        {s.kind === "script" && task.hook_url && (
          <Panel className="grid gap-2 p-4">
            <h2 className="text-title font-semibold">触发地址</h2>
            <div className="flex min-w-0 items-center gap-2">
              <span className="min-w-0 flex-1 break-all font-mono text-xs">{task.hook_url}</span>
              <CopyButton text={task.hook_url} />
            </div>
            {!task.hook_url.startsWith("https://") && (
              <span className="text-xs text-muted-foreground">控制面还没有公网域名，外部调不到</span>
            )}
          </Panel>
        )}
        {((s.kind === "script" && (s.code || s.deps)) || ("command" in s && s.command)) && (
          <Panel className="p-4 space-y-3">
            <h2 className="text-title font-semibold">{s.kind === "script" ? "脚本内容" : "执行命令"}</h2>
            {s.kind === "script" && s.deps && (
              <div className="space-y-1">
                <div className="text-meta text-muted-foreground">依赖</div>
                <CodeBlock wrap>{s.deps}</CodeBlock>
              </div>
            )}
            {s.kind === "script" ? (
              <CodeBlock
                lang={s.runtime === "python" ? "python" : s.runtime === "shell" ? "bash" : "plain"}
                wrap
                maxHeightClass="max-h-80"
              >
                {s.code}
              </CodeBlock>
            ) : (
              s.command && (
                <CodeBlock lang="bash" wrap maxHeightClass="max-h-40">
                  {s.command}
                </CodeBlock>
              )
            )}
          </Panel>
        )}
        {!!data?.length && (
          <div>
            <SectionTitle
              action={
                <Button variant="ghost" size="xs" onClick={onRuns}>
                  全部
                </Button>
              }
            >
              最近 5 次
            </SectionTitle>
            <Rows>
              {data.slice(0, 5).map((r) => (
                <Row key={r.id} onClick={onRuns}>
                  <StatusBadge tone={runStatusDisplay(task, r.status, r.output)[0]}>
                    {runStatusDisplay(task, r.status, r.output)[1]}
                  </StatusBadge>
                  <span>{new Date(r.started_at).toLocaleString("zh-CN")}</span>
                  <span className="text-xs text-muted-foreground">
                    {r.ended_at
                      ? `${Math.round((new Date(r.ended_at).getTime() - new Date(r.started_at).getTime()) / 1000)} 秒`
                      : "-"}
                  </span>
                  <span className="text-xs text-muted-foreground">
                    {triggers[r.trigger] ?? r.trigger}
                  </span>
                </Row>
              ))}
            </Rows>
          </div>
        )}
        {s.kind === "script" && recent.length > 0 && (
          <Panel className="p-4 space-y-3">
            <h2 className="text-title font-semibold">最近 {recent.length} 次统计</h2>
            <Facts
              items={[
                ["运行次数", String(recent.length)],
                [
                  "成功率",
                  `${Math.round(
                    (recent.filter((r) => r.status === "succeeded").length / recent.length) * 100,
                  )}%`,
                ],
                ["耗时中位数", median == null ? "—" : `${(median / 1000).toFixed(1)} 秒`],
                [
                  "最长耗时",
                  durations.length ? `${(durations[durations.length - 1] / 1000).toFixed(1)} 秒` : "—",
                ],
                ["内存峰值", peaks.length ? `${(Math.max(...peaks) / 1024 / 1024).toFixed(1)} MB` : "—"],
              ]}
            />
          </Panel>
        )}
      </div>

      <div className="min-w-0 space-y-4">
        <Card className="gap-0">
          <div className="flex items-center justify-between px-5 pt-4 pb-2">
            <h2 className="text-title font-semibold">基本信息</h2>
            {onSettings && (
              <Button
                type="button"
                variant="ghost"
                size="sm"
                className="text-muted-foreground -mr-2"
                onClick={onSettings}
              >
                修改
              </Button>
            )}
          </div>
          <dl className="px-5 pb-4 text-body divide-y">
            {(
              [
                ["形式", KIND[s.kind]],
                ["在哪", s.kind === "action" ? targetServer(task) : where(task)],
                [
                  "时间",
                  !s.schedule ? (
                    "不定时"
                  ) : (
                    <span>
                      {friendly && <span>{friendly} </span>}
                      <span className="font-mono text-meta text-muted-foreground">{s.schedule}</span>{" "}
                      <span className="text-meta text-muted-foreground">北京时间</span>
                    </span>
                  ),
                ],
                [
                  "下次",
                  !s.enabled ? "—" : task.next_at ? new Date(task.next_at).toLocaleString("zh-CN") : "—",
                ],
                ["超时", s.kind === "ping" ? `宽限 ${s.grace_mins} 分钟` : `${s.timeout_secs} 秒`],
                [s.kind === "action" ? "通知" : "失败时通知", s.notify ? "是" : "否"],
                ...(s.kind === "exec"
                  ? ([["服务", <Link to={`/services/${encodeURIComponent(s.service)}`} className="hover:underline">{s.service}</Link>]] as const)
                  : []),
                ...(s.kind === "script"
                  ? ([["运行环境", <Link to="/tasks?view=runtimes" className="hover:underline">{s.runtime_env ?? { python: "Python", node: "Node", shell: "Shell" }[s.runtime]}</Link>]] as const)
                  : []),
                ...((s.kind === "container" || s.kind === "script") && s.image
                  ? ([["镜像", <span className="font-mono text-meta break-all">{s.image}</span>]] as const)
                  : []),
                ...(s.kind === "script"
                  ? ([["持久目录", task.data_bytes == null ? "未知" : `${task.data_bytes} 字节`]] as const)
                  : []),
              ] as [string, React.ReactNode][]
            ).map(([k, v]) => (
              <div key={k} className="flex items-start justify-between gap-4 py-2">
                <dt className="text-muted-foreground shrink-0">{k}</dt>
                <dd className="text-right min-w-0">{v}</dd>
              </div>
            ))}
          </dl>
        </Card>
      </div>
    </div>
  );
}
