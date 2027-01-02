import { FORM_SECTION } from "@/components/AnchorSettingsLayout";
import { AppSelect } from "@/components/AppSelect";
import { SectionTitle } from "@/components/common";
import { Line, monoInput } from "@/components/fields";
import { Panel } from "@/components/kit";
import { Tag } from "@/components/StatusBits";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Switch } from "@/components/ui/switch";
import {
  directImageIgnoreScope,
  setContainerImageIgnore,
  setServiceWideIgnore,
  setUpdateIgnoreRule,
  type ServiceImageEntry,
  type UpdateIgnoreRule,
} from "@/lib/serviceUpdates";
import { cn } from "@/lib/utils";
import type { ServiceSpec, UpdateIgnoreScope, BuildSource } from "@/types";
import type { SetURLSearchParams } from "react-router-dom";

export const UpdatesSection = ({
  draft, set, canAutoUpdate, showUpdateIgnore, build, isCompose, ignoreImages, ignoreRules,
  allIgnoreImageNames, wholeIgnoreScope, extraIgnoreRules, restartCron, restartHuman, setParams,
}: {
  draft: ServiceSpec;
  set: (p: Partial<ServiceSpec>) => void;
  canAutoUpdate: boolean;
  showUpdateIgnore: boolean;
  build: BuildSource | null;
  isCompose: boolean;
  ignoreImages: ServiceImageEntry[];
  ignoreRules: UpdateIgnoreRule[];
  allIgnoreImageNames: string[];
  wholeIgnoreScope: UpdateIgnoreScope | null;
  extraIgnoreRules: UpdateIgnoreRule[];
  restartCron: string;
  restartHuman: string | null;
  setParams: SetURLSearchParams;
}) => (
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
);
