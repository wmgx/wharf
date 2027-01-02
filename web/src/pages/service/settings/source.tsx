import { ChevronDownIcon, RefreshCwIcon } from "lucide-react";
import { FORM_SECTION } from "@/components/AnchorSettingsLayout";
import { BuildEditor } from "@/components/build-editor";
import { SectionTitle } from "@/components/common";
import { ComposeField, type ComposeInfo } from "@/components/compose";
import { Field, monoInput } from "@/components/fields";
import { Panel } from "@/components/kit";
import { Tag } from "@/components/StatusBits";
import { Button } from "@/components/ui/button";
import {
  DropdownMenu,
  DropdownMenuContent,
  DropdownMenuItem,
  DropdownMenuTrigger,
} from "@/components/ui/dropdown-menu";
import { Input } from "@/components/ui/input";
import { cleanHow, type BuildHow } from "@/lib/build-how";
import { upgradeTagLabel, upgradeTagsForImage } from "@/lib/serviceUpdates";
import { cn } from "@/lib/utils";
import type { BuildSource, ServiceSpec, ServiceView, Source, Status } from "@/types";
import { importText } from "../status-text";
import type { Actions } from "@/components/actions";

export const SourceSection = ({
  svc, set, actions, status, sourceTitle, source, isImage, isCompose, compose,
  composeInfo, build, setRepackOpen, how, setHow,
}: {
  svc: ServiceView;
  set: (p: Partial<ServiceSpec>) => void;
  actions: Actions;
  status: Status | null;
  sourceTitle: string;
  source: Source & { image?: string; compose?: object; build?: BuildSource };
  isImage: boolean;
  isCompose: boolean;
  compose: string;
  composeInfo: ComposeInfo;
  build: BuildSource | null;
  setRepackOpen: (open: boolean) => void;
  how: BuildHow;
  setHow: (how: BuildHow) => void;
}) => (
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
);
