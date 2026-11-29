import { CodePackageField, type CodePackage } from "@/components/code-package";
import { ComposeField, MirrorHint, composePorts, parseCompose } from "@/components/compose";
import { ArrowRightIcon } from "lucide-react";
import { useMemo, useState } from "react";
import { useSearchParams } from "react-router-dom";
import { usePoll } from "@/api";
import { useActions } from "@/components/actions";
import { BuildEditor } from "@/components/build-editor";
import { type BuildHow, cleanHow, howReady } from "@/lib/build-how";
import { EntryField, useEntry } from "@/components/entry";
import { DomainChips, Field, Picker, PortsEditor, Segmented, formatEnv, portsFor, portsValid, nameFromImage, parseEnv, serverOptions, toName } from "@/components/fields";
import { ImportSource, type Imported } from "@/components/import-source";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Separator } from "@/components/ui/separator";
import { Sheet, SheetContent, SheetFooter, SheetHeader, SheetTitle } from "@/components/ui/sheet";
import { CodeEditor } from "@/components/code-editor";
import { useStatus } from "@/status";
import type { AccountView, Change, PortSpec, ServiceSpec, VolumeSpec } from "@/types";

/**
 * 新建服务：选来源、选服务器、（可选）加域名，然后看计划、确认、看日志。
 * 服务和路由放在同一个计划里，一步完成。
 */
export function NewService({ open, onClose }: { open: boolean; onClose: () => void }) {
  return (
    <Sheet open={open} onOpenChange={(o) => !o && onClose()}>
      <SheetContent className="w-full gap-0 sm:max-w-xl" aria-describedby={undefined}>
        <SheetHeader className="border-b">
          <SheetTitle>新建服务</SheetTitle>
        </SheetHeader>
        {open && <Form onClose={onClose} />}
      </SheetContent>
    </Sheet>
  );
}

type Kind = "image" | "compose" | "git" | "package";

interface PlacementRec {
  server: string;
  eligible: boolean;
  reason: string;
}

/** 从仓库地址取服务名：https://github.com/owner/my-app.git → my-app。 */
function nameFromRepo(repo: string): string {
  const last = repo.trim().replace(/\/+$/, "").split("/").pop() ?? "";
  return toName(last.replace(/\.git$/, ""));
}

interface Draft {
  kind: Kind;
  image: string;
  compose: string;
  repo: string;
  gitRef: string;
  path: string;
  how: BuildHow;
  name: string;
  nameTouched: boolean;
  server: string;
  ports: PortSpec[];
  lan?: boolean;
  envText: string;
  container?: string;
  hostname: string;
  entry: string;
  pkg: CodePackage | null;
  volumes?: VolumeSpec[];
  limits?: ServiceSpec["limits"];
}

/** 上一次提交的表单。计划生成失败或想改时点"返回修改"，用它恢复。 */
let lastDraft: Draft | null = null;

/** 回到新建服务表单，恢复上一次填写的内容。 */
export const NEW_SERVICE_DRAFT_URL = "/services?new=1&draft=1";

function Form({ onClose }: { onClose: () => void }) {
  const { status } = useStatus();
  const actions = useActions();
  const { data: accounts } = usePoll<AccountView[]>("/api/accounts", 60000);
  const { data: recs } = usePoll<PlacementRec[]>("/api/servers/recommend", 60000);
  const [params] = useSearchParams();
  const [draft] = useState(() => (params.get("draft") === "1" ? lastDraft : null));

  const [kind, setKind] = useState<Kind>(draft?.kind ?? "image");
  const [image, setImage] = useState(draft?.image ?? "");
  const [compose, setCompose] = useState(draft?.compose ?? "");
  const [repo, setRepo] = useState(draft?.repo ?? "");
  const [gitRef, setGitRef] = useState(draft?.gitRef ?? "main");
  const [path, setPath] = useState(draft?.path ?? "");
  const [how, setHow] = useState<BuildHow>(draft?.how ?? {});
  const [name, setName] = useState(draft?.name ?? "");
  const [nameTouched, setNameTouched] = useState(draft?.nameTouched ?? false);
  const servers = status?.servers ?? [];
  const [server, setServer] = useState(draft?.server ?? "");
  const [ports, setPorts] = useState<PortSpec[]>(draft?.ports ?? [{ name: "http", container: 80 }]);
  const [container, setContainer] = useState(draft?.container ?? "");
  const [envText, setEnvText] = useState(draft?.envText ?? "");
  const [hostname, setHostname] = useState(draft?.hostname ?? "");
  const [pkg, setPkg] = useState<CodePackage | null>(draft?.pkg ?? null);
  // 从 docker run 命令识别出的数据卷和资源上限，只用于镜像来源。
  const [volumes, setVolumes] = useState<VolumeSpec[]>(draft?.volumes ?? []);
  const [limits, setLimits] = useState<ServiceSpec["limits"]>(draft?.limits ?? null);
  // 用户手动改过端口后，不再按 compose 内容自动填。
  const [lan, setLan] = useState(draft?.lan);
  const [portsTouched, setPortsTouched] = useState(!!draft);
  const composeInfo = useMemo(() => parseCompose(compose), [compose]);
  const onCompose = (text: string) => {
    setCompose(text);
    if (!portsTouched) setPorts(composePorts(parseCompose(text)));
  };

  const onImported = (r: Imported) => {
    if (r.kind === "url") {
      setKind("compose");
      setCompose(r.compose);
      setContainer("");
      setPortsTouched(false);
      setPorts(composePorts(parseCompose(r.compose)));
      setVolumes([]);
      setLimits(null);
      return;
    }
    const d = r.draft;
    setName(d.name);
    setNameTouched(true);
    setPorts(d.ports ?? []);
    setPortsTouched(true);
    if ("image" in d.source) {
      setKind("image");
      setImage(d.source.image);
      setEnvText(formatEnv(d.env));
      setVolumes(d.volumes ?? []);
      setLimits(d.limits ?? null);
    } else if ("compose" in d.source) {
      setKind("compose");
      setCompose(d.source.compose.content ?? "");
      setContainer("");
      setEnvText(formatEnv(d.env));
      setVolumes([]);
      setLimits(null);
    }
  };

  const svcName = nameTouched
    ? name
    : kind === "image"
      ? nameFromImage(image)
      : kind === "git"
        ? nameFromRepo(repo)
        : kind === "package"
          ? toName(pkg?.stem ?? "")
          : name;
  const recommendedServer = recs?.find((r) => r.eligible)?.server;
  const serverChoices = serverOptions(servers).map((o) =>
    o.value === recommendedServer
      ? { ...o, hint: o.hint ? `${o.hint} · 推荐` : "推荐" }
      : o
  );
  const defaultServer =
    (recommendedServer && serverChoices.some((o) => o.value === recommendedServer)
      ? recommendedServer
      : undefined)
    || serverChoices[0]?.value
    || "";
  const chosenServer = server || defaultServer;
  const entry = useEntry(chosenServer);
  const [entryRestored, setEntryRestored] = useState(false);
  if (draft?.entry && !entryRestored && entry.options.some((o) => o.value === draft.entry)) {
    setEntryRestored(true);
    entry.setChoice(draft.entry);
  }

  // 域名建议：已有路由的后缀 + 厂商账号里的 zone。
  const suggestions = useMemo(() => {
    const suffixes = new Set<string>();
    status?.routes.forEach((r) => {
      const i = r.spec.hostname.indexOf(".");
      if (i > 0) suffixes.add(r.spec.hostname.slice(i + 1));
    });
    accounts?.forEach((a) => a.zones.forEach((z) => suffixes.add(z)));
    return svcName ? [...suffixes].map((s) => `${svcName}.${s}`) : [];
  }, [status, accounts, svcName]);

  const source = kind === "image" ? image.trim() : kind === "git" ? repo.trim() : kind === "package" ? (pkg?.sha256 ?? "") : compose.trim();
  const repoOk =
    kind === "git" ? /^https:\/\/[^\s@]+$/.test(repo.trim()) && !!gitRef.trim() && howReady(how) : kind === "package" ? howReady(how) : true;
  const portsOk = portsValid(ports, kind === "compose");
  const multiCompose = kind === "compose" && composeInfo.services.length > 1;
  const selectedContainer = multiCompose && composeInfo.services.includes(container) ? container : undefined;
  const ready = (!multiCompose || !envText.trim() || !!selectedContainer) && !!svcName && !!source && repoOk && !!chosenServer && portsOk && (!hostname.trim() || entry.ready);

  const submit = () => {
    const spec: ServiceSpec = {
      server: chosenServer,
      source:
        kind === "image"
          ? { image: source }
          : kind === "git"
            ? { build: { git: { repo: source.replace(/\/+$/, ""), ref: gitRef.trim() }, path: path.trim() || undefined, ...cleanHow(how) } }
            : kind === "package"
              ? { build: { upload: source, ...cleanHow(how) } }
              : { compose: { content: source } },
      ports: ports.length ? portsFor(ports, kind === "compose") : undefined,
      lan: kind === "compose" ? undefined : lan,
      env: envText.trim() ? parseEnv(envText) : undefined,
      container: selectedContainer,
      volumes: kind === "image" && volumes.length ? volumes : undefined,
      limits: kind === "image" ? limits : undefined,
    };
    const changes: Change[] = [{ op: "upsert_service", name: svcName, spec }];
    if (hostname.trim()) {
      const { gateway, changes: gatewayChanges } = entry.resolve();
      changes.push(...gatewayChanges, { op: "upsert_route", spec: { hostname: hostname.trim().toLowerCase(), service: svcName, gateway } });
    }
    lastDraft = { kind, image, compose, repo, gitRef, path, how, name: svcName, nameTouched, server: chosenServer, ports, lan, envText, container, hostname, entry: entry.chosen, pkg, volumes, limits };
    onClose();
    actions.plan({ title: `部署 ${svcName}`, changes, then: `/services/${svcName}`, back: NEW_SERVICE_DRAFT_URL });
  };

  return (
    <>
      <div className="grid flex-1 content-start gap-5 overflow-auto p-4">
        <Field label="从命令或网址识别">
          <ImportSource name={nameTouched ? name : undefined} onImported={onImported} />
        </Field>

        <Field label="来源">
          <Segmented
            value={kind}
            onChange={(k) => {
              setKind(k);
              // 端口还是默认值时，换成这种来源常用的端口。
              const untouched = ports.length === 1 && ports[0].name === "http" && !ports[0].udp && !ports[0].host && [80, 8080].includes(ports[0].container ?? 0);
              if (untouched && k !== "compose") setPorts([{ name: "http", container: k === "image" ? 80 : 8080 }]);
              if (untouched && k === "compose") setPorts([]);
            }}
            options={[
              ["image", "镜像"],
              ["git", "代码（git）"],
              ["package", "代码包"],
              ["compose", "Compose 文件"],
            ]}
          />
        </Field>

        {kind === "package" ? (
          <>
            <Field label="代码">
              <CodePackageField value={pkg} onChange={setPkg} />
            </Field>
            <BuildEditor value={how} onChange={setHow} />
          </>
        ) : kind === "git" ? (
          <>
            <Field
              label="仓库"
              htmlFor="repo"
            >
              <Input id="repo" autoFocus placeholder="https://github.com/owner/app" value={repo} onChange={(e) => setRepo(e.target.value)} />
            </Field>
            <div className="grid grid-cols-2 gap-3">
              <Field label="分支 / 标签" htmlFor="ref">
                <Input id="ref" value={gitRef} onChange={(e) => setGitRef(e.target.value)} />
              </Field>
              <Field label="子目录" htmlFor="path">
                <Input id="path" placeholder="仓库根目录" value={path} onChange={(e) => setPath(e.target.value)} />
              </Field>
            </div>
            <BuildEditor value={how} onChange={setHow} />
          </>
        ) : kind === "image" ? (
          <Field label="镜像" htmlFor="image">
            <Input id="image" autoFocus placeholder="例如 nginxdemos/hello 或 ghcr.io/owner/app:1.0" value={image} onChange={(e) => setImage(e.target.value)} />
          </Field>
        ) : (
          <Field label="compose.yaml" htmlFor="compose">
            <ComposeField
              id="compose"
              placeholder={"services:\n  app:\n    image: nginx\n    ports:\n      - 127.0.0.1:8080:80\n    volumes:\n      - ./data:/data"}
              value={compose}
              onChange={onCompose}
              info={composeInfo}
            />
          </Field>
        )}

        <div className="grid grid-cols-2 gap-3">
          <Field label="名称" htmlFor="name">
            <Input
              id="name"
              value={svcName}
              placeholder={kind === "git" ? "自动取仓库名" : kind === "package" ? "自动取目录名或文件名" : "自动取镜像名"}
              onChange={(e) => {
                setNameTouched(true);
                setName(toName(e.target.value));
              }}
            />
          </Field>
          <Field label="服务器" htmlFor="server">
            <Picker id="server" value={chosenServer} options={serverChoices} onChange={setServer} />
          </Field>
        </div>

        {(kind === "image" || kind === "compose") && (
          <MirrorHint server={servers.find((s) => s.name === chosenServer)} images={kind === "image" ? [image] : composeInfo.images} />
        )}

        <Field
          label={
            <>
              端口
              {kind === "compose" && !portsTouched && composeInfo.ports.length > 0 && <span className="font-normal text-muted-foreground"> 已从 compose 识别</span>}
            </>
          }
        >
          <PortsEditor
            ports={ports}
            onChange={(p) => {
              setPortsTouched(true);
              setPorts(p);
            }}
            compose={kind === "compose"}
          />
        </Field>

        {kind !== "compose" && <Field label="局域网绑定" htmlFor="new-service-lan">
          <select id="new-service-lan" className="h-9 w-full rounded-md border bg-background px-3 text-sm sm:w-64" value={lan === undefined ? "" : String(lan)} onChange={(e) => setLan(e.target.value ? e.target.value === "true" : undefined)}>
            <option value="">继承服务器</option>
            <option value="true">启用</option>
            <option value="false">关闭</option>
          </select>
        </Field>}

        {kind === "image" && volumes.length > 0 && (
          <Field label="数据卷">
            <div className="grid gap-1">
              {volumes.map((v) => (
                <div key={v.name} className="flex items-center gap-2 text-sm">
                  <span className="font-mono">/srv/{svcName || "<服务>"}/{v.name}</span>
                  <span className="text-muted-foreground">→</span>
                  <span className="font-mono">{v.target}</span>
                  <Button variant="ghost" size="xs" className="ml-auto" onClick={() => setVolumes(volumes.filter((x) => x.name !== v.name))}>
                    移除
                  </Button>
                </div>
              ))}
            </div>
          </Field>
        )}

        {kind === "image" && limits && (limits.memory_mb || limits.cpu_milli) && (
          <Field label="资源上限">
            <div className="flex items-center gap-2 text-sm">
              {[limits.memory_mb && `内存 ${limits.memory_mb} MB`, limits.cpu_milli && `CPU ${limits.cpu_milli / 1000} 核`].filter(Boolean).join(" · ")}
              <Button variant="ghost" size="xs" className="ml-auto" onClick={() => setLimits(null)}>
                移除
              </Button>
            </div>
          </Field>
        )}

        {multiCompose && <Field label="目标容器" htmlFor="new-service-container">
          <select id="new-service-container" className="h-9 w-full rounded-md border bg-background px-3 text-sm sm:w-64" value={selectedContainer ?? ""} onChange={(e) => setContainer(e.target.value)}>
            <option value="">请选择</option>
            {composeInfo.services.map((name) => <option key={name} value={name}>{name}</option>)}
          </select>
        </Field>}
        <Field label="环境变量" htmlFor="env">
          <CodeEditor id="env" lang="env" secrets className="min-h-24" placeholder={"KEY=value\nTOKEN=[[MY_SECRET]]"} value={envText} onChange={setEnvText} />
        </Field>

        <Separator />

        <Field
          label={
            <>
              域名 <span className="font-normal text-muted-foreground">可选</span>
            </>
          }
          htmlFor="hostname"
        >
          <Input id="hostname" placeholder="例如 app.example.com，留空就只在内网访问" value={hostname} onChange={(e) => setHostname(e.target.value)} />
          {!hostname && <DomainChips suggestions={suggestions} onPick={setHostname} />}
        </Field>
        {hostname.trim() && <EntryField entry={entry} />}
      </div>
      <SheetFooter className="flex-row justify-end border-t">
        <Button variant="ghost" onClick={onClose}>
          取消
        </Button>
        <Button disabled={!ready} onClick={submit}>
          预览改动
          <ArrowRightIcon />
        </Button>
      </SheetFooter>
    </>
  );
}
