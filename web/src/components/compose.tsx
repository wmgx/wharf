import { Link } from "react-router-dom";
import { CodeEditor } from "@/components/code-editor";
import { composePorts, parseCompose, registryOf, type ComposeInfo, type ComposePort, type ComposeVolume } from "@/lib/compose";
import type { ServerView } from "@/types";

export { composePorts, parseCompose, registryOf };
export type { ComposeInfo, ComposePort, ComposeVolume };

/** 告诉用户这台服务器拉这些镜像会走哪些镜像源，没配就给设置入口。 */
export function MirrorHint({ server, images }: { server?: ServerView; images: string[] }) {
  if (!server) return null;
  const registries = [...new Set(images.filter((i) => i.trim()).map(registryOf))];
  if (!registries.length) return null;
  const settings = server.settings as { registry_mirrors?: Record<string, string[]>; mirrors_only?: boolean };
  const mirrors = settings.registry_mirrors ?? {};
  return (
    <div className="grid gap-0.5 text-xs text-muted-foreground">
      {registries.map((r) => {
        const list = mirrors[r] ?? [];
        const order = [...list, ...(list.length && settings.mirrors_only ? [] : [`${r}（原地址）`])];
        return (
          <div key={r}>
            {server.name} 拉取 {r} 的镜像：{list.length ? order.join(" → ") : `没有配置镜像源，直接从 ${r} 拉`}
          </div>
        );
      })}
      <Link to={`/servers/${server.name}?tab=settings`} target="_blank" className="w-fit underline underline-offset-2">
        修改 {server.name} 的镜像源
      </Link>
    </div>
  );
}

/** 新建和编辑共用：高亮编辑框 + YAML 语法报错 + 识别到的挂载。 */
export function ComposeField({ info, heightClass = "h-[26rem]", ...editor }: { id?: string; value: string; onChange: (v: string) => void; placeholder?: string; heightClass?: string; info: ComposeInfo }) {
  return (
    <>
      <CodeEditor lang="yaml" secrets heightClass={heightClass} {...editor} />
      {info.errors.length > 0 && (
        <div className="rounded-md border border-destructive/40 bg-destructive/5 px-2.5 py-1.5 text-xs text-destructive">
          Compose YAML 语法有误：{info.errors[0]}
        </div>
      )}
      {info.volumes.length > 0 && (
        <div className="grid gap-0.5 text-xs text-muted-foreground">
          <div>识别到的挂载：</div>
          {info.volumes.map((v, i) => (
            <div key={i} className="font-mono">
              {v.service}：
              {v.volumeName && v.kind === "bind"
                ? `${v.volumeName} (${v.source})`
                : v.source || "(匿名卷)"}
              {" → "}
              {v.target || "(容器内)"}
            </div>
          ))}
        </div>
      )}
    </>
  );
}
