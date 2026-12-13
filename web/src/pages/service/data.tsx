import { useSearchParams } from "react-router-dom";
import { EmptyState } from "@/components/EmptyState";
import { Segmented } from "@/components/fields";
import { Row, Rows } from "@/components/kit";
import { Badge } from "@/components/ui/badge";
import { ServiceChecks } from "./checks";
import { Backups } from "./backups";
import { Files } from "./files";
import { DATA_KIND } from "./status-text";
import type { ServiceView } from "@/types";

export function DataTab({ svc }: { svc: ServiceView }) {
  const [params, setParams] = useSearchParams();
  const sub = params.get("sub") === "backup" ? "backup" : "files";

  return (
    <div className="space-y-4">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <Segmented
          value={sub}
          options={[
            ["files", "数据卷文件"],
            ["backup", "备份与快照"],
          ]}
          onChange={(nextSub) => {
            const next = new URLSearchParams(params);
            if (nextSub === "backup") next.set("sub", "backup");
            else next.delete("sub");
            setParams(next, { replace: true });
          }}
        />
      </div>

      <section className="space-y-2">
        <h2 className="text-title font-semibold">挂载目录</h2>
        {!svc.data?.length ? (
          <EmptyState title="该服务没有声明数据卷" />
        ) : (
          <Rows>
            {svc.data.map((m, i) => (
              <Row key={i} className="gap-2 font-mono text-meta">
                <span>{m.source || "匿名卷"}</span>
                <span className="text-muted-foreground">→ {m.target}</span>
                <Badge
                  variant={
                    m.kind === "managed" || m.kind === "shared"
                      ? "secondary"
                      : "outline"
                  }
                  className={
                    m.kind === "managed" || m.kind === "shared"
                      ? "ml-auto font-normal"
                      : "ml-auto border-warning/50 font-normal text-warning"
                  }
                >
                  {DATA_KIND[m.kind]}
                </Badge>
              </Row>
            ))}
          </Rows>
        )}
      </section>

      {sub === "files" ? (
        <section className="space-y-2">
          <h2 className="text-title font-semibold">目录文件浏览</h2>
          <Files name={svc.name} />
        </section>
      ) : (
        <section className="space-y-4">
          <div>
            <h2 className="text-title font-semibold mb-2">自动备份策略</h2>
            <ServiceChecks svc={svc} kind="backup" />
          </div>
          <div>
            <h2 className="text-title font-semibold mb-2">快照与恢复</h2>
            <Backups svc={svc} />
          </div>
        </section>
      )}
    </div>
  );
}
