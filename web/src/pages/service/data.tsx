import { useState } from "react";
import { useSearchParams } from "react-router-dom";
import { SectionTitle } from "@/components/common";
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
  const [entryCount, setEntryCount] = useState<number>();
  const sub = params.get("sub") === "backup" ? "backup" : "files";
  const hasData =
    Boolean(svc.spec.volumes?.some((v) => !v.from_service)) ||
    "compose" in svc.spec.source;

  return (
    <div className="space-y-4">
      <Segmented
        value={sub}
        options={[
          ["files", entryCount == null ? "数据卷文件" : `数据卷文件 (${entryCount})`],
          ["backup", "备份与快照"],
        ]}
        onChange={(nextSub) => {
          const next = new URLSearchParams(params);
          if (nextSub === "backup") next.set("sub", "backup");
          else next.delete("sub");
          setParams(next, { replace: true });
        }}
      />

      {sub === "files" ? (
        <div className="space-y-5">
          <Files key={svc.name} name={svc.name} onCount={setEntryCount} />
          <section>
            <SectionTitle count={svc.data?.length}>挂载目录</SectionTitle>
            {!svc.data?.length ? (
              <div className="rounded-xl border bg-card">
                <EmptyState title="该服务没有声明数据卷" />
              </div>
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
        </div>
      ) : (
        <div className="space-y-5">
          {hasData && (
            <section>
              <SectionTitle>自动备份策略</SectionTitle>
              <ServiceChecks svc={svc} kind="backup" />
            </section>
          )}
          <section>
            <SectionTitle>快照与恢复</SectionTitle>
            <Backups svc={svc} />
          </section>
        </div>
      )}
    </div>
  );
}
