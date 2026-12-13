import { useState } from "react";
import { Link } from "react-router-dom";
import { LogStream } from "@/components/LogStream";
import { Button } from "@/components/ui/button";
import { AppSelect } from "@/components/AppSelect";
import type { ServiceView } from "@/types";

export function ServiceLogsTab({ svc }: { svc: ServiceView }) {
  const containerNames = [
    ...new Set((svc.containers ?? []).map((c) => c.service).filter(Boolean)),
  ];
  const [container, setContainer] = useState("");
  const effectiveContainer = containerNames.includes(container)
    ? container
    : "";

  const streamPath = `/api/services/${encodeURIComponent(svc.name)}/logs/stream${
    effectiveContainer
      ? `?container=${encodeURIComponent(effectiveContainer)}`
      : ""
  }`;

  return (
    <div className="space-y-3">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div className="flex flex-wrap items-center gap-2">
          {containerNames.length > 1 && (
            <AppSelect
              ariaLabel="选择容器"
              className="w-48"
              value={effectiveContainer || "__all__"}
              onValueChange={(v) =>
                setContainer(v === "__all__" ? "" : v)
              }
              options={[
                { value: "__all__", label: "全部容器" },
                ...containerNames.map((c) => ({ value: c, label: c })),
              ]}
            />
          )}
          <span className="text-meta text-muted-foreground">
            {svc.spec.extra_logs?.length
              ? `已附加额外日志文件 ${svc.spec.extra_logs.length} 项`
              : "实时容器输出流"}
          </span>
        </div>
        <Button asChild type="button" variant="outline" size="sm">
          <Link to={`/observe?tab=logs&services=${encodeURIComponent(svc.name)}`}>
            多服务日志对比 →
          </Link>
        </Button>
      </div>
      <LogStream path={streamPath} />
    </div>
  );
}
