import { Suspense, lazy, useState } from "react";
import { Empty } from "@/components/common";
import { Button } from "@/components/ui/button";
import { Card } from "@/components/ui/card";
import { Skeleton } from "@/components/ui/skeleton";
import type { ServiceView } from "@/types";

const Terminal = lazy(() => import("@/components/Terminal"));

export function TerminalTab({ svc }: { svc: ServiceView }) {
  const running = [
    ...new Set(
      (svc.containers ?? [])
        .filter((c) => c.state === "running")
        .map((c) => c.service),
    ),
  ];
  const [service, setService] = useState<string | undefined>(undefined);
  if (running.length === 0) return <Empty>没有在运行的容器</Empty>;
  const current = service && running.includes(service) ? service : running[0];
  return (
    <Card className="gap-0 overflow-hidden">
      <div className="flex flex-wrap items-center justify-between gap-2 border-b px-4 py-2.5">
        <span className="text-body font-medium">容器交互终端</span>
        {running.length > 1 && (
          <div className="flex flex-wrap gap-1">
            {running.map((s) => (
              <Button
                key={s}
                size="xs"
                variant={s === current ? "secondary" : "ghost"}
                onClick={() => setService(s)}
              >
                {s}
              </Button>
            ))}
          </div>
        )}
      </div>
      <div className="p-3">
        <Suspense fallback={<Skeleton className="h-80 rounded-xl" />}>
          <Terminal name={svc.name} service={current} />
        </Suspense>
      </div>
    </Card>
  );
}
