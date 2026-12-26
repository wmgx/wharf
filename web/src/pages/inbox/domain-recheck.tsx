import { useEffect, useState } from "react";
import { RefreshCw } from "lucide-react";
import { toast } from "sonner";
import { api } from "@/api";
import { ErrorNote } from "@/components/common";
import { StatusDot, type UiTone } from "@/components/StatusBits";
import { Button } from "@/components/ui/button";
import {
  domainDoctorLayerLabel,
  extractRouteDiagnosis,
  isRouteDiagnosisHealthy,
} from "@/lib/alertView";
import { cn } from "@/lib/utils";
import { useStatus } from "@/status";
import type { CheckStatus, DoctorReport, RouteDiagnosis } from "@/types";

const CHECK_TONE: Record<CheckStatus, UiTone> = {
  ok: "ok",
  warn: "warn",
  bad: "bad",
  skip: "idle",
};

/** 域名打不开告警的逐层重新检测面板（待处理与告警记录抽屉共用）。 */
export function DomainRecheck({
  host,
  onDone,
}: {
  host: string;
  onDone?: () => void;
}) {
  const { refresh } = useStatus();
  const [checking, setChecking] = useState(false);
  const [result, setResult] = useState<RouteDiagnosis | null>(null);
  const [error, setError] = useState<unknown>(null);

  useEffect(() => {
    setResult(null);
    setError(null);
    setChecking(false);
  }, [host]);

  const runCheck = async () => {
    if (checking || !host.trim()) return;
    setChecking(true);
    setError(null);
    try {
      const report = await api.get<DoctorReport>(
        `/api/doctor?host=${encodeURIComponent(host)}`,
      );
      const diag = extractRouteDiagnosis(report, host);
      if (!diag) {
        throw new Error(`未返回 ${host} 的链路检查结果`);
      }
      setResult(diag);
      if (isRouteDiagnosisHealthy(diag)) {
        toast.success(`${host} 已恢复正常`);
        refresh();
        onDone?.();
      }
    } catch (e) {
      setError(e);
    } finally {
      setChecking(false);
    }
  };

  return (
    <div className="space-y-2">
      <div className="flex items-center justify-between gap-2">
        <span className="text-xs font-medium text-muted-foreground">
          链路检测
        </span>
        <Button
          type="button"
          variant="outline"
          size="xs"
          disabled={checking}
          onClick={() => void runCheck()}
        >
          <RefreshCw className={cn("size-3", checking && "animate-spin")} />
          {checking ? "检测中…" : "重新检测"}
        </Button>
      </div>
      <ErrorNote error={error} />
      {result && result.checks.length > 0 && (
        <div className="rounded-lg border divide-y text-xs">
          {result.checks.map((c, idx) => (
            <div
              key={`${c.layer}-${idx}`}
              className="px-3 py-2 flex items-start gap-2"
            >
              <StatusDot tone={CHECK_TONE[c.status] ?? "idle"} className="mt-1" />
              <span className="w-14 shrink-0 font-medium text-foreground">
                {domainDoctorLayerLabel(c.layer)}
              </span>
              <span className="min-w-0 flex-1 text-muted-foreground wrap-anywhere">
                {c.detail}
              </span>
            </div>
          ))}
        </div>
      )}
    </div>
  );
}
