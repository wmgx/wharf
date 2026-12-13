import { useState } from "react";
import { FlaskConicalIcon } from "lucide-react";
import { useSearchParams } from "react-router-dom";
import { toast } from "sonner";
import { api } from "@/api";
import { Segmented } from "@/components/fields";
import { Button } from "@/components/ui/button";
import { Notify } from "@/pages/inbox/channels";
import { History } from "@/pages/inbox/history";
import { Rules } from "@/pages/inbox/rules";

type AlertSub = "rules" | "channels" | "history";

export function ObserveAlertsPanel() {
  const [sp, setSp] = useSearchParams();
  const [testing, setTesting] = useState(false);
  const raw = sp.get("sub");
  const sub: AlertSub = raw === "channels" || raw === "history" ? raw : "rules";

  const setSub = (nextSub: AlertSub) => {
    const p = new URLSearchParams(sp);
    p.set("tab", "alerts");
    p.set("sub", nextSub);
    setSp(p, { replace: true });
  };

  const runAlertTest = async () => {
    setTesting(true);
    try {
      const res = await api.post<{ sent?: number; message?: string }>("/api/alerts/test", {});
      toast.success(res?.message ?? "已执行告警规则试跑");
    } catch (e) {
      toast.error("试跑失败", { description: (e as Error).message });
    } finally {
      setTesting(false);
    }
  };

  return (
    <div className="space-y-4">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <Segmented
          value={sub}
          onChange={setSub}
          options={[
            ["rules", "规则"],
            ["channels", "通知对象"],
            ["history", "推送记录"],
          ]}
        />
        {sub === "rules" && (
          <Button type="button" variant="outline" size="sm" disabled={testing} onClick={runAlertTest}>
            <FlaskConicalIcon className="size-3.5" />
            {testing ? "评估中…" : "试跑规则评估"}
          </Button>
        )}
      </div>

      {sub === "rules" && <Rules />}
      {sub === "channels" && <Notify />}
      {sub === "history" && <History onOpenRule={() => setSub("rules")} />}
    </div>
  );
}
