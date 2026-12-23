import { useState } from "react";
import { FileTextIcon, FlaskConicalIcon } from "lucide-react";
import { useSearchParams } from "react-router-dom";
import { toast } from "sonner";
import { api } from "@/api";
import { Segmented } from "@/components/fields";
import { Button } from "@/components/ui/button";
import { Dialog, DialogContent, DialogFooter, DialogHeader, DialogTitle } from "@/components/ui/dialog";
import type { AlertDigestPreview } from "@/types";
import { Notify } from "./channels";
import { Rules } from "./rules";

type RuleSub = "rules" | "channels";

export function InboxRulesPanel() {
  const [sp, setSp] = useSearchParams();
  const [testing, setTesting] = useState(false);
  const [digestOpen, setDigestOpen] = useState(false);
  const [digestBusy, setDigestBusy] = useState(false);
  const [digest, setDigest] = useState<AlertDigestPreview | null>(null);
  const sub: RuleSub = sp.get("sub") === "channels" ? "channels" : "rules";

  const setSub = (nextSub: RuleSub) => {
    const p = new URLSearchParams(sp);
    p.set("tab", "rules");
    if (nextSub === "rules") p.delete("sub");
    else p.set("sub", nextSub);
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

  const openDigest = async () => {
    setDigestOpen(true);
    setDigestBusy(true);
    try {
      setDigest(await api.get<AlertDigestPreview>("/api/alerts/digest"));
    } catch (e) {
      toast.error("读取汇总失败", { description: (e as Error).message });
      setDigestOpen(false);
    } finally {
      setDigestBusy(false);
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
          ]}
        />
        {sub === "rules" && (
          <div className="flex flex-wrap items-center gap-2">
            <Button type="button" variant="outline" size="sm" onClick={() => void openDigest()}>
              <FileTextIcon className="size-3.5" />
              预览每日汇总
            </Button>
            <Button type="button" variant="outline" size="sm" disabled={testing} onClick={runAlertTest}>
              <FlaskConicalIcon className="size-3.5" />
              {testing ? "评估中…" : "试跑规则评估"}
            </Button>
          </div>
        )}
      </div>

      {sub === "rules" && <Rules />}
      {sub === "channels" && <Notify />}

      <Dialog open={digestOpen} onOpenChange={setDigestOpen}>
        <DialogContent aria-describedby={undefined} className="sm:max-w-lg">
          <DialogHeader>
            <DialogTitle>每日告警汇总预览</DialogTitle>
          </DialogHeader>
          {digestBusy ? (
            <div className="py-4 text-sm text-muted-foreground">生成预览中…</div>
          ) : digest ? (
            <div className="space-y-3 text-xs">
              <div className="flex flex-wrap items-center justify-between gap-2 text-muted-foreground">
                <span>待汇总条目：{digest.count}</span>
                {digest.last_sent_date && <span>上次发送：{digest.last_sent_date}</span>}
              </div>
              {digest.title && <div className="font-medium text-sm">{digest.title}</div>}
              <pre className="max-h-72 overflow-y-auto rounded-lg border bg-muted/30 p-3 font-mono whitespace-pre-wrap break-words">
                {digest.body || "当前没有待汇总的告警内容"}
              </pre>
            </div>
          ) : null}
          <DialogFooter>
            <Button type="button" variant="outline" size="sm" onClick={() => setDigestOpen(false)}>
              关闭
            </Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>
    </div>
  );
}
