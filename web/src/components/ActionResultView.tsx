import { useState } from "react";
import { ArrowUpRightIcon, EyeIcon, EyeOffIcon } from "lucide-react";
import { CodeBlock, CopyButton, Notice } from "@/components/common";
import { Facts, Panel } from "@/components/kit";
import { Button } from "@/components/ui/button";
import { isSensitiveResultField } from "@/lib/serviceActions";

function record(value: unknown): value is Record<string, unknown> {
  return !!value && typeof value === "object" && !Array.isArray(value);
}

export function hasResultData(value: unknown) {
  return value != null && (typeof value !== "object" || Object.keys(value).length > 0);
}

function httpUrl(text: string) {
  try {
    const url = new URL(text);
    return url.protocol === "https:" || url.protocol === "http:";
  } catch {
    return false;
  }
}

function ValueText({ name, value, json = false }: { name: string; value: unknown; json?: boolean }) {
  const [show, setShow] = useState(false);
  const raw = json ? JSON.stringify(value, null, 2) : String(value);
  const masked = json ? JSON.stringify(value, (key, item) =>
    isSensitiveResultField(key, typeof item === "string" ? item : "") ? "••••••••" : item, 2) : raw;
  const sensitive = isSensitiveResultField(name, raw) || raw !== masked;
  const hidden = sensitive && !show;
  const link = !json && !hidden && httpUrl(raw);
  const Eye = show ? EyeOffIcon : EyeIcon;
  const scheme = raw.match(/^[a-z][a-z0-9+.-]*:\/\//i)?.[0] ?? "";
  return (
    <div className="flex min-w-0 items-start gap-1 break-all">
      {json ? (
        <CodeBlock lang="json" wrap maxHeightClass="max-h-72">
          {hidden ? (isSensitiveResultField(name, "") ? "••••••••" : masked) : raw}
        </CodeBlock>
      ) : hidden ? (
        <span>{scheme}••••••••</span>
      ) : link && sensitive ? (
        <button
          type="button"
          className="text-primary hover:underline break-all inline-flex items-center gap-1"
          onClick={() => window.open(raw, "_blank", "noopener,noreferrer")}
        >
          {raw}<ArrowUpRightIcon className="size-3 shrink-0" />
        </button>
      ) : link ? (
        <a href={raw} target="_blank" rel="noopener noreferrer" className="text-primary hover:underline break-all inline-flex items-center gap-1">
          {raw}<ArrowUpRightIcon className="size-3 shrink-0" />
        </a>
      ) : raw.length > 160 || raw.includes("\n") ? (
        <pre className="max-h-60 overflow-auto rounded-md border bg-muted/40 p-2.5 font-mono text-meta whitespace-pre-wrap break-all">{raw}</pre>
      ) : <span>{raw}</span>}
      <CopyButton text={raw} label="复制" />
      {sensitive && (
        <Button size="icon-xs" variant="ghost" aria-label={show ? "隐藏" : "显示"} onClick={() => setShow(!show)}>
          <Eye className="size-3.5" />
        </Button>
      )}
    </div>
  );
}

function ResultValue({ name, value, depth = 0 }: { name: string; value: unknown; depth?: number }) {
  if (!hasResultData(value)) return <div className="text-body text-muted-foreground">无返回数据</div>;
  if (!record(value) && !Array.isArray(value)) return <ValueText name={name} value={value} />;
  if (depth > 2) return <ValueText name={name} value={value} json />;
  if (Array.isArray(value)) {
    if (value.every(record) && value.every((row) => Object.values(row).every((v) => v == null || typeof v !== "object"))) {
      const keys = [...new Set(value.flatMap((row) => Object.keys(row)))];
      if (keys.length && keys.length <= 8) {
        return (
          <div className="overflow-x-auto rounded-lg border">
            <table className="w-full text-body">
              <thead><tr>{keys.map((key) => <th key={key} className="px-3 py-2 text-left text-muted-foreground">{key}</th>)}</tr></thead>
              <tbody>{value.map((row, i) => (
                <tr key={i} className="border-t">
                  {keys.map((key) => (
                    <td key={key} className="px-3 py-2 align-top">
                      {Object.hasOwn(row, key) && <ValueText name={name + "." + key} value={row[key]} />}
                    </td>
                  ))}
                </tr>
              ))}</tbody>
            </table>
          </div>
        );
      }
    }
    return (
      <div className="space-y-2">
        {value.map((item, i) => <ResultValue key={i} name={name} value={item} depth={depth + 1} />)}
      </div>
    );
  }
  return (
    <Panel className="p-3">
      <Facts
        className="grid-cols-1 sm:grid-cols-[120px_minmax(0,1fr)]"
        items={Object.entries(value).map(([key, item]) => [
          <span className="break-all">{key}</span>,
          <ResultValue name={name + "." + key} value={item} depth={depth + 1} />,
        ])}
      />
    </Panel>
  );
}

export function ActionResultView({ result, returns }: { result: unknown; returns?: string[] }) {
  if (!returns?.length && record(result) && result.success === true && Object.keys(result).length === 1) {
    return <Notice kind="ok">执行成功</Notice>;
  }
  return <ResultValue name="" value={result} />;
}
