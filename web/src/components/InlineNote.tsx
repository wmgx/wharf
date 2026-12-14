import { useState } from "react";
import { Input } from "@/components/ui/input";

/** 行内备注：点击就地编辑；回车/失焦保存，Esc 取消 */
export function InlineNote({ value, onSave, placeholder = "写一句用途" }: { value?: string; onSave: (v: string) => void; placeholder?: string }) {
  const [editing, setEditing] = useState(false);
  const [draft, setDraft] = useState(value || "");
  if (editing) {
    const commit = () => {
      setEditing(false);
      if (draft.trim() !== (value || "")) onSave(draft.trim());
    };
    return (
      <Input
        autoFocus
        value={draft}
        onChange={(e) => setDraft(e.target.value)}
        onBlur={commit}
        onKeyDown={(e) => {
          if (e.key === "Enter") commit();
          if (e.key === "Escape") {
            setDraft(value || "");
            setEditing(false);
          }
        }}
        placeholder={placeholder}
        className="h-7 text-xs max-w-md"
      />
    );
  }
  return (
    <button
      type="button"
      onClick={() => {
        setDraft(value || "");
        setEditing(true);
      }}
      className="text-left text-muted-foreground hover:text-foreground cursor-pointer"
      title="点击编辑备注"
    >
      {value || <span className="text-muted-foreground/60">+ 加备注</span>}
    </button>
  );
}
