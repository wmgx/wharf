import { useState, type ReactNode } from "react";
import { ChevronRight, FileText, Folder, FolderOpen } from "lucide-react";
import { Button } from "@/components/ui/button";
import { cn } from "@/lib/utils";

type Entry = { path: string; kind: string };
type Node<T> = {
  name: string;
  path: string;
  children: Map<string, Node<T>>;
  entry?: T;
};

export function FileTree<T extends Entry>({
  entries,
  selected,
  onSelect,
  expand,
  onSelectDirectory,
  metadata,
}: {
  entries: T[];
  selected?: string;
  onSelect: (entry: T, trigger: HTMLButtonElement) => void;
  expand?: boolean;
  onSelectDirectory?: (entry: T, trigger: HTMLButtonElement) => void;
  metadata?: (entry: T) => ReactNode;
}) {
  const [toggled, setToggled] = useState<string[]>([]);
  const root = new Map<string, Node<T>>();
  for (const entry of entries) {
    const parts = entry.path.split("/").filter(Boolean);
    let children = root;
    let path = "";
    for (const [index, name] of parts.entries()) {
      path += `/${name}`;
      const node = children.get(name) ?? {
        name,
        path,
        children: new Map<string, Node<T>>(),
      };
      if (index === parts.length - 1) node.entry = entry;
      children.set(name, node);
      children = node.children;
    }
  }

  const render = (nodes: Map<string, Node<T>>, depth: number) => (
    <ul className={depth ? "ml-3 border-l pl-2" : undefined}>
      {[...nodes.values()]
        .sort(
          (a, b) =>
            Number(isFile(a)) - Number(isFile(b)) ||
            a.name.localeCompare(b.name),
        )
        .map((node) => {
          const entry = node.entry;
          const open =
            (Boolean(expand) || depth === 0) !== toggled.includes(node.path);
          const FolderIcon = open ? FolderOpen : Folder;
          return (
            <li key={node.path}>
              {entry && isFile(node) ? (
                <button
                  type="button"
                  title={node.path}
                  aria-haspopup="dialog"
                  aria-pressed={selected === node.path}
                  className="flex w-full min-w-0 items-center gap-2 rounded-md py-1.5 pr-2 pl-6 text-left text-meta hover:bg-accent aria-pressed:bg-primary/10 aria-pressed:text-primary"
                  onClick={(event) => onSelect(entry, event.currentTarget)}
                >
                  <FileText aria-hidden className="size-3.5 shrink-0" />
                  <span className="min-w-0 flex-1 truncate font-mono">
                    {node.name}
                  </span>
                  {metadata && (
                    <span className="shrink-0 text-muted-foreground">
                      {metadata(entry)}
                    </span>
                  )}
                </button>
              ) : (
                <>
                  <div className="flex min-w-0 items-center gap-2">
                    <button
                      type="button"
                      title={node.path}
                      aria-expanded={node.children.size ? open : undefined}
                      aria-haspopup={
                        !node.children.size && entry && onSelectDirectory
                          ? "dialog"
                          : undefined
                      }
                      className="flex min-w-0 flex-1 items-center gap-2 rounded-md px-1.5 py-1.5 text-left text-meta hover:bg-accent"
                      onClick={(event) =>
                        node.children.size
                          ? setToggled((prev) =>
                              prev.includes(node.path)
                                ? prev.filter((path) => path !== node.path)
                                : [...prev, node.path],
                            )
                          : entry &&
                            onSelectDirectory?.(entry, event.currentTarget)
                      }
                      disabled={
                        !node.children.size && !(entry && onSelectDirectory)
                      }
                    >
                      <ChevronRight
                        aria-hidden
                        className={cn(
                          "size-3 shrink-0 text-muted-foreground",
                          open && "rotate-90",
                          !node.children.size && "invisible",
                        )}
                      />
                      <FolderIcon
                        aria-hidden
                        className="size-4 shrink-0 text-muted-foreground"
                      />
                      <span className="truncate font-mono">{node.name}</span>
                    </button>
                    {entry && node.children.size > 0 && onSelectDirectory && (
                      <Button
                        variant="ghost"
                        size="xs"
                        aria-label={`查看目录 ${node.path}`}
                        aria-haspopup="dialog"
                        onClick={(event) =>
                          onSelectDirectory(entry, event.currentTarget)
                        }
                      >
                        详情
                      </Button>
                    )}
                  </div>
                  {open && node.children.size > 0 && render(node.children, depth + 1)}
                </>
              )}
            </li>
          );
        })}
    </ul>
  );
  return render(root, 0);
}

function isFile(node: Node<Entry>) {
  return Boolean(node.entry && node.entry.kind !== "dir");
}
