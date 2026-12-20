import React, { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { useLocation } from "react-router-dom";
import {
  Camera,
  Check,
  Copy,
  Crosshair,
  ListTodo,
  MapPin,
  Pencil,
  RotateCcw,
  Trash2,
  X,
} from "lucide-react";
import { toast } from "sonner";
import { useShell } from "@/store/shell-store";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Textarea } from "@/components/ui/textarea";
import { cn } from "@/lib/utils";

type ReviewStatus = "open" | "resolved";

interface ReviewStyles {
  fontSize: string;
  fontWeight: string;
  color: string;
  bg: string;
  radius: string;
  padding: string;
  display: string;
  gap: string;
}

interface ReviewBBox {
  x: number;
  y: number;
  w: number;
  h: number;
}

export interface ReviewComment {
  id: string;
  route: string;
  routeTitle: string;
  breadcrumbs: string[];
  selector: string;
  tag: string;
  textExcerpt: string;
  componentTrail: string[];
  sectionTitle: string;
  bbox: ReviewBBox;
  styles: ReviewStyles;
  parentLayout: string;
  viewport: string;
  screenshotFile?: string;
  comment: string;
  status: ReviewStatus;
  createdAt: string;
}

interface HoveredTarget {
  el: HTMLElement;
  rect: DOMRect;
  label: string;
}

interface PendingDraft {
  meta: Omit<ReviewComment, "id" | "comment" | "status" | "createdAt" | "screenshotFile">;
  rect: DOMRect;
  screenshotFile?: string;
  screenshotDataUrl?: string;
}

interface FiberLike {
  type?: unknown;
  _debugSource?: { fileName?: string; lineNumber?: number };
  return?: FiberLike | null;
}

const ROOT_ID = "wharf-annotator-root";
const STORAGE_KEY = "wharf:review:comments:v1";

function isInsideAnnotator(target: EventTarget | null): boolean {
  if (!(target instanceof Node)) return false;
  const root = document.getElementById(ROOT_ID);
  return Boolean(root && root.contains(target));
}

function escapeCssIdent(val: string): string {
  if (typeof CSS !== "undefined" && typeof CSS.escape === "function") {
    return CSS.escape(val);
  }
  return val.replace(/([^\w-])/g, "\\$1");
}

function buildSelector(el: HTMLElement): string {
  if (el.id) return `#${escapeCssIdent(el.id)}`;

  const parts: string[] = [];
  let cur: HTMLElement | null = el;
  for (let depth = 0; cur && cur !== document.body && depth < 5; depth += 1) {
    const tag = cur.tagName.toLowerCase();
    if (cur.id) {
      parts.unshift(`#${escapeCssIdent(cur.id)}`);
      break;
    }

    const slot = cur.getAttribute("data-slot");
    const aria = cur.getAttribute("aria-label");
    let seg = tag;
    if (slot) {
      seg += `[data-slot="${slot.replace(/"/g, '\\"')}"]`;
    } else if (aria) {
      seg += `[aria-label="${aria.replace(/"/g, '\\"')}"]`;
    }

    const parent: HTMLElement | null = cur.parentElement;
    if (parent) {
      const sameTag = Array.from(parent.children).filter((c) => c.tagName === cur!.tagName);
      if (sameTag.length > 1) {
        seg += `:nth-of-type(${sameTag.indexOf(cur) + 1})`;
      }
    }
    parts.unshift(seg);
    cur = parent;
  }
  return parts.join(" > ");
}

function formatComponentName(fiber: FiberLike): string | null {
  const t = fiber.type;
  if (!t) return null;
  let name = "";
  if (typeof t === "function") {
    const fn = t as { displayName?: string; name?: string };
    name = fn.displayName || fn.name || "";
  } else if (typeof t === "object" && t !== null) {
    const obj = t as {
      displayName?: string;
      render?: { displayName?: string; name?: string };
      type?: { displayName?: string; name?: string };
    };
    name =
      obj.displayName ||
      obj.render?.displayName ||
      obj.render?.name ||
      obj.type?.displayName ||
      obj.type?.name ||
      "";
  }
  if (!name || name.startsWith("_") || name === "SlotClone" || name === "Primitive") {
    return null;
  }
  if (fiber._debugSource?.fileName) {
    const short = fiber._debugSource.fileName.replace(/^.*\/src\//, "src/");
    const line = fiber._debugSource.lineNumber ? `:${fiber._debugSource.lineNumber}` : "";
    return `${name} (${short}${line})`;
  }
  return name;
}

function getComponentTrail(el: HTMLElement): string[] {
  const key = Object.keys(el).find(
    (k) => k.startsWith("__reactFiber$") || k.startsWith("__reactInternalInstance$")
  );
  if (!key) return [];
  let fiber = (el as unknown as Record<string, FiberLike | undefined>)[key] ?? null;
  const trail: string[] = [];
  const seen = new Set<string>();
  for (let steps = 0; fiber && steps < 40 && trail.length < 6; steps += 1) {
    const label = formatComponentName(fiber);
    if (label && !seen.has(label)) {
      seen.add(label);
      trail.push(label);
    }
    fiber = fiber.return ?? null;
  }
  return trail;
}

function getSectionTitle(el: HTMLElement): string {
  let cur: HTMLElement | null = el;
  for (let i = 0; cur && cur !== document.body && i < 8; i += 1) {
    const heading = cur.querySelector(
      'h1, h2, h3, [data-slot="card-title"], [data-slot="dialog-title"], legend'
    );
    const txt = heading?.textContent?.trim();
    if (txt && txt.length <= 60) return txt;
    cur = cur.parentElement;
  }
  return "";
}

function getBreadcrumbs(): { routeTitle: string; breadcrumbs: string[] } {
  const header = document.querySelector("header");
  const crumbs: string[] = [];
  if (header) {
    const navLinks = header.querySelectorAll("nav a, nav span");
    navLinks.forEach((n) => {
      const t = n.textContent?.trim();
      if (t && t !== "/" && !crumbs.includes(t)) crumbs.push(t);
    });
  }
  const h1 = document.querySelector("main h1, [role='dialog'] h2")?.textContent?.trim() || "";
  const routeTitle = h1 || crumbs[crumbs.length - 1] || document.title || "";
  return { routeTitle, breadcrumbs: crumbs };
}

function readElementContext(
  el: HTMLElement,
  route: string
): Omit<ReviewComment, "id" | "comment" | "status" | "createdAt" | "screenshotFile"> {
  const rect = el.getBoundingClientRect();
  const cs = getComputedStyle(el);
  const parent = el.parentElement;
  const pcs = parent ? getComputedStyle(parent) : null;
  const tag = el.tagName.toLowerCase();
  const slot = el.getAttribute("data-slot");
  const role = el.getAttribute("role");
  const tagLabel = slot ? `${tag}[${slot}]` : role ? `${tag}[role=${role}]` : tag;
  const rawText = (el.innerText || el.getAttribute("aria-label") || el.getAttribute("placeholder") || "").trim();
  const textExcerpt = rawText.replace(/\s+/g, " ").slice(0, 120);
  const { routeTitle, breadcrumbs } = getBreadcrumbs();

  let parentLayout = "";
  if (pcs) {
    const parts = [pcs.display];
    if (pcs.display.includes("flex")) parts.push(pcs.flexDirection);
    if (pcs.gap && pcs.gap !== "normal" && pcs.gap !== "0px") parts.push(`gap ${pcs.gap}`);
    if (pcs.alignItems && pcs.alignItems !== "normal") parts.push(`align ${pcs.alignItems}`);
    parentLayout = parts.join(" · ");
  }

  return {
    route,
    routeTitle,
    breadcrumbs,
    selector: buildSelector(el),
    tag: tagLabel,
    textExcerpt,
    componentTrail: getComponentTrail(el),
    sectionTitle: getSectionTitle(el),
    bbox: {
      x: Math.round(rect.left),
      y: Math.round(rect.top),
      w: Math.round(rect.width),
      h: Math.round(rect.height),
    },
    styles: {
      fontSize: cs.fontSize,
      fontWeight: cs.fontWeight,
      color: cs.color,
      bg: cs.backgroundColor,
      radius: cs.borderRadius,
      padding: `${cs.paddingTop} ${cs.paddingRight} ${cs.paddingBottom} ${cs.paddingLeft}`,
      display: cs.display,
      gap: cs.gap,
    },
    parentLayout,
    viewport: `${window.innerWidth}x${window.innerHeight}`,
  };
}

function buildMarkdown(comments: ReviewComment[]): string {
  if (comments.length === 0) {
    return "# UI 批注清单\n\n暂无批注。\n";
  }
  const openCount = comments.filter((c) => c.status === "open").length;
  const resolvedCount = comments.length - openCount;
  const lines: string[] = [
    "# UI 批注清单",
    "",
    `共 ${comments.length} 条（待改 ${openCount} / 已改 ${resolvedCount}），生成时间：${new Date().toLocaleString("zh-CN")}`,
    "",
  ];

  comments.forEach((c, idx) => {
    const stateLabel = c.status === "resolved" ? "已改" : "待改";
    lines.push(`## ${idx + 1}. [${stateLabel}] ${c.route} — ${c.sectionTitle || c.tag}`);
    lines.push("");
    lines.push(`- **批注内容**：${c.comment}`);
    lines.push(`- **元素文本**：${c.textExcerpt || "（无文本）"}`);
    if (c.screenshotFile) {
      lines.push(`- **局部截图**：\`doc/local/ui-review/${c.screenshotFile}\``);
    }
    lines.push(`- **选择器**：\`${c.selector}\``);
    if (c.componentTrail.length > 0) {
      lines.push(`- **组件链路**：\`${c.componentTrail.join(" > ")}\``);
    }
    if (c.breadcrumbs.length > 0 || c.routeTitle) {
      lines.push(`- **页面上下文**：${c.breadcrumbs.join(" / ") || c.routeTitle}`);
    }
    lines.push(`- **位置尺寸**：x=${c.bbox.x}, y=${c.bbox.y}, ${c.bbox.w}×${c.bbox.h}（视口 ${c.viewport}）`);
    lines.push(
      `- **计算样式**：font ${c.styles.fontSize}/${c.styles.fontWeight}, radius ${c.styles.radius}, padding ${c.styles.padding}, display ${c.styles.display}${c.styles.gap && c.styles.gap !== "normal" ? `, gap ${c.styles.gap}` : ""}`
    );
    if (c.parentLayout) {
      lines.push(`- **父容器布局**：${c.parentLayout}`);
    }
    lines.push("");
  });

  return lines.join("\n");
}

function cropFromVideo(video: HTMLVideoElement, rect: DOMRect): string | undefined {
  if (!video.videoWidth || !video.videoHeight || !window.innerWidth || !window.innerHeight) {
    return undefined;
  }
  const scaleX = video.videoWidth / window.innerWidth;
  const scaleY = video.videoHeight / window.innerHeight;
  const pad = 96;
  const vx1 = Math.max(0, Math.floor((rect.left - pad) * scaleX));
  const vy1 = Math.max(0, Math.floor((rect.top - pad) * scaleY));
  const vx2 = Math.min(video.videoWidth, Math.ceil((rect.right + pad) * scaleX));
  const vy2 = Math.min(video.videoHeight, Math.ceil((rect.bottom + pad) * scaleY));
  const cw = Math.max(1, vx2 - vx1);
  const ch = Math.max(1, vy2 - vy1);

  const canvas = document.createElement("canvas");
  canvas.width = cw;
  canvas.height = ch;
  const ctx = canvas.getContext("2d");
  if (!ctx) return undefined;

  ctx.drawImage(video, vx1, vy1, cw, ch, 0, 0, cw, ch);

  const rx = rect.left * scaleX - vx1;
  const ry = rect.top * scaleY - vy1;
  const rw = Math.max(2, rect.width * scaleX);
  const rh = Math.max(2, rect.height * scaleY);
  ctx.lineWidth = Math.max(2, Math.round(2 * scaleX));
  ctx.strokeStyle = "#ef4444";
  ctx.strokeRect(rx, ry, rw, rh);

  return canvas.toDataURL("image/png");
}

function blobToPngDataUrl(blob: Blob): Promise<string> {
  return new Promise((resolve, reject) => {
    const url = URL.createObjectURL(blob);
    const img = new Image();
    img.onload = () => {
      try {
        const canvas = document.createElement("canvas");
        canvas.width = img.naturalWidth || img.width;
        canvas.height = img.naturalHeight || img.height;
        const ctx = canvas.getContext("2d");
        if (!ctx) {
          reject(new Error("canvas unavailable"));
          return;
        }
        ctx.drawImage(img, 0, 0);
        resolve(canvas.toDataURL("image/png"));
      } finally {
        URL.revokeObjectURL(url);
      }
    };
    img.onerror = () => {
      URL.revokeObjectURL(url);
      reject(new Error("image load failed"));
    };
    img.src = url;
  });
}

function loadLocalComments(): ReviewComment[] {
  try {
    const raw = localStorage.getItem(STORAGE_KEY);
    if (!raw) return [];
    const parsed = JSON.parse(raw);
    return Array.isArray(parsed) ? parsed : [];
  } catch {
    return [];
  }
}

export function ReviewAnnotator() {
  const location = useLocation();
  const { guardedNavigate } = useShell();
  const route = `${location.pathname}${location.search}`;

  const [comments, setComments] = useState<ReviewComment[]>(loadLocalComments);
  const [picking, setPicking] = useState(false);
  const [hovered, setHovered] = useState<HoveredTarget | null>(null);
  const [pending, setPending] = useState<PendingDraft | null>(null);
  const [draftText, setDraftText] = useState("");
  const [drawerOpen, setDrawerOpen] = useState(false);
  const [filterMode, setFilterMode] = useState<"all" | "open" | "resolved" | "current">("all");
  const [editingId, setEditingId] = useState<string | null>(null);
  const [editText, setEditText] = useState("");
  const [highlightId, setHighlightId] = useState<string | null>(null);
  const [captureReady, setCaptureReady] = useState(false);
  const [scrollTick, setScrollTick] = useState(0);

  const streamRef = useRef<MediaStream | null>(null);
  const videoRef = useRef<HTMLVideoElement | null>(null);
  const pendingShotsRef = useRef<Record<string, string>>({});
  const textareaRef = useRef<HTMLTextAreaElement | null>(null);
  const shieldUntilRef = useRef(0);

  const syncToDisk = useCallback(async (next: ReviewComment[]) => {
    try {
      localStorage.setItem(STORAGE_KEY, JSON.stringify(next));
    } catch {
      // ignore quota errors
    }
    const screenshots = { ...pendingShotsRef.current };
    try {
      const res = await fetch("/__review/save", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          comments: next,
          markdown: buildMarkdown(next),
          screenshots,
        }),
      });
      if (res.ok) {
        pendingShotsRef.current = {};
      }
    } catch {
      // ignore offline dev server reload gap
    }
  }, []);

  // 启动时以磁盘 doc/local/ui-review/annotations.json 为优先，确保多窗口/重启同步
  useEffect(() => {
    let active = true;
    fetch("/__review/load")
      .then((r) => (r.ok ? r.json() : null))
      .then((data: { comments?: ReviewComment[] } | null) => {
        if (!active || !data || !Array.isArray(data.comments)) return;
        if (data.comments.length > 0) {
          setComments(data.comments);
          try {
            localStorage.setItem(STORAGE_KEY, JSON.stringify(data.comments));
          } catch {
            // ignore
          }
        } else {
          const local = loadLocalComments();
          if (local.length > 0) void syncToDisk(local);
        }
      })
      .catch(() => {});
    return () => {
      active = false;
    };
  }, [syncToDisk]);

  const stopCapture = useCallback(() => {
    if (streamRef.current) {
      streamRef.current.getTracks().forEach((t) => t.stop());
      streamRef.current = null;
    }
    if (videoRef.current) {
      videoRef.current.srcObject = null;
      videoRef.current.remove();
      videoRef.current = null;
    }
    setCaptureReady(false);
  }, []);

  const toggleCapture = useCallback(async () => {
    if (captureReady) {
      stopCapture();
      return;
    }
    if (!navigator.mediaDevices?.getDisplayMedia) {
      toast.error("当前浏览器不支持标签页截屏");
      return;
    }
    try {
      const stream = await navigator.mediaDevices.getDisplayMedia({
        video: { displaySurface: "browser" },
        preferCurrentTab: true,
        selfBrowserSurface: "include",
      } as DisplayMediaStreamOptions & { preferCurrentTab?: boolean; selfBrowserSurface?: string });
      const video = document.createElement("video");
      video.muted = true;
      video.playsInline = true;
      video.style.cssText = "position:fixed;width:1px;height:1px;opacity:0;pointer-events:none;left:-9999px;top:-9999px";
      video.srcObject = stream;
      document.body.appendChild(video);
      await video.play();
      streamRef.current = stream;
      videoRef.current = video;
      setCaptureReady(true);

      stream.getVideoTracks()[0]?.addEventListener("ended", () => {
        stopCapture();
      });
    } catch {
      toast.error("未开启标签页截屏");
    }
  }, [captureReady, stopCapture]);

  useEffect(() => {
    return () => {
      stopCapture();
    };
  }, [stopCapture]);

  // 滚动/缩放时更新 Pin 坐标
  useEffect(() => {
    const main = document.getElementById("wharf-main-scroll");
    const bump = () => setScrollTick((n) => n + 1);
    main?.addEventListener("scroll", bump, { passive: true });
    window.addEventListener("resize", bump, { passive: true });
    window.addEventListener("scroll", bump, { passive: true });
    return () => {
      main?.removeEventListener("scroll", bump);
      window.removeEventListener("resize", bump);
      window.removeEventListener("scroll", bump);
    };
  }, []);

  // 全局隔离层（window capture）：
  // 1) 操作批注工具条/气泡/抽屉时截断 pointerdown/focus，避免触发 Radix DismissableLayer 与 FocusScope；
  // 2) 完成点选后的 450ms 护盾期内吞掉残留 pointerup/mouseup/click。
  useEffect(() => {
    const guardPointer = (e: Event) => {
      if (isInsideAnnotator(e.target)) {
        e.stopPropagation();
        e.stopImmediatePropagation();
        return;
      }
      if (Date.now() < shieldUntilRef.current) {
        e.preventDefault();
        e.stopPropagation();
        e.stopImmediatePropagation();
      }
    };

    const guardFocus = (e: FocusEvent) => {
      if (isInsideAnnotator(e.target) || isInsideAnnotator(e.relatedTarget)) {
        e.stopPropagation();
        e.stopImmediatePropagation();
      }
    };

    const guardShieldClick = (e: Event) => {
      if (!isInsideAnnotator(e.target) && Date.now() < shieldUntilRef.current) {
        e.preventDefault();
        e.stopPropagation();
        e.stopImmediatePropagation();
      }
    };

    const pointerEvents = ["pointerdown", "mousedown", "pointerup", "mouseup", "touchstart"] as const;
    for (const ev of pointerEvents) {
      window.addEventListener(ev, guardPointer, true);
    }
    window.addEventListener("focusin", guardFocus, true);
    window.addEventListener("focusout", guardFocus, true);
    window.addEventListener("click", guardShieldClick, true);

    return () => {
      for (const ev of pointerEvents) {
        window.removeEventListener(ev, guardPointer, true);
      }
      window.removeEventListener("focusin", guardFocus, true);
      window.removeEventListener("focusout", guardFocus, true);
      window.removeEventListener("click", guardShieldClick, true);
    };
  }, []);

  // 全局 Alt+C 切换拾取模式；Esc 优先关闭批注态而不穿透关闭底层 Dialog
  useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      if (e.altKey && (e.key === "c" || e.key === "C")) {
        e.preventDefault();
        e.stopPropagation();
        e.stopImmediatePropagation();
        setPending(null);
        setHovered(null);
        setPicking((v) => !v);
      } else if (e.key === "Escape") {
        if (pending) {
          e.preventDefault();
          e.stopPropagation();
          e.stopImmediatePropagation();
          setPending(null);
          setDraftText("");
        } else if (picking) {
          e.preventDefault();
          e.stopPropagation();
          e.stopImmediatePropagation();
          setHovered(null);
          setPicking(false);
        }
      }
    };
    window.addEventListener("keydown", onKey, true);
    return () => window.removeEventListener("keydown", onKey, true);
  }, [pending, picking]);

  // 拾取模式：在 pointerdown 阶段捕获目标元素并吞掉整串事件，使底层弹窗与下拉框保持打开
  useEffect(() => {
    if (!picking) {
      setHovered(null);
      return;
    }

    const resolveTarget = (x: number, y: number): HTMLElement | null => {
      const list = document.elementsFromPoint(x, y);
      for (const node of list) {
        if (
          node instanceof HTMLElement &&
          !isInsideAnnotator(node) &&
          node !== document.documentElement &&
          node !== document.body
        ) {
          return node;
        }
      }
      return null;
    };

    const onMove = (e: PointerEvent) => {
      if (isInsideAnnotator(e.target)) {
        setHovered(null);
        return;
      }
      const el = resolveTarget(e.clientX, e.clientY);
      if (!el) {
        setHovered(null);
        return;
      }
      const rect = el.getBoundingClientRect();
      const slot = el.getAttribute("data-slot");
      const label = slot ? `${el.tagName.toLowerCase()}[${slot}]` : el.tagName.toLowerCase();
      setHovered({ el, rect, label });
    };

    const swallowWhilePicking = (e: Event) => {
      if (isInsideAnnotator(e.target)) return;
      e.preventDefault();
      e.stopPropagation();
      e.stopImmediatePropagation();
    };

    const onPointerDownPick = (e: PointerEvent) => {
      if (e.button !== 0 || isInsideAnnotator(e.target)) return;
      const el = resolveTarget(e.clientX, e.clientY);
      if (!el) return;

      e.preventDefault();
      e.stopPropagation();
      e.stopImmediatePropagation();
      shieldUntilRef.current = Date.now() + 450;

      const rect = el.getBoundingClientRect();
      const meta = readElementContext(el, route);
      setHovered(null);
      setPicking(false);

      requestAnimationFrame(() => {
        let screenshotDataUrl: string | undefined;
        let screenshotFile: string | undefined;
        if (videoRef.current && streamRef.current) {
          screenshotDataUrl = cropFromVideo(videoRef.current, rect);
          if (screenshotDataUrl) {
            screenshotFile = `shot-${Date.now()}.png`;
          }
        }
        setPending({ meta, rect, screenshotDataUrl, screenshotFile });
        setDraftText("");
        setTimeout(() => textareaRef.current?.focus(), 40);
      });
    };

    window.addEventListener("pointermove", onMove, true);
    window.addEventListener("pointerdown", onPointerDownPick, true);
    window.addEventListener("mousedown", swallowWhilePicking, true);
    window.addEventListener("pointerup", swallowWhilePicking, true);
    window.addEventListener("mouseup", swallowWhilePicking, true);
    window.addEventListener("focusin", swallowWhilePicking, true);
    window.addEventListener("click", swallowWhilePicking, true);
    window.addEventListener("contextmenu", swallowWhilePicking, true);

    return () => {
      window.removeEventListener("pointermove", onMove, true);
      window.removeEventListener("pointerdown", onPointerDownPick, true);
      window.removeEventListener("mousedown", swallowWhilePicking, true);
      window.removeEventListener("pointerup", swallowWhilePicking, true);
      window.removeEventListener("mouseup", swallowWhilePicking, true);
      window.removeEventListener("focusin", swallowWhilePicking, true);
      window.removeEventListener("click", swallowWhilePicking, true);
      window.removeEventListener("contextmenu", swallowWhilePicking, true);
    };
  }, [picking, route]);

  const handlePasteInDraft = async (e: React.ClipboardEvent<HTMLTextAreaElement>) => {
    if (!pending) return;
    const item = Array.from(e.clipboardData.items).find((it) => it.type.startsWith("image/"));
    if (!item) return;
    const file = item.getAsFile();
    if (!file) return;
    e.preventDefault();
    try {
      const dataUrl = await blobToPngDataUrl(file);
      setPending((prev) =>
        prev
          ? {
              ...prev,
              screenshotDataUrl: dataUrl,
              screenshotFile: prev.screenshotFile ?? `shot-${Date.now()}.png`,
            }
          : null
      );
      toast.success("已附加剪贴板截图");
    } catch {
      toast.error("读取截图失败");
    }
  };

  const commitPending = () => {
    if (!pending) return;
    const text = draftText.trim();
    if (!text) return;
    const id = `c-${Date.now()}-${Math.random().toString(36).slice(2, 6)}`;
    let screenshotFile: string | undefined;
    if (pending.screenshotDataUrl && pending.screenshotFile) {
      screenshotFile = pending.screenshotFile;
      pendingShotsRef.current[screenshotFile] = pending.screenshotDataUrl;
    }
    const created: ReviewComment = {
      ...pending.meta,
      id,
      screenshotFile,
      comment: text,
      status: "open",
      createdAt: new Date().toISOString(),
    };
    const next = [...comments, created];
    setComments(next);
    void syncToDisk(next);
    setPending(null);
    setDraftText("");
    toast.success("已保存批注");
  };

  const toggleStatus = (id: string) => {
    const next = comments.map((c) =>
      c.id === id ? { ...c, status: (c.status === "open" ? "resolved" : "open") as ReviewStatus } : c
    );
    setComments(next);
    void syncToDisk(next);
  };

  const deleteComment = (id: string) => {
    const next = comments.filter((c) => c.id !== id);
    setComments(next);
    void syncToDisk(next);
  };

  const saveEdit = (id: string) => {
    const text = editText.trim();
    if (!text) return;
    const next = comments.map((c) => (c.id === id ? { ...c, comment: text } : c));
    setComments(next);
    void syncToDisk(next);
    setEditingId(null);
    setEditText("");
  };

  const clearAll = () => {
    setComments([]);
    pendingShotsRef.current = {};
    void syncToDisk([]);
    toast.success("已清空批注");
  };

  const copyMarkdown = async () => {
    const md = buildMarkdown(comments);
    try {
      await navigator.clipboard.writeText(md);
      toast.success("已复制 Markdown 并同步到本地文件");
    } catch {
      toast.info("已同步到 doc/local/ui-review/annotations.md");
    }
    void syncToDisk(comments);
  };

  const locateComment = (c: ReviewComment) => {
    if (c.route !== route) {
      guardedNavigate(c.route, { force: true });
    }
    setHighlightId(c.id);
    setTimeout(() => {
      try {
        const el = document.querySelector(c.selector);
        if (el instanceof HTMLElement) {
          el.scrollIntoView({ behavior: "smooth", block: "center" });
        }
      } catch {
        // invalid selector fallback
      }
      setTimeout(() => setHighlightId((cur) => (cur === c.id ? null : cur)), 2000);
    }, 120);
  };

  const routeComments = useMemo(() => comments.filter((c) => c.route === route), [comments, route]);
  const openCount = useMemo(() => comments.filter((c) => c.status === "open").length, [comments]);

  const filteredComments = useMemo(() => {
    return comments.filter((c) => {
      if (filterMode === "open") return c.status === "open";
      if (filterMode === "resolved") return c.status === "resolved";
      if (filterMode === "current") return c.route === route;
      return true;
    });
  }, [comments, filterMode, route]);

  const pinBoxes = useMemo(() => {
    void scrollTick;
    return routeComments
      .map((c, idx) => {
        try {
          const el = document.querySelector(c.selector);
          if (el instanceof HTMLElement) {
            const r = el.getBoundingClientRect();
            if (r.width > 0 || r.height > 0) {
              return { c, idx: idx + 1, x: r.right - 10, y: r.top - 10, rect: r };
            }
          }
        } catch {
          // ignore
        }
        return { c, idx: idx + 1, x: c.bbox.x + c.bbox.w - 10, y: c.bbox.y - 10, rect: null };
      })
      .filter((p) => p.y >= 40 && p.y <= window.innerHeight - 20);
  }, [routeComments, scrollTick]);

  const popoverPos = useMemo(() => {
    if (!pending) return { left: 20, top: 80 };
    const width = 340;
    const height = pending.screenshotDataUrl ? 340 : 210;
    const left = Math.min(Math.max(12, pending.rect.left), window.innerWidth - width - 12);
    const spaceBelow = window.innerHeight - pending.rect.bottom;
    const top =
      spaceBelow >= height + 16
        ? pending.rect.bottom + 8
        : Math.max(12, pending.rect.top - height - 8);
    return { left, top };
  }, [pending]);

  return (
    <div id={ROOT_ID} className="pointer-events-none fixed inset-0 z-[9990] select-none">
      {/* 悬停高亮框 */}
      {picking && hovered && (
        <div
          className="fixed border-2 border-primary bg-primary/10 rounded transition-[top,left,width,height] duration-75"
          style={{
            left: hovered.rect.left,
            top: hovered.rect.top,
            width: hovered.rect.width,
            height: hovered.rect.height,
          }}
        >
          <span className="absolute -top-6 left-0 rounded bg-primary px-1.5 py-0.5 text-[10px] font-mono text-primary-foreground whitespace-nowrap shadow">
            {hovered.label}
          </span>
        </div>
      )}

      {/* 定位高亮脉冲框 */}
      {highlightId && (() => {
        const target = routeComments.find((c) => c.id === highlightId);
        if (!target) return null;
        let rect: DOMRect | null = null;
        try {
          const el = document.querySelector(target.selector);
          if (el instanceof HTMLElement) rect = el.getBoundingClientRect();
        } catch {
          // ignore
        }
        const left = rect ? rect.left : target.bbox.x;
        const top = rect ? rect.top : target.bbox.y;
        const width = rect ? rect.width : target.bbox.w;
        const height = rect ? rect.height : target.bbox.h;
        return (
          <div
            className="fixed border-2 border-destructive bg-destructive/10 rounded animate-pulse"
            style={{ left, top, width, height }}
          />
        );
      })()}

      {/* 页面元素 Pin 标号 */}
      {!picking &&
        pinBoxes.map(({ c, idx, x, y }) => (
          <button
            key={c.id}
            type="button"
            title={c.comment}
            onClick={() => {
              setDrawerOpen(true);
              locateComment(c);
            }}
            style={{ left: x, top: y }}
            className={cn(
              "pointer-events-auto fixed size-5 -translate-x-1/2 -translate-y-1/2 rounded-full text-[10px] font-semibold shadow flex items-center justify-center cursor-pointer border transition-transform hover:scale-110",
              c.status === "resolved"
                ? "bg-muted text-muted-foreground border-border opacity-70"
                : "bg-primary text-primary-foreground border-background"
            )}
          >
            {idx}
          </button>
        ))}

      {/* 新建批注气泡 */}
      {pending && (
        <div
          className="pointer-events-auto fixed w-[340px] rounded-xl border bg-card text-card-foreground shadow-xl p-3 space-y-2.5 z-[9995]"
          style={{ left: popoverPos.left, top: popoverPos.top }}
        >
          <div className="flex items-center justify-between gap-2">
            <div className="min-w-0 flex items-center gap-1.5">
              <Badge variant="outline" className="font-mono text-[10px] shrink-0">
                {pending.meta.tag}
              </Badge>
              <span className="text-[11px] text-muted-foreground truncate">
                {pending.meta.sectionTitle || pending.meta.textExcerpt || pending.meta.route}
              </span>
            </div>
            <button
              type="button"
              onClick={() => setPending(null)}
              className="text-muted-foreground hover:text-foreground cursor-pointer p-0.5"
              aria-label="关闭"
            >
              <X className="size-3.5" />
            </button>
          </div>

          {pending.screenshotDataUrl && (
            <div className="relative rounded-md border overflow-hidden bg-muted/30">
              <img
                src={pending.screenshotDataUrl}
                alt="元素截图"
                className="w-full max-h-36 object-contain"
              />
              <button
                type="button"
                onClick={() =>
                  setPending((p) =>
                    p ? { ...p, screenshotDataUrl: undefined, screenshotFile: undefined } : null
                  )
                }
                className="absolute top-1 right-1 rounded bg-background/80 p-1 text-muted-foreground hover:text-foreground cursor-pointer"
                aria-label="移除截图"
              >
                <X className="size-3" />
              </button>
            </div>
          )}

          <Textarea
            ref={textareaRef}
            rows={3}
            value={draftText}
            onChange={(e) => setDraftText(e.target.value)}
            onPaste={handlePasteInDraft}
            onKeyDown={(e) => {
              if ((e.metaKey || e.ctrlKey) && e.key === "Enter") {
                e.preventDefault();
                commitPending();
              } else if (e.key === "Escape") {
                e.preventDefault();
                setPending(null);
              }
            }}
            placeholder="输入修改意见（支持 Ctrl/Cmd+V 粘贴截图）"
            className="text-xs resize-none"
          />

          <div className="flex items-center justify-between gap-2 text-[11px] text-muted-foreground">
            <span className="truncate font-mono">
              {pending.meta.bbox.w}×{pending.meta.bbox.h}
            </span>
            <div className="flex items-center gap-1.5">
              <Button type="button" size="xs" variant="outline" onClick={() => setPending(null)}>
                取消
              </Button>
              <Button type="button" size="xs" disabled={!draftText.trim()} onClick={commitPending}>
                保存
              </Button>
            </div>
          </div>
        </div>
      )}

      {/* 右侧批注抽屉 */}
      {drawerOpen && (
        <aside className="pointer-events-auto fixed top-14 right-3 bottom-16 w-[360px] max-w-[calc(100vw-24px)] rounded-xl border bg-card text-card-foreground shadow-xl flex flex-col z-[9994]">
          <div className="flex items-center justify-between px-3 py-2.5 border-b">
            <div className="flex items-center gap-2">
              <span className="text-xs font-medium">UI 批注</span>
              <Badge variant="secondary" className="text-[10px] tabular-nums">
                {openCount} / {comments.length}
              </Badge>
            </div>
            <div className="flex items-center gap-1">
              <Button
                type="button"
                size="xs"
                variant="outline"
                onClick={copyMarkdown}
                disabled={comments.length === 0}
              >
                <Copy className="size-3" />
                导出 MD
              </Button>
              <Button
                type="button"
                size="xs"
                variant="ghost"
                onClick={clearAll}
                disabled={comments.length === 0}
              >
                清空
              </Button>
              <button
                type="button"
                onClick={() => setDrawerOpen(false)}
                className="p-1 text-muted-foreground hover:text-foreground cursor-pointer"
                aria-label="收起"
              >
                <X className="size-3.5" />
              </button>
            </div>
          </div>

          <div className="flex items-center gap-1 px-3 py-2 border-b text-[11px]">
            {(
              [
                ["all", "全部"],
                ["open", "待改"],
                ["resolved", "已改"],
                ["current", "当前页"],
              ] as const
            ).map(([k, label]) => (
              <button
                key={k}
                type="button"
                onClick={() => setFilterMode(k)}
                className={cn(
                  "px-2 py-0.5 rounded-md cursor-pointer transition-colors",
                  filterMode === k
                    ? "bg-primary text-primary-foreground"
                    : "text-muted-foreground hover:bg-muted"
                )}
              >
                {label}
              </button>
            ))}
          </div>

          <div className="flex-1 overflow-y-auto divide-y">
            {filteredComments.length === 0 ? (
              <div className="p-6 text-center text-xs text-muted-foreground">暂无批注</div>
            ) : (
              filteredComments.map((c) => {
                const isEditing = editingId === c.id;
                return (
                  <div key={c.id} className="p-3 space-y-2 text-xs">
                    <div className="flex items-center justify-between gap-2">
                      <button
                        type="button"
                        onClick={() => locateComment(c)}
                        className="min-w-0 flex items-center gap-1.5 text-left hover:underline cursor-pointer"
                      >
                        <MapPin className="size-3 shrink-0 text-primary" />
                        <span className="font-mono text-[11px] truncate">{c.route}</span>
                      </button>
                      <Badge
                        variant={c.status === "resolved" ? "secondary" : "default"}
                        className="text-[10px] shrink-0"
                      >
                        {c.status === "resolved" ? "已改" : "待改"}
                      </Badge>
                    </div>

                    {c.screenshotFile && (
                      <img
                        src={`/__review/shots/${encodeURIComponent(c.screenshotFile)}`}
                        alt="局部截图"
                        className="w-full max-h-28 object-contain rounded border bg-muted/30"
                      />
                    )}

                    {isEditing ? (
                      <div className="space-y-1.5">
                        <Textarea
                          rows={2}
                          value={editText}
                          onChange={(e) => setEditText(e.target.value)}
                          className="text-xs resize-none"
                        />
                        <div className="flex justify-end gap-1">
                          <Button
                            type="button"
                            size="xs"
                            variant="outline"
                            onClick={() => setEditingId(null)}
                          >
                            取消
                          </Button>
                          <Button type="button" size="xs" onClick={() => saveEdit(c.id)}>
                            保存
                          </Button>
                        </div>
                      </div>
                    ) : (
                      <p className="text-foreground whitespace-pre-wrap break-words leading-relaxed">
                        {c.comment}
                      </p>
                    )}

                    <div className="flex items-center justify-between gap-2 pt-0.5 text-[11px] text-muted-foreground">
                      <span className="font-mono truncate">{c.componentTrail[0] || c.tag}</span>
                      <div className="flex items-center gap-1 shrink-0">
                        <button
                          type="button"
                          onClick={() => toggleStatus(c.id)}
                          className="p-1 hover:text-foreground cursor-pointer"
                          title={c.status === "resolved" ? "重新打开" : "标为已改"}
                        >
                          {c.status === "resolved" ? (
                            <RotateCcw className="size-3.5" />
                          ) : (
                            <Check className="size-3.5" />
                          )}
                        </button>
                        <button
                          type="button"
                          onClick={() => {
                            setEditingId(c.id);
                            setEditText(c.comment);
                          }}
                          className="p-1 hover:text-foreground cursor-pointer"
                          title="编辑"
                        >
                          <Pencil className="size-3.5" />
                        </button>
                        <button
                          type="button"
                          onClick={() => deleteComment(c.id)}
                          className="p-1 hover:text-destructive cursor-pointer"
                          title="删除"
                        >
                          <Trash2 className="size-3.5" />
                        </button>
                      </div>
                    </div>
                  </div>
                );
              })
            )}
          </div>
        </aside>
      )}

      {/* 底部悬浮工具条 */}
      <div className="pointer-events-auto fixed bottom-3 left-1/2 -translate-x-1/2 flex items-center gap-1 rounded-full border bg-card/95 backdrop-blur px-1.5 py-1 shadow-lg">
        <Button
          id="wharf-annotator-pick"
          type="button"
          size="xs"
          variant={picking ? "default" : "ghost"}
          className="rounded-full gap-1.5"
          title="快捷键 Alt+C"
          onClick={() => {
            setPending(null);
            setPicking((v) => !v);
          }}
        >
          <Crosshair className="size-3.5" />
          <span>{picking ? "点选元素中…" : "批注"}</span>
        </Button>

        <Button
          id="wharf-annotator-capture"
          type="button"
          size="xs"
          variant={captureReady ? "secondary" : "ghost"}
          className="rounded-full gap-1.5"
          onClick={() => void toggleCapture()}
        >
          <Camera className="size-3.5" />
          <span>{captureReady ? "截屏已开" : "截屏"}</span>
          {captureReady && <span className="size-1.5 rounded-full bg-success" />}
        </Button>

        <Button
          id="wharf-annotator-list"
          type="button"
          size="xs"
          variant={drawerOpen ? "secondary" : "ghost"}
          className="rounded-full gap-1.5 tabular-nums"
          onClick={() => setDrawerOpen((v) => !v)}
        >
          <ListTodo className="size-3.5" />
          <span>{comments.length}</span>
        </Button>
      </div>
    </div>
  );
}
