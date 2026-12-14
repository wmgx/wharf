import React, { createContext, useCallback, useContext, useEffect, useState } from "react";
import { useLocation, useNavigate } from "react-router-dom";

export type ServicePreset = { copy?: string; server?: string; import?: string; recipe?: string };

export interface ActiveDraft {
  scopeKey: string;
  objectLabel: string;
  count: number;
  sections: string[];
  showGoEdit: boolean;
  onGoEdit?: () => void;
  onDiscard: (silent?: boolean) => void;
  onPreview: () => void;
  matchesNextPath: (nextPath: string) => boolean;
  extra?: React.ReactNode;
}

interface ShellContextValue {
  activeDraft: ActiveDraft | null;
  setActiveDraft: (draft: ActiveDraft | null) => void;
  hasActiveDraft: boolean;
  pendingLeavePath: string | null;
  guardedNavigate: (to: string, opts?: { force?: boolean }) => void;
  cancelLeave: () => void;
  confirmLeaveDiscard: () => void;
  confirmLeavePreview: () => void;
  cmdOpen: boolean;
  setCmdOpen: React.Dispatch<React.SetStateAction<boolean>>;
  newService: ServicePreset | null;
  setNewService: (preset: ServicePreset | null) => void;
}

const noop = () => {};
const DEFAULT_CTX: ShellContextValue = {
  activeDraft: null,
  setActiveDraft: noop,
  hasActiveDraft: false,
  pendingLeavePath: null,
  guardedNavigate: noop,
  cancelLeave: noop,
  confirmLeaveDiscard: noop,
  confirmLeavePreview: noop,
  cmdOpen: false,
  setCmdOpen: noop,
  newService: null,
  setNewService: noop,
};

const ShellContext = createContext<ShellContextValue>(DEFAULT_CTX);

export function useShell() {
  return useContext(ShellContext);
}

export function ShellProvider({ children }: { children: React.ReactNode }) {
  const [activeDraft, setActiveDraft] = useState<ActiveDraft | null>(null);
  const [pendingLeavePath, setPendingLeavePath] = useState<string | null>(null);
  const [cmdOpen, setCmdOpen] = useState(false);
  const [newService, setNewService] = useState<ServicePreset | null>(null);
  const navigate = useNavigate();
  const location = useLocation();

  // ⌘K / Ctrl+K 全局搜索
  useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      if ((e.metaKey || e.ctrlKey) && e.key.toLowerCase() === "k") {
        e.preventDefault();
        setCmdOpen((v) => !v);
      }
    };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, []);

  // 离开作用域后自动清除过期草稿
  useEffect(() => {
    if (activeDraft && !activeDraft.matchesNextPath(location.pathname + location.search)) {
      setActiveDraft(null);
    }
  }, [location.pathname, location.search]); // eslint-disable-line react-hooks/exhaustive-deps

  const guardedNavigate = useCallback(
    (to: string, opts?: { force?: boolean }) => {
      const current = location.pathname + location.search;
      if (to === current) return;
      if (!opts?.force && activeDraft && activeDraft.count > 0 && !activeDraft.matchesNextPath(to)) {
        setPendingLeavePath(to);
        return;
      }
      navigate(to);
    },
    [activeDraft, location.pathname, location.search, navigate]
  );

  const cancelLeave = useCallback(() => setPendingLeavePath(null), []);

  const confirmLeaveDiscard = useCallback(() => {
    const dest = pendingLeavePath;
    setPendingLeavePath(null);
    if (activeDraft) {
      activeDraft.onDiscard(true);
      setActiveDraft(null);
    }
    if (dest) navigate(dest);
  }, [activeDraft, navigate, pendingLeavePath]);

  const confirmLeavePreview = useCallback(() => {
    const draft = activeDraft;
    setPendingLeavePath(null);
    draft?.onPreview();
  }, [activeDraft]);

  return (
    <ShellContext.Provider
      value={{
        activeDraft,
        setActiveDraft,
        hasActiveDraft: Boolean(activeDraft && activeDraft.count > 0),
        pendingLeavePath,
        guardedNavigate,
        cancelLeave,
        confirmLeaveDiscard,
        confirmLeavePreview,
        cmdOpen,
        setCmdOpen,
        newService,
        setNewService,
      }}
    >
      {children}
    </ShellContext.Provider>
  );
}
