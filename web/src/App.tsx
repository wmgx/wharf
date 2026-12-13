import { useEffect, useState } from "react";
import * as vault from "@/lib/vault";
import { Navigate, Route, Routes, useLocation } from "react-router-dom";
import { api, clearPollCache, setUnauthorizedHandler, usePoll, type Session } from "./api";
import { ActionsProvider } from "./components/actions";
import { AppShell } from "./components/AppShell";
import { Boundary } from "./components/Boundary";
import { ServiceNewDialogHost } from "./components/ServiceNewDialog";
import { Toaster } from "./components/ui/sonner";
import { TooltipProvider } from "./components/ui/tooltip";
import { announceUpgrade } from "./components/upgrade";
import { AccountSecurityPage } from "./pages/AccountSecurityPage";
import { DataPage } from "./pages/Data";
import { Domains } from "./pages/domains";
import { DomainDetailPage } from "./pages/domains/detail";
import { GatewayDetailPage } from "./pages/domains/entry-detail";
import { EdgeDetail } from "./pages/EdgeDetail";
import { Home } from "./pages/Home";
import { HostTerminal } from "./pages/HostTerminal";
import { InboxPage } from "./pages/inbox";
import { Login } from "./pages/Login";
import { NetworkPage } from "./pages/network";
import { NewServiceRoutePage } from "./pages/NewService";
import { NotesPage } from "./pages/NotesPage";
import { ObservePage } from "./pages/observe";
import { PublicServiceDetailPage } from "./pages/PublicServiceDetail";
import { SecurityPage } from "./pages/SecurityPage";
import { Servers } from "./pages/server";
import { ServiceDetail } from "./pages/service";
import { ServicesPage } from "./pages/services";
import { SystemPage } from "./pages/SystemPage";
import { TasksPage } from "./pages/tasks";
import { TaskDetail } from "./pages/tasks/detail";
import { StatusContext } from "./status";
import { ShellProvider } from "./store/shell-store";
import { ThemeProvider } from "./theme";
import type { Status } from "./types";

export function App() {
  const [session, setSession] = useState<Session | null>(null);
  const load = () =>
    api
      .get<Session>("/api/session")
      .then(setSession)
      .catch(() => setSession({ setup_needed: false, setup_open: false }));

  useEffect(() => {
    load();
    setUnauthorizedHandler(() =>
      setSession((s) => (s?.username ? { ...s, username: undefined } : s)),
    );
  }, []);

  const logout = async () => {
    await api.post("/api/logout", {}).catch(() => {});
    vault.lock();
    clearPollCache();
    load();
  };

  return (
    <ThemeProvider>
      <TooltipProvider delayDuration={300}>
        {!session ? null : session.username ? (
          <Shell username={session.username} onLogout={logout} />
        ) : (
          <Login session={session} onDone={setSession} />
        )}
        <Toaster position="top-center" offset={64} visibleToasts={3} closeButton />
      </TooltipProvider>
    </ThemeProvider>
  );
}

function Shell({ username, onLogout }: { username: string; onLogout: () => void }) {
  const { data: status, refresh } = usePoll<Status>("/api/status", 5000);
  const { pathname } = useLocation();
  useEffect(announceUpgrade, []);

  return (
    <StatusContext.Provider value={{ status, refresh }}>
      <ShellProvider>
        <ActionsProvider>
          <ShellRoutes username={username} pathname={pathname} onLogout={onLogout} />
        </ActionsProvider>
      </ShellProvider>
    </StatusContext.Provider>
  );
}

function ShellRoutes({
  username,
  pathname,
  onLogout,
}: {
  username: string;
  pathname: string;
  onLogout: () => void;
}) {
  return (
    <AppShell username={username} onLogout={onLogout}>
      <Boundary key={pathname}>
        <Routes>
          <Route path="/" element={<HomeRoute />} />
          <Route path="/services" element={<ServicesRoute />} />
          <Route path="/services/new" element={<NewServiceRoutePage />} />
          <Route path="/services/:name" element={<ServiceDetail />} />
          <Route path="/edge/:name" element={<EdgeDetail />} />
          <Route path="/public-services/:name" element={<PublicServiceDetailPage />} />
          <Route path="/servers/:name/terminal" element={<HostTerminal />} />
          <Route path="/servers/capacity" element={<Navigate to="/servers?view=top" replace />} />
          <Route path="/servers/:name" element={<Servers />} />
          <Route path="/servers" element={<Servers />} />
          <Route path="/entries" element={<OldEntries />} />
          <Route path="/gateways" element={<OldEntries />} />
          <Route path="/gateways/:name" element={<GatewayDetailPage />} />
          <Route path="/domains" element={<Domains />} />
          <Route path="/domains/:host" element={<DomainDetailPage />} />
          <Route path="/tasks" element={<TasksPage />} />
          <Route path="/tasks/:name" element={<TaskDetail />} />
          <Route path="/inbox" element={<InboxPage />} />
          <Route path="/alerts" element={<Navigate to="/observe?tab=alerts" replace />} />
          <Route path="/observe" element={<ObservePage />} />
          <Route path="/activity" element={<Navigate to="/observe" replace />} />
          <Route path="/notes" element={<NotesPage />} />
          <Route path="/security" element={<SecurityPage />} />
          <Route path="/account" element={<AccountSecurityPage />} />
          <Route path="/system" element={<SystemPage />} />
          <Route path="/settings" element={<SettingsCompatRedirect />} />
          <Route path="/accounts" element={<Navigate to="/security?tab=external-creds" replace />} />
          <Route path="/data" element={<DataPage />} />
          <Route path="/network" element={<NetworkPage />} />
          <Route path="/topology" element={<Navigate to="/network?tab=map" replace />} />
          <Route path="*" element={<Navigate to="/" replace />} />
        </Routes>
      </Boundary>
      <ServiceNewDialogHost />
    </AppShell>
  );
}

function SettingsCompatRedirect() {
  const { search } = useLocation();
  const params = new URLSearchParams(search);
  const tab = params.get("tab");
  if (tab === "core" || tab === "backup") return <Navigate to={`/system?tab=${tab}`} replace />;
  if (tab === "security") return <Navigate to="/account" replace />;
  if (tab === "app-accounts") {
    params.set("tab", "gate");
    params.set("sub", "accounts");
    return <Navigate to={`/domains?${params.toString()}`} replace />;
  }
  if (tab === "secrets" || tab === "tokens") return <Navigate to={`/security?tab=${tab}`} replace />;
  if (tab === "accounts") return <Navigate to="/security?tab=external-creds" replace />;
  return <Navigate to="/security" replace />;
}

function HomeRoute() {
  const { search } = useLocation();
  const params = new URLSearchParams(search);
  return ["new", "import", "edge"].some((key) => params.get(key) === "1") ? (
    <Navigate to={`/services${search}`} replace />
  ) : (
    <Home />
  );
}

function ServicesRoute() {
  const { search } = useLocation();
  return new URLSearchParams(search).get("tab") === "data" ? (
    <Moved to="/data" />
  ) : (
    <ServicesPage />
  );
}

function Moved({ to }: { to: string }) {
  const { search } = useLocation();
  const params = new URLSearchParams(search);
  params.delete("tab");
  const q = params.toString();
  return <Navigate to={q ? `${to}?${q}` : to} replace />;
}

function OldEntries() {
  const { search } = useLocation();
  const params = new URLSearchParams(search);
  const open = params.get("open");
  if (open) {
    params.set("entry", open);
    params.delete("open");
  }
  params.set("tab", "entries");
  return <Navigate to={`/domains?${params}`} replace />;
}
