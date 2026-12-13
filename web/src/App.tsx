import { useEffect, useState } from "react";
import * as vault from "@/lib/vault";
import { Navigate, Route, Routes, useLocation } from "react-router-dom";
import { api, clearPollCache, setUnauthorizedHandler, usePoll, type Session } from "./api";
import { ActionsProvider } from "./components/actions";
import { AppShell } from "./components/AppShell";
import { Boundary } from "./components/Boundary";
import { Toaster } from "./components/ui/sonner";
import { announceUpgrade } from "./components/upgrade";
import { TooltipProvider } from "./components/ui/tooltip";
import { Activity } from "./pages/activity";
import { DataPage } from "./pages/Data";
import { Domains } from "./pages/domains";
import { EdgeDetail } from "./pages/EdgeDetail";
import { Home } from "./pages/Home";
import { HostTerminal } from "./pages/HostTerminal";
import { InboxPage } from "./pages/inbox";
import { Login } from "./pages/Login";
import { NetworkPage } from "./pages/network";
import { NewService } from "./pages/NewService";
import { Servers } from "./pages/server";
import { ServiceDetail } from "./pages/service";
import { ServicesPage } from "./pages/services";
import { Settings } from "./pages/settings";
import { TasksPage } from "./pages/tasks";
import { TaskDetail } from "./pages/tasks/detail";
import { StatusContext } from "./status";
import { ShellProvider, useShell } from "./store/shell-store";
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
    setUnauthorizedHandler(() => setSession((s) => (s?.username ? { ...s, username: undefined } : s)));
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
  useEffect(announceUpgrade, []);

  return (
    <StatusContext.Provider value={{ status, refresh }}>
      <ShellProvider>
        <ActionsProvider>
          <ShellRoutes username={username} onLogout={onLogout} />
        </ActionsProvider>
      </ShellProvider>
    </StatusContext.Provider>
  );
}

function ShellRoutes({ username, onLogout }: { username: string; onLogout: () => void }) {
  const { pathname } = useLocation();
  const { newService, setNewService } = useShell();
  const { refresh } = useStatus();

  return (
    <AppShell username={username} onLogout={onLogout}>
      <Boundary>
        <Routes>
          <Route path="/" element={<HomeRoute />} />
          <Route path="/services" element={<ServicesRoute />} />
          <Route path="/services/new" element={<ServicesPage />} />
          <Route path="/services/:name" element={<ServiceDetail />} />
          <Route path="/edge/:name" element={<EdgeDetail />} />
          <Route path="/public-services/:name" element={<Navigate to="/services?view=public" replace />} />
          <Route path="/servers/:name/terminal" element={<HostTerminal />} />
          <Route path="/servers/capacity" element={<Navigate to="/servers?view=top" replace />} />
          <Route path="/servers/:name" element={<Servers />} />
          <Route path="/servers" element={<Servers />} />
          <Route path="/entries" element={<OldEntries />} />
          <Route path="/gateways" element={<OldEntries />} />
          <Route path="/domains" element={<Domains />} />
          <Route path="/domains/:host" element={<DomainRouteRedirect />} />
          <Route path="/gateways/:name" element={<GatewayRouteRedirect />} />
          <Route path="/tasks" element={<TasksPage />} />
          <Route path="/tasks/:name" element={<TaskDetail />} />
          <Route path="/inbox" element={<InboxPage />} />
          <Route path="/alerts" element={<Navigate to="/observe?tab=alerts" replace />} />
          <Route path="/observe" element={<ObserveCompat />} />
          <Route path="/activity" element={<Activity />} />
          <Route path="/notes" element={<Navigate to="/settings?tab=security" replace />} />
          <Route path="/security" element={<Settings />} />
          <Route path="/account" element={<Navigate to="/settings?tab=security" replace />} />
          <Route path="/system" element={<Navigate to="/settings?tab=core" replace />} />
          <Route path="/settings" element={<Settings />} />
          <Route path="/accounts" element={<Moved to="/settings" />} />
          <Route path="/data" element={<DataPage />} />
          <Route path="/network" element={<NetworkPage />} />
          <Route path="/topology" element={<Navigate to="/network?tab=map" replace />} />
          <Route path="*" element={<Navigate to="/" replace />} />
        </Routes>
      </Boundary>
      {newService && (
        <NewService
          open
          onClose={() => {
            setNewService(null);
            refresh();
          }}
        />
      )}
      {pathname === "/services/new" && (
        <NewService
          open
          onClose={() => {
            window.history.replaceState(null, "", "/services");
            refresh();
          }}
        />
      )}
    </AppShell>
  );
}

import { useStatus } from "./status";

function ObserveCompat() {
  const { search } = useLocation();
  const tab = new URLSearchParams(search).get("tab");
  if (tab === "alerts") return <Navigate to="/inbox?tab=rules" replace />;
  return <Activity />;
}

function DomainRouteRedirect() {
  const { pathname } = useLocation();
  const host = pathname.slice("/domains/".length);
  return <Navigate to={`/domains?open=${host}`} replace />;
}

function GatewayRouteRedirect() {
  const { pathname } = useLocation();
  const name = pathname.slice("/gateways/".length);
  return <Navigate to={`/domains?tab=entries&entry=${name}`} replace />;
}

function HomeRoute() {
  const { search } = useLocation();
  const params = new URLSearchParams(search);
  return ["new", "import", "edge"].some((key) => params.get(key) === "1") ? <Navigate to={`/services${search}`} replace /> : <Home />;
}

function ServicesRoute() {
  const { search } = useLocation();
  return new URLSearchParams(search).get("tab") === "data" ? <Moved to="/data" /> : <ServicesPage />;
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
