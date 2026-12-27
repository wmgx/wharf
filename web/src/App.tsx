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
  const { data: status, error: statusError, refresh } = usePoll<Status>("/api/status", 5000);
  const { pathname } = useLocation();
  useEffect(announceUpgrade, []);

  return (
    <StatusContext.Provider value={{ status, error: statusError, refresh }}>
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
          <Route path="/" element={<Home />} />
          <Route path="/services" element={<ServicesPage />} />
          <Route path="/services/:name" element={<ServiceDetail />} />
          <Route path="/edge/:name" element={<EdgeDetail />} />
          <Route path="/public-services/:name" element={<PublicServiceDetailPage />} />
          <Route path="/servers/:name/terminal" element={<HostTerminal />} />
          <Route path="/servers/:name" element={<Servers />} />
          <Route path="/servers" element={<Servers />} />
          <Route path="/gateways/:name" element={<GatewayDetailPage />} />
          <Route path="/domains" element={<Domains />} />
          <Route path="/domains/:host" element={<DomainDetailPage />} />
          <Route path="/tasks" element={<TasksPage />} />
          <Route path="/tasks/:name" element={<TaskDetail />} />
          <Route path="/inbox" element={<InboxPage />} />
          <Route path="/observe" element={<ObservePage />} />
          <Route path="/notes" element={<NotesPage />} />
          <Route path="/security" element={<SecurityPage />} />
          <Route path="/account" element={<AccountSecurityPage />} />
          <Route path="/system" element={<SystemPage />} />
          <Route path="/data" element={<DataPage />} />
          <Route path="/network" element={<NetworkPage />} />
          <Route path="*" element={<Navigate to="/" replace />} />
        </Routes>
      </Boundary>
      <ServiceNewDialogHost />
    </AppShell>
  );
}
