import { useMutation, useQueryClient } from "@tanstack/react-query";
import { Activity, ChevronLeft, ChevronRight, LayoutDashboard, Menu, ScanLine, Server, X } from "lucide-react";
import { useEffect, useRef, useState } from "react";
import { Link, NavLink, Outlet } from "react-router-dom";
import { triggerScan, useOverview, useScanStatus } from "../api";
import logo from "../assets/logo.svg";
import { formatDateTime } from "../format";
import { useTheme } from "../theme";
import { Alert, Badge, Button, Separator, ThemeToggle, Tooltip } from "./ui";

export function Layout() {
  const qc = useQueryClient();
  const status = useScanStatus();
  const latest = useOverview();
  const { theme, toggle } = useTheme();
  const [mobileOpen, setMobileOpen] = useState(false);
  const [sidebarCollapsed, setSidebarCollapsed] = useState(false);
  const running = status.data?.running ?? false;
  const wasRunning = useRef(false);

  useEffect(() => {
    if (wasRunning.current && !running) void qc.invalidateQueries({ predicate: (q) => q.queryKey[0] !== "status" });
    wasRunning.current = running;
  }, [running, qc]);

  const scan = useMutation({
    mutationFn: triggerScan,
    onSuccess: (data) => qc.setQueryData(["status"], data),
  });
  const lastScan = latest.data?.scan;

  return (
    <div className={`app-shell ${sidebarCollapsed ? "sidebar-collapsed" : ""}`}>
      <aside className={`sidebar ${mobileOpen ? "sidebar-open" : ""}`}>
        <div className="sidebar-brand">
          <Link to="/" onClick={() => setMobileOpen(false)}><img className="brand-mark" src={logo} alt="" /> weakness</Link>
          <Button className="sidebar-collapse" variant="ghost" size="icon" aria-label={sidebarCollapsed ? "Expand sidebar" : "Collapse sidebar"} onClick={() => setSidebarCollapsed((collapsed) => !collapsed)}>
            {sidebarCollapsed ? <ChevronRight size={18} /> : <ChevronLeft size={18} />}
          </Button>
          <Button className="mobile-close" variant="ghost" size="icon" onClick={() => setMobileOpen(false)}><X size={18} /></Button>
        </div>
        <Separator />
        <nav className="sidebar-nav" aria-label="Main navigation">
          <NavLink to="/" end onClick={() => setMobileOpen(false)}><LayoutDashboard size={17} /> Overview</NavLink>
          <NavLink to="/scans" onClick={() => setMobileOpen(false)}><ScanLine size={17} /> Scan history</NavLink>
          <NavLink to="/hosts" onClick={() => setMobileOpen(false)}><Server size={17} /> Hosts</NavLink>
        </nav>
      </aside>
      {mobileOpen && <button className="sidebar-overlay" aria-label="Close navigation" onClick={() => setMobileOpen(false)} />}
      <div className="app-content">
        <header className="app-header">
          <Button className="mobile-menu" variant="ghost" size="icon" onClick={() => setMobileOpen(true)}><Menu size={20} /></Button>
          <div className="header-context"><Tooltip label="Monitoring active"><span className="monitoring-icon"><Activity size={16} /><span className="monitoring-dot" /></span></Tooltip><span>{lastScan ? `Last scan ${formatDateTime(lastScan.started_at)}` : "Security posture"}</span>{lastScan && lastScan.status !== "ok" && <Badge variant={lastScan.status === "failed" ? "danger" : "warning"}>{lastScan.status}</Badge>}</div>
          <div className="header-actions">
            <ThemeToggle theme={theme} onToggle={toggle} />
            <Button disabled={running || scan.isPending || !status.data?.hosts.length} onClick={() => scan.mutate()}>{running ? "Scanning…" : "Scan now"}</Button>
          </div>
        </header>
        {running && (
          <Alert variant="warning" className="global-alert">
            <div className="scan-progress-content">
              <span>Scan in progress{status.data?.progress ? `: ${status.data.progress}` : ""}</span>
              <div className="scan-progress-track" role="progressbar" aria-label="Scan progress" aria-valuetext="Scan in progress">
                <div className="scan-progress-bar" />
              </div>
            </div>
          </Alert>
        )}
        {scan.isError && <Alert variant="danger" className="global-alert">Could not start the scan: {scan.error.message}</Alert>}
        <main className="page-container"><Outlet /></main>
      </div>
    </div>
  );
}
