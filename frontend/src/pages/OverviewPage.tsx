import { LayoutDashboard } from "lucide-react";
import { useMemo } from "react";
import { Link, useParams, useSearchParams } from "react-router-dom";
import { appPath, useOverview, useScanStatus } from "../api";
import { QueryState } from "../components/QueryState";
import { Alert, Badge, Card, CardContent, Input, Select, Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "../components/ui";
import { filterApps } from "../format";
import type { Overview, Status } from "../types";

const STATUS_OPTIONS: { value: Status | ""; label: string }[] = [
  { value: "", label: "All statuses" }, { value: "bad", label: "Critical" }, { value: "warn", label: "Watch" }, { value: "ok", label: "OK" },
];

export function OverviewPage() {
  const { id } = useParams();
  const overview = useOverview(id);
  return <QueryState query={overview}>{(data) => <OverviewContent data={data} />}</QueryState>;
}

function OverviewContent({ data }: { data: Overview }) {
  const liveStatus = useScanStatus();
  const running = liveStatus.data?.running ?? false;
  const [params, setParams] = useSearchParams();
  const query = params.get("q") ?? "";
  const status = (params.get("status") ?? "") as Status | "";
  const rows = useMemo(() => filterApps(data.apps, query, status).sort((a, b) => a.name.localeCompare(b.name)), [data.apps, query, status]);
  const groups = useMemo(() => {
    const grouped = new Map<string, typeof rows>();
    for (const app of rows) {
      const apps = grouped.get(app.host) ?? [];
      apps.push(app);
      grouped.set(app.host, apps);
    }
    if (!query && !status) {
      for (const host of data.hosts) {
        if (!grouped.has(host.name)) grouped.set(host.name, []);
      }
    }
    return [...grouped.entries()].sort(([left], [right]) => left.localeCompare(right));
  }, [data.hosts, query, rows, status]);
  const hostInfo = useMemo(() => new Map(data.hosts.map((host) => [host.name, host])), [data.hosts]);
  const liveHostStatus = useMemo(() => new Map((liveStatus.data?.hosts ?? []).map((host) => [host.name, host])), [liveStatus.data?.hosts]);
  const { stats } = data;
  const update = (key: string, value: string) => {
    const next = new URLSearchParams(params);
    if (value) next.set(key, value); else next.delete(key);
    setParams(next);
  };

  if (!data.scan || stats.hosts === 0) {
    return <section className="empty"><h1 className="page-title"><LayoutDashboard size={24} />No scan yet</h1><p className="muted">{running ? "The first scan is running." : <>Add a host on the <Link to="/hosts">Hosts</Link> page, then click "Scan now".</>}</p></section>;
  }

  return (
    <>
      <div className="page-heading">
        <div><h1 className="page-title"><LayoutDashboard size={24} />Overview</h1><p>Monitor application health, lifecycle and vulnerabilities across your hosts.</p></div>
        {!data.latest && <Badge variant="warning">Viewing scan #{data.scan.id}</Badge>}
      </div>
      {!data.latest && <Alert variant="warning" className="banner-inline">You are viewing an old scan (#{data.scan.id}). <Link to="/">Back to the latest</Link></Alert>}
      <div className="kpi-grid">
        <Kpi label="Applications" value={stats.apps} note={`across ${stats.hosts} host(s)`} />
        <Kpi label="End-of-life components" value={stats.eol} tone={stats.eol ? "danger" : undefined} note="Need immediate review" />
        <Kpi label="Missing patches" value={stats.outdated} tone={stats.outdated ? "warning" : undefined} note="Components behind latest" />
        <Kpi label="Fixable critical CVEs" value={stats.critical_fixable} tone={stats.critical_fixable ? "danger" : undefined} note={`${stats.critical} critical · ${stats.high} high total`} />
      </div>
      {data.host_errors.map((h) => <Alert key={h.name} variant="danger" className="banner-inline"><strong>{h.name}</strong>: {h.error}</Alert>)}
      {data.warnings.length > 0 && <Alert className="banner-inline"><details><summary>{data.warnings.length} warning(s) during the scan</summary><ul>{data.warnings.map((w, i) => <li key={i}><code>{w}</code></li>)}</ul></details></Alert>}
      <Card className="content-card">
        <div className="ui-card-header"><CardHeaderContent title="Application inventory" description="Filter by name, host or detected technology." /></div>
        <CardContent>
          <div className="toolbar">
            <Input type="search" placeholder="Filter: name, host, php 8.1…" value={query} onChange={(e) => update("q", e.target.value)} autoFocus />
            <Select value={status} onChange={(e) => update("status", e.target.value)} aria-label="Filter by status">{STATUS_OPTIONS.map((o) => <option key={o.value} value={o.value}>{o.label}</option>)}</Select>
            <span className="muted small toolbar-count">{rows.length} of {data.apps.length} applications</span>
          </div>
          {groups.length > 0 ? <div className="host-groups">{groups.map(([host, apps]) => { const info = hostInfo.get(host); const live = liveHostStatus.get(host); const accessible = live ? live.accessible : Boolean(info && !info.error); return <details className="host-group" key={host}>
            <summary className="host-group-summary"><span className="host-summary-main"><span className={`host-status-dot ${accessible ? "host-status-ok" : "host-status-error"} `} aria-label={accessible ? "Host accessible" : "Host inaccessible"} /><span><strong>{host}</strong>{info?.docker_version && <span className="host-docker-version">Docker {info.docker_version}</span>}</span></span><Badge variant="secondary">{apps.length} application{apps.length === 1 ? "" : "s"}</Badge></summary>
            <div className="host-group-content">{apps.length > 0 ? <Table>
              <TableHeader><TableRow><TableHead>Status</TableHead><TableHead>Application</TableHead><TableHead>Components</TableHead><TableHead className="num cve-header">CVEs</TableHead></TableRow></TableHeader>
              <TableBody>{apps.map((a) => <TableRow key={`${a.host}/${a.name}`}><TableCell className="status-cell"><span className={`status-bullet st-${a.status}`} aria-label={`Status: ${a.status}`} /></TableCell><TableCell><Link to={appPath(a.host, a.name)}><strong>{a.name}</strong></Link><div className="muted small">{a.containers} container(s)</div></TableCell><TableCell><div className="component-list">{a.components.length ? a.components.map((c) => <span key={`${c.product}/${c.version}`} className={`component-badge st-${c.status}`}>{c.product} <strong>{c.version}</strong>{c.lifecycle?.lts && " LTS"}{c.lifecycle?.eol && " EOL"}</span>) : <span className="muted">No version detected</span>}</div></TableCell><TableCell className="num">{a.summary.total ? <div className="severity-list"><span className="sev sev-critical">{a.summary.critical}</span><span className="sev sev-high">{a.summary.high}</span><span className="sev sev-medium">{a.summary.medium}</span><span className="sev sev-low">{a.summary.low}</span></div> : <span className="muted">0</span>}</TableCell></TableRow>)}</TableBody>
            </Table> : <div className="empty-table-state muted">{accessible ? "No applications found for this host." : "Host is inaccessible."}</div>}</div>
          </details>; })}</div> : <div className="empty-table-state muted">No applications match these filters.</div>}
        </CardContent>
      </Card>
    </>
  );
}

function Kpi({ label, value, note, tone }: { label: string; value: number; note: string; tone?: "danger" | "warning" }) {
  return <Card className={`kpi ${tone ? `kpi-${tone}` : ""}`}><CardContent><span className="kpi-label">{label}</span><span className="kpi-value">{value}</span><span className="kpi-note">{note}</span></CardContent></Card>;
}

function CardHeaderContent({ title, description }: { title: string; description: string }) {
  return <><h2 className="ui-card-title">{title}</h2><p className="ui-card-description">{description}</p></>;
}
