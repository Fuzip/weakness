import { ArrowDown, ArrowUp, ChevronsUpDown, LayoutDashboard } from "lucide-react";
import { useMemo } from "react";
import { Link, useParams, useSearchParams } from "react-router-dom";
import { useApp } from "../api";
import { QueryState } from "../components/QueryState";
import { Badge, Card, CardContent, Input, Pagination, Select, Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "../components/ui";
import { dockerHubURL, filterVulns, statusLabel } from "../format";
import type { AppDetail } from "../types";

const PAGE_SIZE = 12;

export function AppPage() {
  const { host = "", app = "" } = useParams();
  const detail = useApp(host, app);
  return <QueryState query={detail}>{(data) => <AppContent data={data} />}</QueryState>;
}

function AppContent({ data }: { data: AppDetail }) {
  return (
    <>
      <div className="page-heading"><div><div className="crumbs"><Link to="/">Applications</Link><span>/</span>{data.host}</div><h1 className="detail-title"><LayoutDashboard size={24} /><span className={`status-bullet st-${data.status}`} />{data.name}<Badge variant={data.status === "bad" ? "danger" : data.status === "warn" ? "warning" : "success"}>{statusLabel(data.status)}</Badge></h1></div></div>
      <div className="detail-sections">
        <Card><CardContent><SectionTitle title="Components" count={data.components.length} /><Table><TableHeader><TableRow><TableHead>Product</TableHead><TableHead>Version</TableHead><TableHead>Lifecycle</TableHead><TableHead>Support</TableHead><TableHead>Status</TableHead><TableHead>Detected via</TableHead><TableHead>Containers</TableHead></TableRow></TableHeader><TableBody>{data.components.map((c) => { const lc = c.lifecycle; return <TableRow key={`${c.product}/${c.version}`}><TableCell><strong>{c.product}</strong></TableCell><TableCell><code>{c.version}</code></TableCell><TableCell>{lc ? <><div>Cycle {lc.cycle}</div><div className="muted small">Latest {lc.latest_in_cycle ?? lc.latest ?? "—"} {lc.patch_up_to_date ? <span className="ok">✓ up to date</span> : <span className="warn">needs update</span>}</div></> : "—"}</TableCell><TableCell>{c.support}{lc?.note && <div className="muted small">{lc.note}</div>}</TableCell><TableCell><Badge variant={c.status === "bad" ? "danger" : c.status === "warn" ? "warning" : "success"}>{statusLabel(c.status)}</Badge></TableCell><TableCell className="muted small"><code>{c.source}</code></TableCell><TableCell className="small">{c.containers.join(", ")}</TableCell></TableRow>; })}{!data.components.length && <TableRow><TableCell colSpan={7} className="muted">No component recognized.</TableCell></TableRow>}</TableBody></Table></CardContent></Card>
        <Card><CardContent><SectionTitle title="Containers" count={data.containers.length} /><Table><TableHeader><TableRow><TableHead>Name</TableHead><TableHead>Service</TableHead><TableHead>Image</TableHead><TableHead>State</TableHead></TableRow></TableHeader><TableBody>{data.containers.map((c) => { const hubURL = dockerHubURL(c.image); return <TableRow key={c.id}><TableCell>{c.name}</TableCell><TableCell className="muted">{c.service}</TableCell><TableCell>{hubURL ? <a href={hubURL} target="_blank" rel="noopener noreferrer"><code>{c.image}</code></a> : <code>{c.image}</code>}</TableCell><TableCell><Badge variant={c.state === "running" ? "success" : "secondary"}>{c.state}</Badge> <span className="muted small">{c.status}</span></TableCell></TableRow>; })}</TableBody></Table></CardContent></Card>
        <Card><CardContent><SectionTitle title="Vulnerabilities" count={data.summary.total} subtitle={`${data.summary.fixable} fixable`} />{data.vulns.length ? <Vulns data={data} /> : <p className="muted">No known vulnerabilities.</p>}</CardContent></Card>
      </div>
    </>
  );
}

function Vulns({ data }: { data: AppDetail }) {
  const [params, setParams] = useSearchParams();
  const query = params.get("q") ?? "";
  const severity = params.get("severity") ?? "";
  const source = params.get("source") ?? "";
  const fixableOnly = params.get("fixable") === "1";
  const sort = params.get("sort") ?? "severity";
  const direction = params.get("dir") === "asc" ? "asc" : "desc";
  const page = Math.max(1, Number(params.get("page") ?? "1") || 1);
  const rows = useMemo(() => filterVulns(data.vulns, { query, severity, fixableOnly, source }).sort((a, b) => { const left = sort === "package" ? a.package : a.severity; const right = sort === "package" ? b.package : b.severity; return left.localeCompare(right) * (direction === "asc" ? 1 : -1); }), [data.vulns, direction, fixableOnly, query, severity, sort, source]);
  const pageCount = Math.max(1, Math.ceil(rows.length / PAGE_SIZE));
  const visibleRows = rows.slice((page - 1) * PAGE_SIZE, page * PAGE_SIZE);
  const update = (key: string, value: string) => { const next = new URLSearchParams(params); if (value) next.set(key, value); else next.delete(key); if (key !== "page") next.delete("page"); setParams(next); };
  const toggleSort = (key: string) => { const next = new URLSearchParams(params); next.set("sort", key); next.set("dir", sort === key && direction === "desc" ? "asc" : "desc"); next.delete("page"); setParams(next); };
  return <><div className="toolbar"><Input type="search" placeholder="Filter: CVE, package…" value={query} onChange={(e) => update("q", e.target.value)} /><Select value={severity} onChange={(e) => update("severity", e.target.value)} aria-label="Filter severity"><option value="">All severities</option><option value="CRITICAL">Critical ({data.summary.critical})</option><option value="HIGH">High ({data.summary.high})</option><option value="MEDIUM">Medium ({data.summary.medium})</option></Select><Select value={source} onChange={(e) => update("source", e.target.value)} aria-label="Filter source"><option value="">All sources</option><option value="trivy">Trivy</option><option value="scout">Docker Scout</option><option value="osv">OSV</option></Select><label className="small"><input type="checkbox" checked={fixableOnly} onChange={(e) => update("fixable", e.target.checked ? "1" : "")} /> fixable only</label><span className="muted small toolbar-count">{rows.length} of {data.vulns.length}</span></div><Table><TableHeader><TableRow><TableHead>CVE</TableHead><TableHead>Severity</TableHead><TableHead><SortButton label="Package" active={sort === "package"} direction={direction} onClick={() => toggleSort("package")} /></TableHead><TableHead>Installed</TableHead><TableHead>Fixed in</TableHead><TableHead>Source</TableHead><TableHead>Description</TableHead></TableRow></TableHeader><TableBody>{visibleRows.map((v, i) => <TableRow key={`${v.id}/${v.package}/${v.target ?? ""}/${i}`}><TableCell>{v.url ? <a href={v.url} target="_blank" rel="noopener noreferrer">{v.id}</a> : v.id}</TableCell><TableCell><span className={`sev sev-${v.severity.toLowerCase()}`}>{v.severity}</span></TableCell><TableCell><code>{v.package}</code>{v.target && <div className="muted small">{v.target}</div>}</TableCell><TableCell><code>{v.installed}</code></TableCell><TableCell>{v.fixed ? <code>{v.fixed}</code> : <span className="muted">No fix</span>}</TableCell><TableCell className="muted small">{v.source}</TableCell><TableCell className="small">{v.title}</TableCell></TableRow>)}{!visibleRows.length && <TableRow><TableCell colSpan={7} className="muted">No vulnerabilities match these filters.</TableCell></TableRow>}</TableBody></Table><Pagination page={Math.min(page, pageCount)} pageCount={pageCount} onPageChange={(next) => update("page", String(next))} /></>;
}

function SectionTitle({ title, count, subtitle }: { title: string; count: number; subtitle?: string }) {
  return <div className="section-title"><h2>{title} <span className="muted">({count}{subtitle ? `, ${subtitle}` : ""})</span></h2></div>;
}

function SortButton({ label, active, direction, onClick }: { label: string; active: boolean; direction: "asc" | "desc"; onClick: () => void }) {
  const Icon = active ? (direction === "asc" ? ArrowUp : ArrowDown) : ChevronsUpDown;
  return <button className="sort-button" type="button" onClick={onClick}>{label} <Icon size={13} /></button>;
}
