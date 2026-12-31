import { ArrowDown, ArrowUp, ChevronsUpDown, ScanLine } from "lucide-react";
import { useMemo } from "react";
import { Link, useSearchParams } from "react-router-dom";
import { useScans } from "../api";
import { QueryState } from "../components/QueryState";
import { Badge, Card, CardContent, Input, Pagination, Select, Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "../components/ui";
import { formatDateTime, formatDuration, scanStatusClass } from "../format";
import type { ScanInfo } from "../types";

const PAGE_SIZE = 10;

export function ScansPage() {
  const scans = useScans();
  return <QueryState query={scans}>{(list) => <ScansContent list={list} />}</QueryState>;
}

function ScansContent({ list }: { list: ScanInfo[] }) {
  const [params, setParams] = useSearchParams();
  const query = params.get("q") ?? "";
  const sort = params.get("sort") ?? "started_at";
  const direction = params.get("dir") === "asc" ? "asc" : "desc";
  const page = Math.max(1, Number(params.get("page") ?? "1") || 1);
  const rows = useMemo(() => {
    const filtered = list.filter((scan) => `${scan.id} ${scan.status} ${scan.error ?? ""}`.toLowerCase().includes(query.toLowerCase()));
    return filtered.sort((a, b) => {
      const left = sort === "status" ? a.status : a.started_at;
      const right = sort === "status" ? b.status : b.started_at;
      return String(left).localeCompare(String(right)) * (direction === "asc" ? 1 : -1);
    });
  }, [direction, list, query, sort]);
  const pageCount = Math.max(1, Math.ceil(rows.length / PAGE_SIZE));
  const visibleRows = rows.slice((page - 1) * PAGE_SIZE, page * PAGE_SIZE);
  const update = (key: string, value: string) => {
    const next = new URLSearchParams(params);
    if (value) next.set(key, value); else next.delete(key);
    if (key !== "page") next.delete("page");
    setParams(next);
  };
  const toggleSort = (key: string) => {
    const next = new URLSearchParams(params);
    next.set("sort", key);
    next.set("dir", sort === key && direction === "desc" ? "asc" : "desc");
    next.delete("page");
    setParams(next);
  };

  return (
    <>
      <div className="page-heading"><div><h1 className="page-title"><ScanLine size={24} />Scan history</h1><p>Review inventory runs and inspect scan errors.</p></div><Badge variant="secondary">{list.length} scans</Badge></div>
      <Card className="content-card"><CardContent>
        <div className="toolbar"><Input type="search" placeholder="Search scan ID, status or error…" value={query} onChange={(e) => update("q", e.target.value)} /><Select value={sort} onChange={(e) => update("sort", e.target.value)} aria-label="Sort scans"><option value="started_at">Sort by date</option><option value="status">Sort by status</option></Select><span className="muted small toolbar-count">{rows.length} results</span></div>
        <Table><TableHeader><TableRow><TableHead>#</TableHead><TableHead><SortButton label="Started" active={sort === "started_at"} direction={direction} onClick={() => toggleSort("started_at")} /></TableHead><TableHead>Duration</TableHead><TableHead><SortButton label="Status" active={sort === "status"} direction={direction} onClick={() => toggleSort("status")} /></TableHead><TableHead>Errors</TableHead></TableRow></TableHeader><TableBody>
          {visibleRows.map((s) => <TableRow key={s.id}><TableCell><Link to={`/scans/${s.id}`}><strong>#{s.id}</strong></Link></TableCell><TableCell>{formatDateTime(s.started_at)}</TableCell><TableCell>{formatDuration(s.started_at, s.finished_at)}</TableCell><TableCell><Badge variant={scanStatusClass(s.status) === "st-ok" ? "success" : scanStatusClass(s.status) === "st-bad" ? "danger" : "warning"}>{s.status}</Badge></TableCell><TableCell className="small">{s.error && <details><summary>Show error</summary><pre>{s.error}</pre></details>}</TableCell></TableRow>)}
          {!visibleRows.length && <TableRow><TableCell colSpan={5} className="muted">No scans match these filters.</TableCell></TableRow>}
        </TableBody></Table>
        <Pagination page={Math.min(page, pageCount)} pageCount={pageCount} onPageChange={(next) => update("page", String(next))} />
      </CardContent></Card>
    </>
  );
}

function SortButton({ label, active, direction, onClick }: { label: string; active: boolean; direction: "asc" | "desc"; onClick: () => void }) {
  const Icon = active ? (direction === "asc" ? ArrowUp : ArrowDown) : ChevronsUpDown;
  return <button className="sort-button" type="button" onClick={onClick}>{label} <Icon size={13} /></button>;
}
