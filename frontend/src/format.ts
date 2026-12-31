import type { AppRow, Status, Vuln } from "./types";

const pad = (n: number) => String(n).padStart(2, "0");

export function formatDateTime(iso?: string): string {
  if (!iso) return "-";
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return "-";
  return `${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())} ${pad(d.getHours())}:${pad(d.getMinutes())}`;
}

// Formats like Go's time.Duration rounded to the second: "45s", "1m23s", "1h2m3s".
export function formatDuration(startIso: string, endIso?: string): string {
  if (!endIso) return "-";
  const ms = new Date(endIso).getTime() - new Date(startIso).getTime();
  if (Number.isNaN(ms)) return "-";
  const total = Math.max(0, Math.round(ms / 1000));
  const h = Math.floor(total / 3600);
  const m = Math.floor((total % 3600) / 60);
  const s = total % 60;
  if (h > 0) return `${h}h${m}m${s}s`;
  if (m > 0) return `${m}m${s}s`;
  return `${s}s`;
}

export function statusLabel(s: Status): string {
  switch (s) {
    case "ok":
      return "OK";
    case "warn":
      return "Watch";
    case "bad":
      return "Critical";
    default:
      return "Unknown";
  }
}

export function scanStatusClass(status: string): string {
  switch (status) {
    case "ok":
      return "st-ok";
    case "failed":
      return "st-bad";
    case "running":
      return "st-unknown";
    default:
      return "st-warn";
  }
}

export function filterApps(apps: AppRow[], query: string, status: Status | ""): AppRow[] {
  const terms = query.toLowerCase().split(/\s+/).filter(Boolean);
  return apps.filter((a) => (!status || a.status === status) && terms.every((t) => a.search.includes(t)));
}

export interface VulnFilter {
  query: string;
  severity: string;
  fixableOnly: boolean;
  source?: string;
}

export function filterVulns(vulns: Vuln[], f: VulnFilter): Vuln[] {
  const q = f.query.trim().toLowerCase();
  return vulns.filter((v) => {
    if (f.source && v.source !== f.source) return false;
    if (f.severity && v.severity !== f.severity) return false;
    if (f.fixableOnly && !v.fixed) return false;
    if (!q) return true;
    return `${v.id} ${v.package} ${v.title ?? ""} ${v.target ?? ""}`.toLowerCase().includes(q);
  });
}

export function dockerHubURL(image: string): string | null {
  let ref = image.trim();
  if (!ref) return null;

  ref = ref.split("@", 1)[0];
  const parts = ref.split("/");
  const registry = parts.length > 1 ? parts[0] : "";
  if (registry && (registry.includes(".") || registry.includes(":")) &&
      registry !== "docker.io" && registry !== "index.docker.io" && registry !== "registry-1.docker.io") {
    return null;
  }
  if (registry === "docker.io" || registry === "index.docker.io" || registry === "registry-1.docker.io") {
    parts.shift();
  }

  if (parts[0] === "library") parts.shift();
  const repository = parts.join("/").split(":", 1)[0];
  if (!repository) return null;
  if (parts.length === 1) return `https://hub.docker.com/_/${repository}`;
  return `https://hub.docker.com/r/${repository}`;
}
