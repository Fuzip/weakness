// Mirrors the JSON produced by internal/api.

export type Status = "ok" | "warn" | "bad" | "unknown";

export interface ScanInfo {
  id: number;
  started_at: string;
  finished_at?: string;
  status: string; // running, ok, partial, failed
  error?: string;
}

export interface StatusResponse {
  running: boolean;
  progress: string;
  hosts: HostStatus[];
}

export interface HostStatus {
  name: string;
  docker_version?: string;
  accessible: boolean;
  error?: string;
}

export interface Stats {
  apps: number;
  hosts: number;
  host_errors: number;
  eol: number;
  outdated: number;
  critical_fixable: number;
  critical: number;
  high: number;
}

export interface HostInfo {
  name: string;
  docker_version?: string;
  error?: string;
}

export interface HostError {
  name: string;
  error: string;
}

export interface Lifecycle {
  known: boolean;
  source: string;
  cycle?: string;
  latest_in_cycle?: string;
  latest?: string;
  latest_cycle?: string;
  patch_up_to_date: boolean;
  major_up_to_date: boolean;
  eol: boolean;
  eol_date?: string;
  lts: boolean;
  product_has_lts: boolean;
  note?: string;
}

export interface Component {
  product: string;
  version: string;
  source: string;
  containers: string[];
  lifecycle?: Lifecycle;
  status: Status;
  support: string;
  tooltip: string;
}

export interface VulnSummary {
  critical: number;
  high: number;
  medium: number;
  low: number;
  unknown: number;
  fixable: number;
  total: number;
}

export interface Vuln {
  id: string;
  severity: string;
  package: string;
  installed: string;
  fixed?: string;
  title?: string;
  url?: string;
  source: string;
  target?: string;
}

export interface Container {
  id: string;
  name: string;
  service?: string;
  image: string;
  image_id: string;
  state: string;
  status: string;
}

export interface AppRow {
  name: string;
  host: string;
  status: Status;
  containers: number;
  components: Component[];
  summary: VulnSummary;
  search: string;
}

export interface Overview {
  scan: ScanInfo | null;
  latest: boolean;
  stats: Stats;
  hosts: HostInfo[];
  host_errors: HostError[];
  warnings: string[];
  apps: AppRow[];
}

export interface AppDetail {
  scan: ScanInfo;
  name: string;
  host: string;
  status: Status;
  containers: Container[];
  components: Component[];
  vulns: Vuln[];
  summary: VulnSummary;
}
