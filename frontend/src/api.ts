import { useQuery } from "@tanstack/react-query";
import type { AppDetail, Overview, ScanInfo, StatusResponse } from "./types";

export class ApiError extends Error {
  readonly status: number;

  constructor(status: number, message: string) {
    super(message);
    this.status = status;
  }
}

async function request<T>(url: string, init?: RequestInit): Promise<T> {
  const res = await fetch(url, init);
  if (!res.ok) {
    let message = res.statusText;
    try {
      const body = (await res.json()) as { error?: string };
      if (body.error) message = body.error;
    } catch {
      // not JSON, keep the status text
    }
    throw new ApiError(res.status, message);
  }
  return (await res.json()) as T;
}

export const fetchStatus = () => request<StatusResponse>("/api/status");

export const triggerScan = () => request<StatusResponse>("/api/scan", { method: "POST" });

export const fetchOverview = (id?: string) => request<Overview>(`/api/scans/${id ? encodeURIComponent(id) : "latest"}`);

export const fetchScans = () => request<ScanInfo[]>("/api/scans");

export type Host = { id: number; name: string; endpoint: string; has_tls: boolean };
export type HostInput = { name: string; endpoint: string; ca_pem: string; cert_pem: string; key_pem: string };
export const fetchHosts = () => request<Host[]>("/api/hosts");
export const saveHost = (host: HostInput, id?: number) => request<Host>(id ? `/api/hosts/${id}` : "/api/hosts", {
  method: id ? "PUT" : "POST",
  headers: { "Content-Type": "application/json", "X-Requested-With": "weakness" },
  body: JSON.stringify(host),
});
export const deleteHost = (id: number) => request<{ deleted: boolean }>(`/api/hosts/${id}`, {
  method: "DELETE", headers: { "X-Requested-With": "weakness" },
});

export const fetchApp = (host: string, app: string) =>
  request<AppDetail>(`/api/apps/${encodeURIComponent(host)}/${encodeURIComponent(app)}`);

export function appPath(host: string, name: string): string {
  return `/apps/${encodeURIComponent(host)}/${encodeURIComponent(name)}`;
}

// Polls faster while a scan is running, and keeps watching for scans started by the scheduler.
export function useScanStatus() {
  return useQuery({
    queryKey: ["status"],
    queryFn: fetchStatus,
    refetchInterval: (q) => (q.state.data?.running ? 2000 : 15000),
  });
}

export function useOverview(id?: string) {
  return useQuery({ queryKey: ["overview", id ?? "latest"], queryFn: () => fetchOverview(id) });
}

export function useScans() {
  return useQuery({ queryKey: ["scans"], queryFn: fetchScans });
}

export function useApp(host: string, app: string) {
  return useQuery({ queryKey: ["app", host, app], queryFn: () => fetchApp(host, app) });
}
