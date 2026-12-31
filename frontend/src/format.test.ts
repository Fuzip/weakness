import { describe, expect, it } from "vitest";
import { dockerHubURL, filterApps, filterVulns, formatDuration, statusLabel } from "./format";
import type { AppRow, Vuln } from "./types";

const summary = { critical: 0, high: 0, medium: 0, low: 0, unknown: 0, fixable: 0, total: 0 };

function app(name: string, status: AppRow["status"], search: string): AppRow {
  return { name, host: "srv", status, containers: 1, components: [], summary, search };
}

describe("formatDuration", () => {
  it("matches Go's rounded duration", () => {
    expect(formatDuration("2026-01-01T00:00:00Z", "2026-01-01T00:00:45Z")).toBe("45s");
    expect(formatDuration("2026-01-01T00:00:00Z", "2026-01-01T00:01:23Z")).toBe("1m23s");
    expect(formatDuration("2026-01-01T00:00:00Z", "2026-01-01T01:02:03Z")).toBe("1h2m3s");
  });
  it("returns a dash while the scan is running", () => {
    expect(formatDuration("2026-01-01T00:00:00Z")).toBe("-");
  });
});

describe("statusLabel", () => {
  it("labels statuses", () => {
    expect(statusLabel("ok")).toBe("OK");
    expect(statusLabel("warn")).toBe("Watch");
    expect(statusLabel("bad")).toBe("Critical");
    expect(statusLabel("unknown")).toBe("Unknown");
  });
});

describe("filterApps", () => {
  const apps = [app("shop", "bad", "shop srv php 8.1.0"), app("blog", "ok", "blog srv postgresql 16.1")];
  it("requires every term to match", () => {
    expect(filterApps(apps, "php 8.1", "").map((a) => a.name)).toEqual(["shop"]);
    expect(filterApps(apps, "php postgresql", "")).toEqual([]);
  });
  it("filters by status", () => {
    expect(filterApps(apps, "", "ok").map((a) => a.name)).toEqual(["blog"]);
  });
});

describe("filterVulns", () => {
  const vulns: Vuln[] = [
    { id: "CVE-1", severity: "CRITICAL", package: "openssl", installed: "1", fixed: "2", source: "trivy" },
    { id: "CVE-2", severity: "HIGH", package: "curl", installed: "1", source: "osv", title: "heap overflow" },
  ];
  it("filters by severity, fix and text", () => {
    expect(filterVulns(vulns, { query: "", severity: "HIGH", fixableOnly: false }).map((v) => v.id)).toEqual(["CVE-2"]);
    expect(filterVulns(vulns, { query: "", severity: "", fixableOnly: true }).map((v) => v.id)).toEqual(["CVE-1"]);
    expect(filterVulns(vulns, { query: "heap", severity: "", fixableOnly: false }).map((v) => v.id)).toEqual(["CVE-2"]);
  });

  describe("dockerHubURL", () => {
    it("links official and user images", () => {
      expect(dockerHubURL("nginx:1.27-alpine")).toBe("https://hub.docker.com/_/nginx");
      expect(dockerHubURL("acme/weakness:latest")).toBe("https://hub.docker.com/r/acme/weakness");
      expect(dockerHubURL("docker.io/library/nginx@sha256:abc")).toBe("https://hub.docker.com/_/nginx");
    });

    it("does not link external registries", () => {
      expect(dockerHubURL("ghcr.io/acme/weakness:latest")).toBeNull();
    });
  });

  it("filters by vulnerability source", () => {
    expect(filterVulns(vulns, { query: "", severity: "", fixableOnly: false, source: "trivy" }).map((v) => v.id)).toEqual([
      "CVE-1",
    ]);
  });
});
