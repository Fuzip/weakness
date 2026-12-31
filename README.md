<p align="center">
  <img src="frontend/src/assets/logo.svg" alt="Weakness logo" width="112" />
</p>

<h1 align="center">Weakness</h1>

Inventory of the Docker applications running on all your servers, with, for each component:

- the **version** that is running;
- whether it is **up to date** (latest patch of its cycle, latest major version);
- its **support** status: LTS, supported until DD/MM/YYYY, or EOL;
- its known **CVEs**, with the version that fixes them.

## Quick start

### Docker

```bash
docker build -t weakness .
docker run --rm \
  --name weakness \
  -p 127.0.0.1:8080:8080 \
  -e WEAKNESS_PASSWORD \
  -v weakness-data:/data \
  weakness
```

Set the `WEAKNESS_PASSWORD` environment variable before starting the container. Dashboard: <http://127.0.0.1:8080> (username `admin`). Open **Hosts** to add a Docker endpoint and its TLS files, then select **Scan now**. Later scans run every night (`WEAKNESS_SCHEDULE`) or from the button.

The container uses `/data` for the SQLite database and caches. Pass environment
variables such as `GITHUB_TOKEN` or `WEAKNESS_PASSWORD` with `-e`. Host management
is disabled unless authentication is configured.

### Local binary

```bash
make build
WEAKNESS_DATA_DIR=./data ./bin/weakness serve
```

Set `WEAKNESS_PASSWORD` before starting the binary to enable host management. The
default data directory is `/data`; set `WEAKNESS_DATA_DIR` to a writable path
for local use. The Trivy cache follows this directory unless overridden.

### Environment variables

| Variable | Default | Description |
|---|---|---|
| `WEAKNESS_LISTEN` | `:8080` | HTTP listen address |
| `WEAKNESS_DATA_DIR` | `/data` | Database and cache directory |
| `WEAKNESS_SCHEDULE` | `0 3 * * *` | Cron schedule |
| `WEAKNESS_KEEP_SCANS` | `30` | Number of scans to retain |
| `GITHUB_TOKEN` | empty | Optional GitHub API token |
| `WEAKNESS_USERNAME` | `admin` | Dashboard username |
| `WEAKNESS_PASSWORD` | empty | Dashboard password |
| `WEAKNESS_ALLOW_UNPROTECTED_HOST_MANAGEMENT` | `false` | Allow host management without built-in authentication |
| `WEAKNESS_TRIVY_ENABLED` | `true` | Enable Trivy |
| `WEAKNESS_TRIVY_BINARY` | `trivy` | Trivy executable |
| `WEAKNESS_TRIVY_CACHE_DIR` | `<WEAKNESS_DATA_DIR>/trivy-cache` | Trivy cache |
| `WEAKNESS_TRIVY_CONCURRENCY` | `2` | Number of parallel image analyses |
| `WEAKNESS_TRIVY_TIMEOUT` | `15m` | Timeout per Trivy operation |
| `WEAKNESS_TRIVY_SEVERITIES` | `CRITICAL,HIGH,MEDIUM,LOW,UNKNOWN` | Comma-separated severities; empty means all |
| `WEAKNESS_TRIVY_IGNORE_UNFIXED` | `false` | Exclude vulnerabilities without a fix |
| `WEAKNESS_SCOUT_ENABLED` | `false` | Enable Docker Scout |
| `WEAKNESS_SCOUT_BINARY` | `docker` | Docker executable |
| `WEAKNESS_SCOUT_TIMEOUT` | `15m` | Timeout per Scout operation |
| `WEAKNESS_HOSTS` | empty | JSON array of hosts for one-time import; see below |

Booleans accept `true` or `false`. Durations use Go syntax, such as `30s` or
`15m`. Invalid values stop startup with an error.

**Upgrading:** YAML files are no longer read; `-config` and `WEAKNESS_CONFIG`
are no longer supported. Transfer customized settings to the variables above
and keep the existing data directory or Docker volume. Hosts already imported
into SQLite are retained.

Useful commands:

| Command | Effect |
|---|---|
| `weakness check-hosts` | tests the TLS connection and lists the containers of each host |
| `weakness scan` | runs a full scan and stores it |
| `weakness serve` | dashboard and scheduled scan |

## How it works

```
Docker hosts (TLS) ──► inventory ──► version detection ──► lifecycle ──► CVEs ──► SQLite ──► dashboard
```

| Step | Source |
|---|---|
| Containers, images | Read-only Docker API: `/containers/json`, `/images/{id}/json` |
| Grouping into applications | `weakness.app` label, otherwise `com.docker.compose.project`, otherwise the container name |
| Versions | image metadata, environment variables, OCI labels, tags, and the Trivy SBOM |
| Up to date, LTS, EOL | [endoflife.date](https://endoflife.date) and project release information where available |
| CVEs of operating-system packages and application dependencies | [Trivy](https://trivy.dev): one SBOM per image (exported through the Docker API), then re-scanned every night |
| Additional image analysis | [Docker Scout](https://docs.docker.com/scout/): optional SARIF analysis of the image on the Docker host |
| CVEs matched by package ecosystems | [OSV](https://osv.dev) |

SBOMs are cached by image ID in `data/sboms/`, so later scans do not download the images again. Responses from endoflife.date, OSV and GitHub are kept for 24 h in `data/http-cache/`.

Trivy results can be filtered using environment variables:

```bash
export WEAKNESS_TRIVY_SEVERITIES=CRITICAL,HIGH
export WEAKNESS_TRIVY_IGNORE_UNFIXED=true
```

`WEAKNESS_TRIVY_SEVERITIES` accepts `UNKNOWN`, `LOW`, `MEDIUM`, `HIGH` and `CRITICAL`. An empty value reports all severities. `WEAKNESS_TRIVY_IGNORE_UNFIXED=true` excludes CVEs for which Trivy does not provide a fixed version.

Docker Scout is optional and requires the Docker Scout CLI plugin. Enable it with:

```bash
export WEAKNESS_SCOUT_ENABLED=true
```

**Colors:**
- **red**: EOL component, or critical CVE with an available fix;
- **orange**: missing patch, end of support in less than 6 months, or high CVE with an available fix;
- **green**: up to date and supported.

CVEs without a fix are listed but do not change the color, since nothing can be done about them.

When a component does not publish an LTS designation, the dashboard shows its support
end date instead.

## Docker compose labels

```yaml
labels:
  weakness.app: MyApp         # forces the application name
  weakness.ignore: "true"     # excludes the container
```

## TLS certificates

For each TCP Docker endpoint, upload `ca.pem`, `cert.pem` and `key.pem` on the **Hosts** page. To replace a certificate, upload all three files together. For a local Unix socket, no TLS files are needed; the application must have permission to access the socket.

For a one-time import into a new database, set `WEAKNESS_HOSTS` to a JSON array:

```bash
export WEAKNESS_HOSTS='[{"name":"server","endpoint":"tcp://server:2376","tls_dir":"/certs/client"}]'
```

Each `tls_dir` must contain `ca.pem`, `cert.pem` and `key.pem` and be accessible
at import time. The import is recorded even if the host list is empty; changing
`WEAKNESS_HOSTS` afterward does not modify existing hosts. Manage them in the
interface instead. When upgrading an existing deployment, keep its data volume.
For YAML hosts not yet imported into SQLite, translate them to `WEAKNESS_HOSTS`
before the first startup and retain certificate mounts for the import.

If your daemons already use TLS, reuse your client certificate. Otherwise:

```bash
./scripts/gen-certs.sh ca
./scripts/gen-certs.sh server srv-prod-01.example.lan 10.0.0.11   # prints the daemon.json config
./scripts/gen-certs.sh client                                     # → certs/client
```

**Security.** A Docker client certificate gives root access to the host. Host management can also configure a local Docker socket. To limit the risk:
- weakness only calls read endpoints. The image export used by Trivy is one of them: it is `GET /images/get`.
- Restrict dashboard access with `auth` or an authenticated reverse proxy, and use HTTPS when accessing it over a network.
- If an authenticated reverse proxy is the sole entry point, set `WEAKNESS_ALLOW_UNPROTECTED_HOST_MANAGEMENT=true`. This setting does not authenticate requests itself: firewall direct access to the application.
- The SQLite database contains TLS private keys **without encryption**. The application sets the database and SQLite sidecar files to owner-only permissions; restrict access to `/data` and encrypt the underlying storage and backups. Deleted or replaced keys may remain in backups or SQLite WAL files; rotate credentials when necessary.
- Temporary owner-only certificate files are created for connectivity checks and scans and removed afterward; an abrupt termination can leave them in the system temporary directory.
- Open port 2376 only to the IP of the weakness server.

## Development

The project is a Go backend (`internal/`, JSON API in `internal/api`) and a React + TypeScript frontend built with Vite (`frontend/`). The frontend is compiled into `web/dist`, which `web/web.go` embeds in the binary, so the result is still a single executable. Node 20.19+ (or 22.12+) is only needed to build.

```
weakness.go          entry point (serve, scan, check-hosts)
internal/api/        JSON API under /api/ (stats, scans, app details, scan trigger)
web/                 embeds web/dist, serves the SPA, auth and security headers
frontend/            Vite + React + TypeScript sources
```

```bash
make test           # go vet + Go tests (real fixtures in internal/*/testdata), then frontend type-check + Vitest
make build          # builds the frontend into web/dist, then bin/weakness
make frontend       # frontend only (npm ci && npm run build)
make clean-data     # empties data/ (database, SBOMs, HTTP and Trivy caches)
make testenv-up     # two local TLS Docker daemons (dind) with deliberately outdated apps
# Run the command printed by testenv-up to start the server.
```

Frontend development, with hot reload:

```bash
WEAKNESS_DATA_DIR=./data ./bin/weakness serve  # terminal 1: API on :8080
make frontend-dev       # terminal 2: Vite on :5173, /api proxied to :8080
```

A plain `go build` or `go test` works without Node: `web/dist` only has to exist. Until the frontend is built, pages answer 503 and the API keeps working.

### CI and releases

GitHub Actions runs Go tests and `go vet` with Go 1.27, frontend
type-checking and tests with Node 26, and a Docker build on pushes and pull
requests. Configure branch protection on GitHub if these checks should be
required before merging.

Publishing a GitHub release with a tag such as `v1.2.3` builds archives for
Linux and macOS (amd64 and arm64), attaches them and `checksums.txt` to the
release, and publishes a multi-platform image to
`docker.io/<dockerhub-username>/weakness:1.2.3`. Stable releases also update `latest`;
prereleases do not. Tags must use `vMAJOR.MINOR.PATCH`, optionally followed
by a prerelease suffix such as `-rc.1`. Publish releases only from commits
whose CI checks have passed: the release workflow does not enforce this.
Set the repository secrets `DOCKERHUB_USERNAME` and `DOCKERHUB_TOKEN` to a
Docker Hub username and an access token with repository write permission.
The workflow uses `GITHUB_TOKEN` to attach the release archives.

For local development and scans run outside Docker, Trivy must be installed locally and available in the `PATH`. See the [official installation documentation](https://trivy.dev/docs/latest/getting-started/installation/). On macOS, install it with:

```bash
brew install trivy
```

The Docker image embeds Trivy, with the version pinned in the `Dockerfile`. The local test environment checks that Trivy is installed before starting.

To add a supported component, edit one of these tables in `internal/detect/`:
- `envProducts` (image env variable);
- `repoProducts` (image name);
- `purlProducts` (package seen in the SBOM).

The component name must match the corresponding [endoflife.date](https://endoflife.date)
slug when lifecycle information is available.

## Known limitations

- Application code mounted as a volume, rather than copied into the image, is not seen by Trivy. Its dependencies are therefore not analyzed.
- A version inferred from a tag does not always allow checking the patch level. This is shown in the dashboard, and the corresponding vulnerability lookup is skipped.
