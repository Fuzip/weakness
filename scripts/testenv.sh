#!/usr/bin/env bash
# Local test environment: two Docker-in-Docker daemons exposed with mutual TLS
# on localhost:23760 and localhost:23761, running deliberately outdated apps.
#
#   ./scripts/testenv.sh up     # prints the command to run weakness
#   ./scripts/testenv.sh down
set -euo pipefail
cd "$(dirname "$0")/testenv"

NAME_A=weakness-dind
NAME_B=weakness-dind-2
CERTS_A="$PWD/certs/dind-tls-a"
CERTS_B="$PWD/certs/dind-tls-b"

start_dind() {
  local name=$1
  local certs=$2
  local port=$3

  mkdir -p "$certs"

  if docker inspect "$name" >/dev/null 2>&1 &&
    [[ "$(docker inspect -f '{{range .Mounts}}{{if eq .Destination "/certs"}}{{.Source}}{{end}}{{end}}' "$name")" != "$certs" ]]; then
    docker rm -f "$name" >/dev/null
  fi

  if ! docker inspect "$name" >/dev/null 2>&1; then
    docker run -d --name "$name" --privileged -e DOCKER_TLS_CERTDIR=/certs \
      -v "$certs:/certs" -p "127.0.0.1:$port:2376" docker:29-dind >/dev/null
  elif [[ "$(docker inspect -f '{{.State.Running}}' "$name")" != "true" ]]; then
    docker start "$name" >/dev/null
  fi

  echo "waiting for the TLS daemon on localhost:$port..."
  for _ in $(seq 1 30); do
    if [[ -r "$certs/client/key.pem" ]] && DOCKER_HOST="tcp://localhost:$port" \
      DOCKER_TLS_VERIFY=1 DOCKER_CERT_PATH="$certs/client" docker version >/dev/null 2>&1; then
      return
    fi
    sleep 1
  done

  echo "Docker daemon $name did not become ready." >&2
  exit 1
}

start_compose_group() {
  local port=$1
  local certs=$2
  shift 2

  export DOCKER_HOST="tcp://localhost:$port" DOCKER_TLS_VERIFY=1 DOCKER_CERT_PATH="$certs/client"
  for compose_file in "$@"; do
    echo "starting $(basename "$compose_file") on localhost:$port"
    docker compose -f "$compose_file" up -d --quiet-pull --remove-orphans
  done
}

stop_compose_group() {
  local port=$1
  local certs=$2
  shift 2

  export DOCKER_HOST="tcp://localhost:$port" DOCKER_TLS_VERIFY=1 DOCKER_CERT_PATH="$certs/client"
  for compose_file in "$@"; do
    docker compose -f "$compose_file" down --remove-orphans >/dev/null 2>&1 || true
  done
}

case "${1:-}" in
  up)
    if ! command -v trivy >/dev/null 2>&1; then
      echo "Trivy is required for the local test environment." >&2
      echo "Install it with: brew install trivy" >&2
      exit 1
    fi

    start_dind "$NAME_A" "$CERTS_A" 23760
    start_dind "$NAME_B" "$CERTS_B" 23761

    # Remove projects that belonged to the old single-daemon setup.
    stop_compose_group 23760 "$CERTS_A" \
      ./go.yml ./frankenphp-up.yml ./go-up.yml

    start_compose_group 23760 "$CERTS_A" \
      ./php-fpm.yml ./frankenphp.yml ./node.yml ./nginx-hardened.yml
    start_compose_group 23761 "$CERTS_B" \
      ./go.yml ./frankenphp-up.yml ./go-up.yml

    json_a=${CERTS_A//\\/\\\\}
    json_a=${json_a//\"/\\\"}
    json_b=${CERTS_B//\\/\\\\}
    json_b=${json_b//\"/\\\"}
    hosts="[{\"name\":\"dind-tls-a\",\"endpoint\":\"tcp://localhost:23760\",\"tls_dir\":\"$json_a/client\"},{\"name\":\"dind-tls-b\",\"endpoint\":\"tcp://localhost:23761\",\"tls_dir\":\"$json_b/client\"}]"
    printf 'Run from the project directory:\nWEAKNESS_LISTEN=127.0.0.1:8080 WEAKNESS_DATA_DIR=%q WEAKNESS_SCOUT_ENABLED=true WEAKNESS_HOSTS=%q ./bin/weakness serve\n' "$PWD/data" "$hosts"
    ;;
  down)
      docker rm -f "$NAME_A" "$NAME_B" >/dev/null 2>&1 || true

      echo "removed $NAME_A and $NAME_B (certs and data kept in $PWD)"
    ;;
  *)
    sed -n '2,7p' "$0"

    exit 2
    ;;
esac
