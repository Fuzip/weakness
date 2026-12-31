#!/usr/bin/env bash
# Generates a CA, Docker daemon server certificates and one client certificate
# (procedure from https://docs.docker.com/engine/security/protect-access/).
# Skip it if your daemons already run with TLS: just reuse your existing client cert.
#
#   ./scripts/gen-certs.sh ca
#   ./scripts/gen-certs.sh server srv-prod-01.example.lan 10.0.0.11
#   ./scripts/gen-certs.sh client
set -euo pipefail

OUT=${OUT:-certs}
DAYS=${DAYS:-825}
CA_DIR="$OUT/ca"

need_ca() {
  if [[ ! -f "$CA_DIR/ca.pem" ]]; then
    echo "run '$0 ca' first" >&2
    exit 1
  fi
}

case "${1:-}" in
  ca)
    mkdir -p "$CA_DIR"

    openssl genrsa -out "$CA_DIR/ca-key.pem" 4096
    openssl req -new -x509 -days "$DAYS" -sha256 -key "$CA_DIR/ca-key.pem" \
      -subj "/CN=weakness-docker-ca" -out "$CA_DIR/ca.pem"

    chmod 0400 "$CA_DIR/ca-key.pem"
    echo "CA: $CA_DIR/ca.pem (keep ca-key.pem offline)"
    ;;

  server)
    need_ca

    host=${2:?usage: $0 server <dns-name> [ip...]}
    shift 2

    dir="$OUT/servers/$host"
    mkdir -p "$dir"

    san="DNS:$host"
    for ip in "$@"; do
      san="$san,IP:$ip"
    done

    openssl genrsa -out "$dir/server-key.pem" 4096
    openssl req -new -sha256 -subj "/CN=$host" -key "$dir/server-key.pem" -out "$dir/server.csr"
    printf "subjectAltName = %s\nextendedKeyUsage = serverAuth\n" "$san" > "$dir/ext.cnf"
    openssl x509 -req -days "$DAYS" -sha256 -in "$dir/server.csr" -CA "$CA_DIR/ca.pem" \
      -CAkey "$CA_DIR/ca-key.pem" -CAcreateserial -out "$dir/server-cert.pem" -extfile "$dir/ext.cnf"

    cp "$CA_DIR/ca.pem" "$dir/ca.pem"
    rm -f "$dir/server.csr" "$dir/ext.cnf"
    chmod 0400 "$dir/server-key.pem"

    cat <<EOF
Server cert in $dir. On $host, copy ca.pem, server-cert.pem, server-key.pem to /etc/docker/tls/
and set in /etc/docker/daemon.json:
  { "tlsverify": true, "tlscacert": "/etc/docker/tls/ca.pem",
    "tlscert": "/etc/docker/tls/server-cert.pem", "tlskey": "/etc/docker/tls/server-key.pem",
    "hosts": ["unix:///var/run/docker.sock", "tcp://0.0.0.0:2376"] }
Open port 2376 only to the weakness server.
EOF
    ;;

  client)
    need_ca

    dir="$OUT/client"
    mkdir -p "$dir"

    openssl genrsa -out "$dir/key.pem" 4096
    openssl req -new -subj "/CN=weakness" -key "$dir/key.pem" -out "$dir/client.csr"
    echo "extendedKeyUsage = clientAuth" > "$dir/ext.cnf"
    openssl x509 -req -days "$DAYS" -sha256 -in "$dir/client.csr" -CA "$CA_DIR/ca.pem" \
      -CAkey "$CA_DIR/ca-key.pem" -CAcreateserial -out "$dir/cert.pem" -extfile "$dir/ext.cnf"

    cp "$CA_DIR/ca.pem" "$dir/ca.pem"
    rm -f "$dir/client.csr" "$dir/ext.cnf"
    chmod 0400 "$dir/key.pem"
    echo "Client cert in $dir: upload ca.pem, cert.pem and key.pem on the Hosts page"
    ;;

  *)
    sed -n '2,9p' "$0"
    exit 2
    ;;
esac
