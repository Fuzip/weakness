# syntax=docker/dockerfile:1

FROM node:26-alpine AS frontend

WORKDIR /frontend

COPY frontend/package.json frontend/package-lock.json ./

RUN npm ci

COPY frontend ./

# vite.config.ts writes to ../web/dist, i.e. /web/dist here.
RUN npm run build


FROM golang:1.27-alpine AS build

WORKDIR /src

COPY go.mod go.sum ./

RUN go mod download

COPY weakness.go ./

COPY internal ./internal

COPY web ./web

COPY --from=frontend /web/dist ./web/dist

RUN CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o /out/weakness .


# Pinned Trivy release (bump deliberately, check release notes before upgrading).
FROM aquasec/trivy:0.77.0 AS trivy


FROM alpine:3.25

RUN apk add --no-cache ca-certificates tzdata \
 && adduser -D -H -u 10001 weakness \
 && mkdir -p /data /app \
 && chown weakness:weakness /data

COPY --from=trivy /usr/local/bin/trivy /usr/local/bin/trivy
COPY --from=build /out/weakness /usr/local/bin/weakness

ENV TZ=Europe/Paris

USER weakness

WORKDIR /app

VOLUME ["/data"]

EXPOSE 8080

HEALTHCHECK --interval=30s --timeout=3s CMD wget -qO- http://127.0.0.1:8080/healthz || exit 1

ENTRYPOINT ["weakness"]
CMD ["serve"]
