# syntax=docker/dockerfile:1

# ---------- Build ----------
FROM node:22-alpine AS ui
WORKDIR /src
COPY package*.json tailwind.config.js ./
RUN npm ci --no-audit --no-fund
COPY internal/web ./internal/web
RUN npm run build:css

FROM golang:1.26-alpine AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
COPY --from=ui /src/internal/web/static/css/app.css ./internal/web/static/css/app.css
RUN CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o /out/mirwaf ./cmd/mirwaf

# ---------- Runtime ----------
FROM alpine:3.20
RUN apk add --no-cache ca-certificates tzdata && adduser -D -H -u 10001 waf
WORKDIR /app
COPY --from=build /out/mirwaf /usr/local/bin/mirwaf
RUN mkdir -p /data && chown -R waf:waf /data
USER waf
ENV WAF_DATA_DIR=/data \
    WAF_DASHBOARD_ADDR=:8080 \
    WAF_HTTP_ADDR=:8081 \
    WAF_HTTPS_ADDR=:8443
EXPOSE 8080 8081 8443
VOLUME ["/data"]
HEALTHCHECK --interval=30s --timeout=3s --start-period=5s --retries=3 \
  CMD wget -qO- http://127.0.0.1:8080/healthz >/dev/null 2>&1 || exit 1
ENTRYPOINT ["mirwaf"]
