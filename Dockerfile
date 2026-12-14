# ---- Build stage ----
FROM golang:1.26.12-alpine AS build

WORKDIR /src

COPY go.mod go.sum ./
RUN go mod download

COPY *.go shim.js challenge.html ./
RUN CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build \
    -ldflags="-s -w" \
    -trimpath -tags purego \
    -o /out/xproxy .

# ---- Runtime stage ----
FROM alpine:3.19

RUN apk add --no-cache ca-certificates tzdata su-exec \
    && addgroup -S app && adduser -S -G app app

WORKDIR /app

COPY --from=build /out/xproxy /app/xproxy
COPY entrypoint.sh /entrypoint.sh
RUN chmod +x /entrypoint.sh

RUN mkdir -p /app/lures && chown -R app:app /app

EXPOSE 8080
HEALTHCHECK --interval=30s --timeout=3s CMD wget -qO- http://127.0.0.1:8080/healthz || wget --no-check-certificate -qO- https://127.0.0.1:8080/healthz || exit 1

ENTRYPOINT ["/entrypoint.sh"]
