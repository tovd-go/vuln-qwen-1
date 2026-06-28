# Build stage
FROM golang:1.21-alpine AS builder

WORKDIR /build

RUN apk add --no-cache git make gcc musl-dev

COPY go.mod go.sum ./
RUN go mod download

COPY . .

RUN CGO_ENABLED=0 GOOS=linux go build -ldflags="-s -w" -o vuln-server ./cmd/server
RUN CGO_ENABLED=0 GOOS=linux go build -ldflags="-s -w" -o vuln-worker ./cmd/worker

# Runtime stage — single image for both server and worker
FROM alpine:latest

RUN apk add --no-cache ca-certificates tzdata bash nmap curl wget unzip

WORKDIR /app

# Copy both binaries
COPY --from=builder /build/vuln-server /app/vuln-server
COPY --from=builder /build/vuln-worker /app/vuln-worker

# Install security tools
RUN mkdir -p /opt/tools /opt/tools/nuclei-templates && \
    cd /opt/tools && \
    wget -q -O nuclei.zip "https://github.com/projectdiscovery/nuclei/releases/latest/download/nuclei_linux_amd64.zip" && \
    unzip -o nuclei.zip && rm -f nuclei.zip && \
    wget -q -O httpx.zip "https://github.com/projectdiscovery/httpx/releases/latest/download/httpx_linux_amd64.zip" && \
    unzip -o httpx.zip && rm -f httpx.zip && \
    wget -q -O subfinder.zip "https://github.com/projectdiscovery/subfinder/releases/latest/download/subfinder_linux_amd64.zip" && \
    unzip -o subfinder.zip && rm -f subfinder.zip && \
    wget -q -O naabu.zip "https://github.com/projectdiscovery/naabu/releases/latest/download/naabu_linux_amd64.zip" && \
    unzip -o naabu.zip && rm -f naabu.zip && \
    chmod +x nuclei httpx subfinder naabu && \
    /opt/tools/nuclei -update-templates 2>/dev/null || true

# Entrypoint script selects binary based on MODE env var
COPY deploy/docker/entrypoint.sh /app/entrypoint.sh
RUN chmod +x /app/entrypoint.sh

EXPOSE 8080

ENTRYPOINT ["/app/entrypoint.sh"]
