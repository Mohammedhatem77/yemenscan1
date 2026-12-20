# Multi-stage extraction of official ProjectDiscovery security binaries and Docker CLI
FROM docker:cli AS docker_cli
FROM projectdiscovery/subfinder:v2.17.0 AS subfinder_bin
FROM projectdiscovery/naabu:v2.6.1 AS naabu_bin
FROM projectdiscovery/httpx:v1.12.0 AS httpx_bin
FROM projectdiscovery/nuclei:v3.11.1 AS nuclei_bin

# Multi-stage builder for Assetnote Kiterunner v1.0.2-yemscan6 (matches production Docker image)
FROM golang:1.19-alpine@sha256:0ec0646e208ea58e5d29e558e39f2e59fccf39b7bda306cb53bbaff91919eca5 AS kiterunner_builder
RUN apk add --no-cache patch
WORKDIR /go/src/github.com/assetnote/kiterunner
COPY kiterunner-src/kiterunner-1.0.2/ ./
COPY patches/kiterunner-v1.0.2-yemscan6.patch /tmp/yemscan6.patch
COPY wordlists/yemscan-modern-rest.json /tmp/yemscan-modern-rest.json
RUN sed -i 's/\r$//' \
        cmd/kiterunner/cmd/version.go \
        internal/scan/scan.go \
        pkg/http/client.go \
        pkg/http/response.go \
        pkg/http/target.go \
        pkg/kiterunner/kiterunner.go \
        pkg/kiterunner/validator.go \
        pkg/proute/kitebuilder.go \
        /tmp/yemscan6.patch \
    && PATCH_SHA=$(sha256sum /tmp/yemscan6.patch | awk '{print $1}') \
    && patch -p1 < /tmp/yemscan6.patch \
    && rm -f /tmp/yemscan6.patch \
    && GO111MODULE=off CGO_ENABLED=0 GOOS=linux go build \
        -ldflags "-X 'github.com/assetnote/kiterunner/cmd/kiterunner/cmd.Version=v1.0.2-yemscan6' -X 'github.com/assetnote/kiterunner/cmd/kiterunner/cmd.Commit=e7a7fa6' -X 'github.com/assetnote/kiterunner/cmd/kiterunner/cmd.Date=2021-04-11' -X 'github.com/assetnote/kiterunner/cmd/kiterunner/cmd.Patches=remove-default-x-forwarded-for,headless-prompt-elimination,yemscan3-wildcard-validator-fixes,yemscan4-phase2-depth-and-original-evidence,yemscan5-quarantine-diversity-and-build-provenance,yemscan6-deterministic-kb-convert' -X 'github.com/assetnote/kiterunner/cmd/kiterunner/cmd.PatchSHA256=${PATCH_SHA}' -s -w" \
        -o /usr/local/bin/kr ./cmd/kiterunner \
    && mkdir -p /opt/kiterunner \
    && /usr/local/bin/kr kb convert /tmp/yemscan-modern-rest.json /opt/kiterunner/yemscan-modern-rest.kite \
    && rm -f /tmp/yemscan-modern-rest.json

# Main Python environment
FROM python:3.11-slim

# Install system dependencies needed for networking, DNS, packet capture, and Alpine-musl binary compatibility
RUN apt-get update && apt-get install -y --no-install-recommends \
    curl \
    ca-certificates \
    libpcap-dev \
    dnsutils \
    musl \
    fonts-dejavu-core \
    && rm -rf /var/lib/apt/lists/*

# Copy pre-compiled, official security tool binaries into PATH as safe fallbacks
COPY --from=subfinder_bin /usr/local/bin/subfinder /usr/local/bin/subfinder
COPY --from=naabu_bin /usr/local/bin/naabu /usr/local/bin/naabu
COPY --from=httpx_bin /usr/local/bin/httpx /usr/local/bin/httpx
COPY --from=nuclei_bin /usr/local/bin/nuclei /usr/local/bin/nuclei
COPY --from=kiterunner_builder /usr/local/bin/kr /usr/local/bin/kr
RUN ln -s /usr/local/bin/kr /usr/local/bin/kiterunner

# Bundle verified primary and modern REST companion wordlists
RUN mkdir -p /opt/kiterunner
COPY routes-small.kite /opt/kiterunner/routes-small.kite
COPY --from=kiterunner_builder /opt/kiterunner/yemscan-modern-rest.kite /opt/kiterunner/yemscan-modern-rest.kite

# Copy Docker CLI into web container to control host Docker daemon via /var/run/docker.sock
COPY --from=docker_cli /usr/local/bin/docker /usr/local/bin/docker

WORKDIR /app

# Set environment variables: strictly prioritize isolated Docker containers
ENV PYTHONUNBUFFERED=1 \
    PYTHONDONTWRITEBYTECODE=1 \
    PREFER_LOCAL_TOOLS=false \
    YEMENSCAN_USE_DOCKER=true

# Install Python requirements
COPY requirements.txt .
RUN pip install --default-timeout=1000 --retries 10 --no-cache-dir -r requirements.txt

# Copy source code and templates
COPY . .

# Expose web application port
EXPOSE 8000

# Initialize database schema and start server
CMD ["sh", "-c", "python init_db.py && uvicorn main:app --host 0.0.0.0 --port 8000"]
