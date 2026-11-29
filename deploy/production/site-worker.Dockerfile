FROM --platform=$BUILDPLATFORM golang:1.26.8-alpine3.23@sha256:a8fa79c5bd40d880b52bd3b6d7669ecdcfd00e85facdd427d279efb5ddd79cb1 AS build
ARG VERSION
ARG TARGETARCH
WORKDIR /src/platform
COPY services/health /src/health
COPY services/platform/go.mod services/platform/go.sum ./
RUN go mod download
COPY services/platform ./
COPY deploy/production/verify-site-worker.sh deploy/production/verify-site-worker.go deploy/production/site-worker-scope.txt /
RUN test "${#VERSION}" -eq 40 && printf '%s' "$VERSION" | grep -Eq '^[0-9a-f]{40}$' && \
    CGO_ENABLED=0 GOOS=linux GOARCH="$TARGETARCH" go build -tags siteworker -trimpath -ldflags="-w -X main.buildVersion=$VERSION" -o /out/agentsec-worker ./agentsec-worker && \
    CGO_ENABLED=0 GOOS=linux GOARCH="$TARGETARCH" go build -tags siteworker -trimpath -ldflags="-w" -o /out/zasp-authorization-reconcile ./cmd/zasp-authorization-reconcile && \
    CGO_ENABLED=0 GOOS=linux GOARCH="$TARGETARCH" go build -trimpath -ldflags="-w" -o /out/zasp-healthcheck ./cmd/zasp-healthcheck && \
    EXPECTED_SITE_WORKER_COMMIT="$VERSION" sh /verify-site-worker.sh /out/agentsec-worker /out/zasp-authorization-reconcile /out/zasp-healthcheck

FROM python:3.13.11-slim-bookworm@sha256:20080e807bfc404f8450b185cf0fc95d553462673598549613735f70a5b4d5d0 AS security-python-build
ENV PIP_DISABLE_PIP_VERSION_CHECK=1 PIP_NO_CACHE_DIR=1 PYTHONDONTWRITEBYTECODE=1
COPY workers/security-python/pyproject.toml workers/security-python/build-requirements.lock /src/security-python/
COPY workers/security-python/cartography/requirements.lock /src/security-python/cartography/
COPY workers/security-python/prowler/requirements.lock /src/security-python/prowler/
COPY workers/security-python/security_worker /src/security-python/security_worker
RUN python -m venv /opt/zasp/security/cartography && \
    /opt/zasp/security/cartography/bin/pip install --require-hashes --no-deps -r /src/security-python/build-requirements.lock && \
    /opt/zasp/security/cartography/bin/pip install --require-hashes --no-build-isolation --no-deps -r /src/security-python/cartography/requirements.lock && \
    /opt/zasp/security/cartography/bin/pip install --no-build-isolation --no-deps /src/security-python && \
    /opt/zasp/security/cartography/bin/python -c "import cartography; from security_worker import cartography_aws; assert cartography_aws.load_runtime_api().version == '0.139.1'" && \
    /opt/zasp/security/cartography/bin/security-worker health
# The pinned zstd dependency resolves to source on CPython 3.13 ARM64. Compile its
# bundled C sources here; no compiler or build headers enter the runtime stage.
RUN apt-get update && apt-get install -y --no-install-recommends gcc libc6-dev
RUN python -m venv /opt/zasp/security/prowler && \
    /opt/zasp/security/prowler/bin/pip install --require-hashes --no-deps -r /src/security-python/build-requirements.lock && \
    /opt/zasp/security/prowler/bin/pip install --require-hashes --no-build-isolation --no-deps -r /src/security-python/prowler/requirements.lock && \
    /opt/zasp/security/prowler/bin/pip install --no-build-isolation --no-deps /src/security-python && \
    /opt/zasp/security/prowler/bin/python -c "from security_worker import prowler_aws; api = prowler_aws.load_runtime_api(); assert api.version == '5.39.1'; assert all(name in prowler_aws._CHECK_MODULES for name in prowler_aws.CHECKS)" && \
    /opt/zasp/security/prowler/bin/security-worker health
COPY deploy/production/scope-site-worker-inventory.py /scope-site-worker-inventory.py
RUN --network=none --mount=type=bind,source=workers/security-python/tests,target=/tmp/zasp-inventory-tests \
    python -I /scope-site-worker-inventory.py


FROM python:3.13.11-slim-bookworm@sha256:20080e807bfc404f8450b185cf0fc95d553462673598549613735f70a5b4d5d0 AS runtime
LABEL io.zasp.worker.profile="zasp-site-worker-v1"
ENV HOME=/tmp PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
WORKDIR /app
COPY --from=build --chown=0:0 /out/agentsec-worker /out/zasp-authorization-reconcile /out/zasp-healthcheck ./
COPY --from=security-python-build --chown=0:0 /opt/zasp/security /opt/zasp/security
COPY services/platform/licenses/segmentio-asm-MIT.txt /usr/share/licenses/zasp/segmentio-asm-MIT.txt
USER 65532:65532
EXPOSE 8081
HEALTHCHECK --interval=10s --timeout=2s --start-period=10s --retries=3 CMD ["/app/zasp-healthcheck", "http://127.0.0.1:8081/healthz"]
ENTRYPOINT ["/app/agentsec-worker"]
