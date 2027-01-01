# Permtrail — a minimal, offline Kubernetes RBAC/pod-security attack-path analyzer.
#
# The image runs the exact same `permtrail` CLI as a local install. It needs no
# network at runtime (Permtrail never calls an API server), so it is built to run
# as a non-root user with a read-only filesystem and no added capabilities.
#
#   docker build -t permtrail:local .
#   docker run --rm -v "$PWD/manifests:/work:ro" permtrail:local scan /work --format sarif --stdout
#
# Mount your manifests read-only at /work and pass any `permtrail` command.

# ---- build stage: produce a wheel so the runtime image carries no build tools -
FROM python:3.15-slim@sha256:0f67aa500f18586fe4e9bb124c4431661e28e5254fddab76027fc8b8fc751b8a AS build
WORKDIR /src
COPY . .
RUN pip install --no-cache-dir build \
 && python -m build --wheel --outdir /dist

# ---- runtime stage: just Python + the wheel + its one dependency --------------
FROM python:3.15-slim@sha256:0f67aa500f18586fe4e9bb124c4431661e28e5254fddab76027fc8b8fc751b8a AS runtime

LABEL org.opencontainers.image.source="https://github.com/mk12002/permtrail"

# A non-root user. Permtrail only ever reads files, so it never needs privilege.
RUN useradd --create-home --uid 10001 permtrail
COPY --from=build /dist/*.whl /tmp/
RUN pip install --no-cache-dir /tmp/*.whl && rm -f /tmp/*.whl

USER permtrail
WORKDIR /work

# `permtrail` is the console entry point declared in pyproject.toml.
ENTRYPOINT ["permtrail"]
CMD ["--help"]
