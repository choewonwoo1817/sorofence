# SoroFence console — one-image live demo.
#   docker build -t sorofence .
#   docker run --rm -p 127.0.0.1:8787:8787 sorofence     # http://127.0.0.1:8787
# The container never holds private keys; it serves the React console, the live
# Soroban RPC API and the x402 merchant, and reads Stellar testnet over HTTPS.

# ---- Stage 1: build the React console (static assets served by FastAPI) ----
FROM node:22-alpine@sha256:83d923b3c7447fd998cbada9d918d67f64efc7375a104f4ce681f0e8cd496400 AS ui
WORKDIR /app/console/ui
COPY console/ui/package.json console/ui/package-lock.json ./
RUN npm ci --ignore-scripts --no-audit --no-fund
COPY packages/sorofence-sdk/dist/ /app/packages/sorofence-sdk/dist/
COPY console/ui/ ./
RUN npm run build

# ---- Stage 2: Python runtime (console + x402_demo + guardlint) ----
FROM python:3.12-slim@sha256:df5f432ededef71dda688441d1e57f631b2427541ac6cce5cf65da41745d3f76
ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    SOROFENCE_HOST=0.0.0.0
WORKDIR /app

COPY console/runtime.txt ./console/runtime.txt
RUN pip install --no-cache-dir -r console/runtime.txt

COPY sorofence_core ./sorofence_core
COPY console ./console
COPY x402_demo ./x402_demo
COPY redteam ./redteam
COPY orbitguard_mcp ./orbitguard_mcp
COPY guardlint/guardlint ./guardlint/guardlint
COPY guardlint/tests/fixtures ./guardlint/tests/fixtures
COPY contracts ./contracts
COPY shared ./shared
COPY deploy ./deploy
COPY docs/x402-capability-xdr.json.gz docs/testnet-history.json.gz ./docs/
COPY pyproject.toml README.md LICENSE ./
COPY --from=ui /app/console/ui/dist ./console/ui/dist

RUN useradd --create-home --uid 10001 sorofence \
    && install -d -m 0700 -o sorofence -g sorofence /app/.data
USER sorofence

EXPOSE 8787
HEALTHCHECK --interval=30s --timeout=5s --start-period=20s --retries=3 \
  CMD python3 -c "import sys, urllib.request; urllib.request.urlopen('http://127.0.0.1:' + sys.argv[1] + '/api/ready', timeout=4)" "${PORT:-${SOROFENCE_PORT:-${ORBITGUARD_PORT:-8787}}}" || exit 1

# Render injects PORT (default 10000); local `docker run` falls back to 8787.
CMD ["sh", "-c", "exec python3 -m uvicorn console.app:app --host 0.0.0.0 --port \"${PORT:-${SOROFENCE_PORT:-${ORBITGUARD_PORT:-8787}}}\""]
