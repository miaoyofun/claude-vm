# syntax=docker/dockerfile:1.7

# ==============================================================================
# Stage 1: Multi-stage TypeScript build (Node 24 slim Debian)
# Builds @claudedeck/shared, @claudedeck/tunnel, and @claudedeck/server
# ==============================================================================
FROM node:24-slim AS builder

WORKDIR /app

ENV COREPACK_ENABLE_STRICT=0 \
    CI=true

RUN corepack enable && corepack prepare pnpm@10.33.0 --activate

# Copy ALL workspace manifests first for deterministic dependency caching & frozen lockfile resolution
COPY package.json pnpm-lock.yaml pnpm-workspace.yaml tsconfig.base.json ./
COPY packages/shared/package.json ./packages/shared/package.json
COPY packages/fingerprint/package.json ./packages/fingerprint/package.json
COPY packages/proxy-core/package.json ./packages/proxy-core/package.json
COPY packages/tunnel/package.json ./packages/tunnel/package.json
COPY packages/runtime-driver/package.json ./packages/runtime-driver/package.json
COPY packages/cli/package.json ./packages/cli/package.json
COPY apps/server/package.json ./apps/server/package.json
COPY apps/desktop/package.json ./apps/desktop/package.json

# Install root build toolchain (typescript/@types/node) plus @claudedeck/server and its workspace deps
RUN pnpm install --frozen-lockfile --ignore-scripts --filter . --filter @claudedeck/server...

# Copy package source trees and compile in topological dependency order
COPY packages/shared ./packages/shared
COPY packages/tunnel ./packages/tunnel
COPY apps/server ./apps/server

RUN pnpm --filter @claudedeck/shared build \
 && pnpm --filter @claudedeck/tunnel build \
 && pnpm --filter @claudedeck/server build

# Trim devDependencies so only production runtime modules remain
RUN pnpm install --prod --frozen-lockfile --ignore-scripts --filter @claudedeck/server...

# ==============================================================================
# Stage 2: Minimal hardened non-root runtime image (UID 10001)
# ==============================================================================
FROM node:24-slim AS runner

WORKDIR /app

RUN apt-get update \
 && apt-get install -y --no-install-recommends \
      ca-certificates \
      curl \
      openssl \
 && rm -rf /var/lib/apt/lists/* \
 && groupadd --gid 10001 --system claudedeck \
 && useradd --uid 10001 --gid 10001 --system --create-home --home-dir /home/claudedeck --shell /usr/sbin/nologin claudedeck \
 && install -d -m 0750 -o 0 -g 10001 /data

COPY --from=builder --chown=0:0 /app/package.json /app/pnpm-workspace.yaml ./
COPY --from=builder --chown=0:0 /app/node_modules ./node_modules

COPY --from=builder --chown=0:0 /app/packages/shared/package.json ./packages/shared/package.json
COPY --from=builder --chown=0:0 /app/packages/shared/dist ./packages/shared/dist
COPY --from=builder --chown=0:0 /app/packages/shared/node_modules ./packages/shared/node_modules

COPY --from=builder --chown=0:0 /app/packages/tunnel/package.json ./packages/tunnel/package.json
COPY --from=builder --chown=0:0 /app/packages/tunnel/dist ./packages/tunnel/dist
COPY --from=builder --chown=0:0 /app/packages/tunnel/node_modules ./packages/tunnel/node_modules

COPY --from=builder --chown=0:0 /app/apps/server/package.json ./apps/server/package.json
COPY --from=builder --chown=0:0 /app/apps/server/dist ./apps/server/dist
COPY --from=builder --chown=0:0 /app/apps/server/node_modules ./apps/server/node_modules

RUN chown -R 0:0 /app && chmod -R u=rwX,go=rX /app

ENV NODE_ENV=production

USER 10001:10001

EXPOSE 8787

HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
  CMD ["curl", "--fail", "--silent", "--show-error", "--insecure", "https://127.0.0.1:8787/healthz"]

ENTRYPOINT ["node", "/app/apps/server/dist/cli.js"]
CMD ["--host", "0.0.0.0", "--port", "8787"]
