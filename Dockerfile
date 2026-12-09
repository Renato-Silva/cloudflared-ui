# Dependencies are pure JS, so install them once on the build host's native
# platform (no QEMU emulation) and copy them into every target image.
FROM --platform=$BUILDPLATFORM node:24-alpine AS deps
WORKDIR /app
COPY package.json package-lock.json ./
RUN npm ci --omit=dev --no-audit --no-fund

FROM node:24-alpine
WORKDIR /app
ENV NODE_ENV=production
COPY --from=deps /app/node_modules ./node_modules
COPY package.json server.js ./
COPY public ./public
# Runs as root so it can chown the generated files to the (non-root) cloudflared
# user. Docker access goes through the socket proxy in compose.yml. It never
# executes user input.
EXPOSE 8080
VOLUME ["/data"]
# Shell form, so a changed PORT is picked up at run time.
HEALTHCHECK --interval=30s --timeout=3s CMD wget -qO- "http://127.0.0.1:${PORT:-8080}/api/session" >/dev/null || exit 1
CMD ["node", "server.js"]
