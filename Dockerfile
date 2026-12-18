# Build stage: full toolchain so native modules (argon2) always compile
FROM node:24-alpine AS build
RUN apk add --no-cache python3 make g++
WORKDIR /app
COPY package.json package-lock.json ./
RUN npm ci
COPY tsconfig.json ./
COPY src ./src
RUN npm run build && npm prune --omit=dev

# Runtime: only what the platform needs to serve. Production safe by
# default, development conveniences live in docker-compose.yml
FROM node:24-alpine
WORKDIR /app
ENV NODE_ENV=production
COPY --from=build /app/node_modules ./node_modules
COPY --from=build /app/dist ./dist
COPY package.json ./
COPY drizzle ./drizzle
COPY public ./public
COPY docs/openapi.json ./docs/openapi.json
COPY docker/entrypoint.sh /entrypoint.sh
RUN mkdir -p /data/keys \
    && chown node:node /data/keys \
    && chmod +x /entrypoint.sh
USER node
EXPOSE 5300
HEALTHCHECK --interval=30s --timeout=5s --start-period=15s --retries=3 \
  CMD node -e "fetch('http://127.0.0.1:' + (process.env.PORT || 5300) + '/health').then(r => process.exit(r.ok ? 0 : 1)).catch(() => process.exit(1))"
ENTRYPOINT ["/entrypoint.sh"]
