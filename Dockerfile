# Rosenweg Passwort – ein Container: API-Server (Node.js) + Web-Oberfläche (Flutter Web).
# Bau:  docker build -t rosenweg-passwort .
# Die Datenbank (PostgreSQL) läuft getrennt, siehe docker-compose.yml.

# ── Stufe 1: Flutter-Web-Build ──────────────────────────────────────────────
FROM ghcr.io/cirruslabs/flutter:3.50.3 AS web
WORKDIR /src
COPY krypto/ krypto/
COPY app/ app/
WORKDIR /src/app
RUN flutter pub get \
 && flutter build web --release --no-web-resources-cdn --no-source-maps \
 && test -f build/web/sodium.js

# ── Stufe 2: Laufzeit ──────────────────────────────────────────────────────
FROM node:22-alpine
ENV NODE_ENV=production
WORKDIR /app
COPY server/package.json server/package-lock.json ./
RUN npm ci --omit=dev && npm cache clean --force
COPY server/server.js ./
COPY server/lib/ ./lib/
COPY server/migrationen/ ./migrationen/
COPY --from=web /src/app/build/web/ ./web/
ENV PORT=3000 WEB_VERZEICHNIS=/app/web
USER node
EXPOSE 3000
HEALTHCHECK --interval=30s --timeout=5s --start-period=20s --retries=3 \
  CMD wget -qO- http://localhost:3000/api/v1/gesundheit || exit 1
CMD ["node", "server.js"]
