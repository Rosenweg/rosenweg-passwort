# Rosenweg Passwort – ein Container: API-Server (Node.js) + Web-Oberfläche (Flutter Web).
# Bau:  docker build -t rosenweg-passwort .
# Die Datenbank (PostgreSQL) läuft getrennt, siehe docker-compose.yml.

# ── Stufe 1: Flutter-Web-Build ──────────────────────────────────────────────
# Offizielles Flutter-Archiv (mit Prüfsumme); fertige Flutter-Images gibt es
# für 3.50 nicht. git braucht pub für rosenweg_basis, make/gcc die Bauhooks.
FROM debian:trixie-slim AS web
ARG FLUTTER_VERSION=3.50.3
ARG FLUTTER_SHA256=2e33e549e2dc61593bad95296ca55da2bae072c2d84e9c010d80a982037364ce
RUN apt-get update \
 && apt-get install -y --no-install-recommends ca-certificates curl git unzip xz-utils make gcc libc6-dev \
 && rm -rf /var/lib/apt/lists/* \
 && curl -fsSL -o /tmp/flutter.tar.xz \
      https://storage.googleapis.com/flutter_infra_release/releases/stable/linux/flutter_linux_${FLUTTER_VERSION}-stable.tar.xz \
 && echo "${FLUTTER_SHA256}  /tmp/flutter.tar.xz" | sha256sum -c - \
 && tar -xJf /tmp/flutter.tar.xz -C /opt && rm /tmp/flutter.tar.xz \
 && git config --global --add safe.directory /opt/flutter
ENV PATH=/opt/flutter/bin:$PATH
RUN flutter --disable-analytics && flutter precache --web --no-android --no-ios
WORKDIR /src
COPY krypto/ krypto/
COPY app/ app/
WORKDIR /src/app
# Krypto-Schicht aus diesem Stand statt aus der Git-Revision in pubspec.yaml
RUN printf 'dependency_overrides:\n  passwort_krypto:\n    path: ../krypto\n' > pubspec_overrides.yaml \
 && flutter pub get \
 && flutter build web --release --no-web-resources-cdn --no-source-maps \
 && test -f build/web/sodium.js

# ── Stufe 2: Laufzeit ──────────────────────────────────────────────────────
FROM node:24-alpine
ENV NODE_ENV=production
WORKDIR /app
COPY server/package.json server/package-lock.json ./
RUN npm ci --omit=dev && npm cache clean --force
COPY server/server.js server/tresor-dienst.js ./
COPY server/lib/ ./lib/
COPY server/migrationen/ ./migrationen/
COPY --from=web /src/app/build/web/ ./web/
ENV PORT=3000 WEB_VERZEICHNIS=/app/web
USER node
EXPOSE 3000
HEALTHCHECK --interval=30s --timeout=5s --start-period=20s --retries=3 \
  CMD wget -qO- http://localhost:3000/api/v1/gesundheit || exit 1
# Tresor-Dienst aus demselben Image: command ["node", "tresor-dienst.js"] (siehe betrieb/tresor-dienst/compose.yml)
CMD ["node", "server.js"]
