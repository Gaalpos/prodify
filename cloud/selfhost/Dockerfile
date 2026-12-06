# Prodify Cloud, self-hosted. Build from the repository root:
#   docker build -f cloud/selfhost/Dockerfile -t prodify-cloud .
FROM node:22-bookworm-slim

# the runtime needs the system's CA certificates (for HTTPS calls such as sending email)
RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates && rm -rf /var/lib/apt/lists/*

WORKDIR /srv/prodify/cloud
# the server's tools (wrangler and its local runtime, workerd)
COPY cloud/package.json cloud/package-lock.json ./
RUN npm ci --no-audit --no-fund && npm cache clean --force

# the server, and the web app it serves at /app/ (a copy of the app's src/, made by scripts/web.mjs)
COPY package.json /srv/prodify/package.json
COPY src /srv/prodify/src
COPY cloud/src ./src
COPY cloud/admin ./admin
COPY cloud/scripts ./scripts
COPY cloud/schema.sql ./schema.sql
COPY cloud/selfhost ./selfhost
RUN node scripts/web.mjs && rm -rf /srv/prodify/src

ENV DATA_DIR=/data PORT=8787 WRANGLER_SEND_METRICS=false
VOLUME ["/data"]
EXPOSE 8787
HEALTHCHECK --interval=30s --timeout=5s --start-period=40s CMD node -e "fetch('http://127.0.0.1:'+(process.env.PORT||8787)+'/releases/latest').then(r=>process.exit(r.status<500?0:1)).catch(()=>process.exit(1))"
CMD ["/srv/prodify/cloud/selfhost/entrypoint.sh"]
