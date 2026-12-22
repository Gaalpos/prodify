#!/bin/bash
# Starts a self-hosted Prodify Cloud: sets up (or updates) the database tables in /data, starts the server privately
# on 127.0.0.1, and opens it on $PORT through gate.mjs (which keeps wrangler's debugging routes off the network).
set -e
cd "$(dirname "$0")/.."
DATA="${DATA_DIR:-/data}"
INNER="${INNER_PORT:-8788}"
mkdir -p "$DATA"
export WRANGLER_SEND_METRICS=false CI=1 NO_COLOR=1

# Tables: every statement is "IF NOT EXISTS", so this is safe on every start and adds what a new version needs.
npx wrangler d1 execute prodify-cloud --local --persist-to "$DATA" --config selfhost/wrangler.toml --file schema.sql >/dev/null

# Settings from the environment (docker-compose.yml / .env). Unset ones are left out.
args=()
[ -n "$RESEND_API_KEY" ] && args+=(--var "RESEND_API_KEY:$RESEND_API_KEY")
[ -n "$MAIL_FROM" ] && args+=(--var "MAIL_FROM:$MAIL_FROM")
[ -n "$ADMIN_SECRET" ] && args+=(--var "ADMIN_SECRET:$ADMIN_SECRET")
[ -n "$SIGNUPS" ] && args+=(--var "SIGNUPS:$SIGNUPS")
[ -n "$STORAGE_LIMIT" ] && args+=(--var "STORAGE_LIMIT:$STORAGE_LIMIT")

[ -z "$RESEND_API_KEY" ] && echo "Prodify Cloud: no RESEND_API_KEY, so sign-in codes are printed in this log (look for [sign-in code])."
[ -z "$ADMIN_SECRET" ] && echo "Prodify Cloud: no ADMIN_SECRET, so the admin page (/admin/) is off."
echo "Prodify Cloud: data in $DATA."

npx wrangler dev --local --ip 127.0.0.1 --port "$INNER" --persist-to "$DATA" --config selfhost/wrangler.toml \
  --show-interactive-dev-session=false "${args[@]}" &
node selfhost/gate.mjs &
# if either stops, stop the container (Docker restarts it)
wait -n
exit 1
