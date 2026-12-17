#!/usr/bin/env bash
# Fail-safe Cloudflare Worker deployer, secret syncer, and URL resolver.
# Always exits 0 so any Cloudflare API / token / deploy issue degrades cleanly
# to static /cve-iocs.json + public IOC sources without breaking GitHub Pages.
set -uo pipefail

WORKER_NAME="cve-ioc-proxy"
WRANGLER_CONFIG="workers/cve-ioc-proxy/wrangler.toml"
DEPLOY_WORKER="${DEPLOY_WORKER:-true}"
WORKER_URL=""

emit_output() {
  local url="${1:-}"
  if [ -n "${GITHUB_OUTPUT:-}" ]; then
    echo "ioc_proxy_url=${url}" >> "$GITHUB_OUTPUT"
  fi
}

if [ -z "${CLOUDFLARE_API_TOKEN:-}" ] || [ -z "${CLOUDFLARE_ACCOUNT_ID:-}" ]; then
  echo "[*] Cloudflare secrets not configured; skipping Worker deploy (static/public IOC mode active)."
  emit_output ""
  exit 0
fi

TMP_LOG="$(mktemp)"
trap 'rm -f "$TMP_LOG"' EXIT

if [ "$DEPLOY_WORKER" = "true" ]; then
  echo "[*] Deploying Cloudflare Worker (${WORKER_NAME})..."
  if npx --yes wrangler@4 deploy --config "$WRANGLER_CONFIG" > "$TMP_LOG" 2>&1; then
    cat "$TMP_LOG"
    echo "[+] Deployed Cloudflare Worker successfully."

    # Independently sync Worker secrets (failure of one does not block the other)
    if [ -n "${OTX_API_KEY:-}" ]; then
      if printf '%s' "$OTX_API_KEY" | npx --yes wrangler@4 secret put OTX_API_KEY --config "$WRANGLER_CONFIG" >/dev/null 2>&1; then
        echo "[+] Synced OTX_API_KEY to Cloudflare Worker."
      else
        echo "::warning::Failed to sync OTX_API_KEY to Cloudflare Worker; continuing."
      fi
    else
      echo "[*] OTX_API_KEY not set; skipping Worker OTX secret sync."
    fi

    if [ -n "${ABUSECH_AUTH_KEY:-}" ]; then
      if printf '%s' "$ABUSECH_AUTH_KEY" | npx --yes wrangler@4 secret put ABUSECH_AUTH_KEY --config "$WRANGLER_CONFIG" >/dev/null 2>&1; then
        echo "[+] Synced ABUSECH_AUTH_KEY to Cloudflare Worker."
      else
        echo "::warning::Failed to sync ABUSECH_AUTH_KEY to Cloudflare Worker; continuing."
      fi
    else
      echo "[*] ABUSECH_AUTH_KEY not set; skipping Worker ThreatFox secret sync."
    fi
  else
    cat "$TMP_LOG"
    echo "::warning::Cloudflare Worker deploy failed (token, subdomain, or API issue). Continuing build in fail-safe mode."
  fi
fi

# Resolve the live workers.dev URL via Cloudflare API (works on both push and scheduled runs)
SUBDOMAIN_JSON="$(curl -fsSL --max-time 10 \
  -H "Authorization: Bearer ${CLOUDFLARE_API_TOKEN}" \
  -H "Accept: application/json" \
  "https://api.cloudflare.com/client/v4/accounts/${CLOUDFLARE_ACCOUNT_ID}/workers/subdomain" 2>/dev/null || true)"

SUBDOMAIN=""
if [ -n "$SUBDOMAIN_JSON" ]; then
  SUBDOMAIN="$(printf '%s' "$SUBDOMAIN_JSON" | jq -r '.result.subdomain // empty' 2>/dev/null || true)"
fi

if printf '%s' "$SUBDOMAIN" | grep -Eq '^[a-z0-9-]+$'; then
  WORKER_URL="https://${WORKER_NAME}.${SUBDOMAIN}.workers.dev"
elif [ -s "$TMP_LOG" ]; then
  # Fallback: parse deployed URL printed by wrangler
  WORKER_URL="$(grep -Eo "https://${WORKER_NAME}\.[a-z0-9-]+\.workers\.dev" "$TMP_LOG" | head -n 1 || true)"
fi

if [ -n "$WORKER_URL" ]; then
  echo "[+] Resolved live IOC proxy URL: ${WORKER_URL}"
  HEALTH_JSON="$(curl -fsSL --max-time 8 "${WORKER_URL}/health" 2>/dev/null || true)"
  if [ -n "$HEALTH_JSON" ]; then
    echo "[+] Worker health check: ${HEALTH_JSON}"
  else
    echo "::warning::Worker URL resolved (${WORKER_URL}), but /health check did not respond yet; browser will fall back automatically if unreachable."
  fi
else
  echo "::warning::Could not resolve a workers.dev subdomain (if this is a brand-new Cloudflare account, open Workers & Pages in the dashboard once to claim your free *.workers.dev subdomain). Continuing with baked/public IOCs."
fi

emit_output "$WORKER_URL"
exit 0
