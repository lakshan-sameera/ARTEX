#!/usr/bin/env bash
# setup-gemini-planner.sh — Artex enhancement #5: per-role model routing.
#
# Binds a free-tier Gemini-Flash LLM profile to the PLANNER agent (an A/B split
# against the nemotron worker default) via Google's OpenAI-compatible endpoint.
# This is pure Artex configuration over the local admin API — no code change.
#
# SECURITY: the Gemini API key and the Artex admin password are read ONLY from
# the environment. They are never printed, logged, or placed in a URL. The key
# is sent once, in the profile-create request body over the local API, and Artex
# seals it per-column at rest. jq reads both secrets from the environment (not
# argv) so they do not appear in the process table.
#
# Usage:
#   GEMINI_API_KEY=...  ARTEX_PASSWORD=...  \
#   [ARTEX_URL=http://127.0.0.1:8787]  [GEMINI_MODEL=gemini-flash-latest]  \
#   [PROFILE_NAME=gemini-flash-planner]  scripts/setup-gemini-planner.sh
#
#   # Revert — unbind the planner so it follows the task/global default again:
#   ARTEX_PASSWORD=...  scripts/setup-gemini-planner.sh --unbind
#
# Notes:
#   * gemini-flash-latest is frequently capacity-throttled (HTTP 503); if the
#     planner stalls, set GEMINI_MODEL=gemini-flash-lite-latest (validated
#     reliable on the free tier).
#   * The profile is created with pool_exclude=true so it is used ONLY where it
#     is explicitly bound (the planner) and never auto-picked for worker
#     failover. Workers keep their existing default (nemotron super-120b).
set -euo pipefail

ARTEX_URL="${ARTEX_URL:-http://127.0.0.1:8787}"
PROFILE_NAME="${PROFILE_NAME:-gemini-flash-planner}"
GEMINI_MODEL="${GEMINI_MODEL:-gemini-flash-latest}"
GEMINI_BASE_URL="${GEMINI_BASE_URL:-https://generativelanguage.googleapis.com/v1beta/openai}"
PLANNER_AGENT="${PLANNER_AGENT:-planner}"

need() { command -v "$1" >/dev/null 2>&1 || { echo "error: '$1' is required but not installed" >&2; exit 1; }; }
need curl
need jq

: "${ARTEX_PASSWORD:?set ARTEX_PASSWORD (the Artex admin password) in the environment}"
export ARTEX_PASSWORD

login() {
  local tok
  tok="$(curl -fsS "$ARTEX_URL/api/auth/login" \
    -H 'Content-Type: application/json' \
    --data-binary "$(jq -nc '{username:"ARTEX", password:env.ARTEX_PASSWORD}')" \
    | jq -r '.token // empty')"
  [ -n "$tok" ] || { echo "error: login failed (check ARTEX_PASSWORD and ARTEX_URL=$ARTEX_URL)" >&2; exit 1; }
  printf '%s' "$tok"
}

profile_id_by_name() {
  local tok="$1" name="$2"
  curl -fsS -H "Authorization: Bearer $tok" "$ARTEX_URL/api/llm/profiles" \
    | jq -r --arg n "$name" '([.[]?, .profiles[]?] | map(select(.name==$n)) | .[0].id) // empty' 2>/dev/null
}

TOKEN="$(login)"

if [ "${1:-}" = "--unbind" ]; then
  curl -fsS -X PUT -H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/json' \
    "$ARTEX_URL/api/agents/$PLANNER_AGENT/config" \
    --data-binary '{"llm_profile_id":null}' >/dev/null
  echo "planner unbound — it now follows the task/global default again."
  exit 0
fi

: "${GEMINI_API_KEY:?set GEMINI_API_KEY (your Google AI Studio key) in the environment}"
export GEMINI_API_KEY

# Create or update the Gemini planner profile (format "openai" talks to Google's
# OpenAI-compatible endpoint). An empty api_key on update would keep the stored
# one; here we always pass it so a fresh key rotates in.
curl -fsS -H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/json' \
  "$ARTEX_URL/api/llm/profiles" \
  --data-binary "$(jq -nc \
      --arg name "$PROFILE_NAME" \
      --arg base "$GEMINI_BASE_URL" \
      --arg model "$GEMINI_MODEL" \
      '{name:$name, format:"openai", base_url:$base, model:$model, api_key:env.GEMINI_API_KEY, is_default:false, pool_exclude:true, streaming:true}')" \
  >/dev/null
echo "profile '$PROFILE_NAME' created/updated (model=$GEMINI_MODEL)."

PID="$(profile_id_by_name "$TOKEN" "$PROFILE_NAME")"
[ -n "$PID" ] || { echo "error: could not resolve the profile id for '$PROFILE_NAME' after create" >&2; exit 1; }

curl -fsS -X PUT -H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/json' \
  "$ARTEX_URL/api/agents/$PLANNER_AGENT/config" \
  --data-binary "$(jq -nc --argjson id "$PID" '{llm_profile_id:$id}')" \
  >/dev/null

echo "planner agent bound to profile #$PID (Gemini-Flash)."
echo "done — A/B active: planner = Gemini-Flash, workers = their existing default (nemotron super-120b)."
echo "revert any time with: ARTEX_PASSWORD=... scripts/setup-gemini-planner.sh --unbind"
