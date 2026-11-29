# Gemini-Flash planner (per-role model routing)

Artex enhancement #5. Run the **planner** agent on a free-tier **Gemini-Flash**
model while the **workers** stay on the default (nemotron super-120b) — an A/B
split on the reasoning seat. This is pure configuration: Artex already supports
per-agent model bindings (precedence: agent binding -> task -> global), so there
is no code change.

## How it works

Gemini's native API is not OpenAI-compatible, but Google exposes an
OpenAI-compatible endpoint that Artex's existing `openai`-format client speaks to
directly:

- Base URL: `https://generativelanguage.googleapis.com/v1beta/openai`
- Model: `gemini-flash-latest` (or `gemini-flash-lite-latest`, see below)
- Auth: `Authorization: Bearer <your Google AI Studio key>`

`scripts/setup-gemini-planner.sh` logs into the local Artex admin API, creates a
Gemini LLM profile (with `pool_exclude` so it is used only where bound), and
binds it to the `planner` agent. The workers are left untouched.

## Apply it

```bash
GEMINI_API_KEY='<your Google AI Studio key>' \
ARTEX_PASSWORD='<your Artex admin password>' \
scripts/setup-gemini-planner.sh
```

Optional overrides: `ARTEX_URL` (default `http://127.0.0.1:8787`),
`GEMINI_MODEL`, `PROFILE_NAME`.

Revert (planner follows the global/worker default again):

```bash
ARTEX_PASSWORD='<your Artex admin password>' \
scripts/setup-gemini-planner.sh --unbind
```

## Key handling

The Gemini key and the admin password are read **only** from the environment and
are never printed, logged, or placed in a URL. The key is sent once, in the
profile-create request body over the local API; Artex seals it per-column at
rest (AES, keyed by table+column), and only an `api_key_hint` (last 4) is ever
returned. Do not hardcode the key in the repo, `.env`-in-git, or anywhere it
would be committed.

## Model choice

`gemini-flash-latest` is frequently capacity-throttled on the free tier
(HTTP 503 "high demand"). If the planner stalls or errors intermittently, use
the lite variant, which validated as reliably available:

```bash
GEMINI_MODEL=gemini-flash-lite-latest ... scripts/setup-gemini-planner.sh
```

## Evaluating the A/B

After binding, start a task as usual and compare against a nemotron-planner run
on the same target: planner token cost (Gemini free vs nemotron), plan quality,
and whether the non-repeating multi-stage behaviour holds. The budget and
anti-circling work (adaptive budget, adaptive timeout, RSI lessons) applies
regardless of which model holds the planner seat.
