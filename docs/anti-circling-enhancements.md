# Anti-circling enhancements

Addresses the planner "circling" observed on the SSRF-box task (#5): ~427 LLM calls
re-dispatching semantically-identical intents (internal-admin credential brute-force
through the SSRF proxy) that each recorded an "exhausted" fact, with no stop.

Root cause (evidence): the planner prompt *already* forbids this —
`agent/planner.go:464–473` says "re-emitting an existing intent in different wording is
a serious error" and "at most one re-examination per negative direction." The free
Nemotron model simply did not comply. So the primary lever is model/compliance plus
backstops; the code hardening is secondary.

## Status

| # | Change | Type | State | Activation |
|---|--------|------|-------|-----------|
| 4 | Run-budget backstops | config (`.env`) | **Done** | container restart |
| 5 | RSI lessons (anti-circling + stateful-SSRF) | data (DB) + config | **Done** | restart (`ARTEX_RSI_LESSONS=inject`) |
| 1 | Stronger planner model | config or code | **Needs decision** | live (DB profile) or rebuild |
| 2 | Abandon-goal escape | code | **Spec'd below** | rebuild |
| 3 | Re-examination dedupe guard | code | **Spec'd below** | rebuild |

## #4 — Run-budget backstops (DONE)

`.env` (forwarded by `docker-compose.yml`):
```
ARTEX_TASK_BUDGET_TOKENS=25000000     # whole-task runaway cap (~2x a full Juice Shop run)
ARTEX_INTENT_BUDGET_TOKENS=600000     # one worker-run cap (~12x the ~50k typical)
```
Mechanism: `agent/budget.go` `BudgetsFromEnv()`. When exhausted, the engine forces one
wrap-up planner round ("make the final judgment, do not generate new intents"). Pure
backstop — tune up for larger targets. Takes effect on `docker compose up -d`.

## #5 — RSI lessons (DONE)

Two global `adopted` rows added to `rsi_lessons` (ids 1–2): an **anti-circling caution**
(stop re-dispatching failed directions; pivot / ask_operator / stop) and a
**stateful-SSRF caution** (carry the Set-Cookie session through the proxy; check whether
an internal endpoint is reachable without auth). Injected into planner/worker prompts via
`server/lessons.go` when `ARTEX_RSI_LESSONS=inject` (set in `.env`; off by default).
Selection: `db/lessons.go TaskLessons` (status <> retired, global scope). Needs restart.

## #1 — Stronger planner model (DECISION NEEDED)

Artex binds the planner AND workers to the same task profile (`server/manager.go:54`,
"LLM profile to run this task's planner/worker"); only the **judge** role has its own
(`server/intercept.go:72 judgeProvider`). So two options:

- **Config (live, no rebuild):** create a new `llm_profiles` row pointing at a stronger
  *free* NIM model and set it active / pin it to the task. The whole task (planner +
  workers) then uses it — more tokens on workers, but $0 on NIM. Candidate free models
  on `integrate.api.nvidia.com`: `meta/llama-3.3-70b-instruct`,
  `deepseek-ai/deepseek-r1`, `nvidia/llama-3.1-nemotron-70b-instruct`. **Pick one.**
- **Code:** add a planner-specific profile resolver mirroring `judgeProvider` so only the
  planner upgrades. Cleaner token-wise, but a rebuild.

## #2 — Abandon-goal escape (SPEC)

Problem: `agent/planner.go:464` hard-floor forces ≥1 intent whenever a goal is unmet and
nothing is running; the only terminal states are `prove_goal` (met) or budget exhaustion.
When genuinely stuck, the design *pushes* a re-emit.

Plan:
1. Add a terminal goal state `abandoned` alongside `met` in the node-state model
   (where `prove_goal` sets met — see `agent/finding_workflow.go:81` and the goal/node
   state field in `db/`).
2. New planner tool `abandon_goal(goal_id, reason, evidence_ids[])` in `agent/tools.go`
   (near `prove_goal`, tools.go:1398): requires ≥1 evidence fact showing the approaches
   were tried; marks the goal `abandoned`.
3. Task-completion: treat "all goals terminal (met **or** abandoned)" as task done
   (the completion path driven by `prove_goal` today).
4. Relax the hard-floor (`plannerRoundInput`/`plannerSituational`, planner.go:169/447)
   so an abandoned goal does not demand a new intent.
5. Register the tool in `agent/toolrag.go:32` and the planner prompt's tool list.

Risk: touches the goal state machine + completion → needs `go test ./agent/... ./server/...`
and an integration run before deploy.

## #3 — Re-examination dedupe guard (SPEC)

Make the prompt rule "at most one re-examination per negative direction" mechanical.

Plan (lowest-risk variant): per-goal no-progress guard in the engine's planner-round
context (`server/engine.go` ~1016, where `budgetRoundCtx`/`plannerGateContext` is built).
Track, per goal, consecutive planner rounds with no new fact/finding and no frontier
growth; once it exceeds K (e.g. 3), append a hard directive to that round's context:
"No progress for N rounds on goal X — do NOT dispatch another variation; pivot to a
fundamentally different technique, call ask_operator, or abandon_goal." This is additive
(only appends a directive under a condition) → low regression risk. A stronger variant
rejects a new `add_intent` whose normalized summary + asset set matches an already-failed
direction (needs a similarity measure; higher false-positive risk — defer).

## Recommended rollout

1. Restart to activate #4 + #5. Set #1 to a stronger free model (config path) — **this is
   the real fix per the evidence**. Re-run the SSRF box.
2. Only if circling persists, implement #2 + #3 (code) with `go test` + an integration run,
   then rebuild. (Rebuild has a history of the isolation self-test crash-looping on this
   Windows host — verify the self-test passes after rebuild.)
