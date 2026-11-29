package server

import (
	"context"
	"log"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/llmrec"
)

// Hierarchical run budgets (agent/budget.go), off unless an ARTEX_*_BUDGET_* env
// var is set. Every helper here is a no-op when budgetFor returns nil.

// budgetFor returns the task's budget ledger, created on first use from the env;
// nil when no budget is configured (passthrough).
func (e *Engine) budgetFor(taskID string) *agent.BudgetLedger {
	if v, ok := e.budgets.Load(taskID); ok {
		return v.(*agent.BudgetLedger)
	}
	task, intent := agent.BudgetsFromEnv()
	created := agent.NewBudgetLedger(task, intent)
	// Adaptive soft-backstop (#3), off unless ARTEX_ADAPTIVE_BUDGET is set: the
	// soft task cap becomes a backstop that budgetStop may extend toward the hard
	// ceiling while the task stays productive. A nil ledger means no budget at all.
	if created != nil {
		if enabled, hard := agent.AdaptiveFromEnv(task); enabled {
			created.EnableAdaptive(task, hard)
		}
	}
	e.seedBudget(taskID, created)
	v, loaded := e.budgets.LoadOrStore(taskID, created)
	if loaded {
		return v.(*agent.BudgetLedger)
	}
	return created
}

// seedBudget rebuilds spent tokens and turns from llm_usage for every new
// ledger. budgetFor calls it on first use, and again after resetSettledRun or
// StopTask deletes the ledger in this same process. The in-memory sink runs
// before the row is inserted, so a call that happens after this seed is
// counted once. A nil ledger means no budget is configured and nothing is read.
// The restore does not rebuild per-worker averages, so the next worker estimate
// starts from the defaults until a worker finishes against this ledger.
func (e *Engine) seedBudget(taskID string, ledger *agent.BudgetLedger) {
	if ledger == nil || e == nil || e.m == nil || e.m.pg == nil || taskID == "" {
		return
	}
	tokens, turns, err := e.m.pg.TaskLLMSpend(taskID)
	if err != nil {
		log.Printf("[budget] task %s: cannot restore spend from llm_usage: %v", taskID, err)
		return
	}
	if tokens == 0 && turns == 0 {
		return
	}
	ledger.RestoreSpend(agent.Spend{Tokens: tokens, Turns: turns})
	log.Printf("[budget] task %s restored %d tokens / %d turns from llm_usage", taskID, tokens, turns)
}

// budgetStop is the enforcement point of a planner round: it logs the remaining
// budget and, once no worker can be dispatched any more, starts the forced
// wrap-up (exactly once: the settle sequence with the budget words) and reports
// that the normal round must not run. ctx is the planner loop's context.
func (e *Engine) budgetStop(ctx context.Context, t *Task) bool {
	l := e.budgetFor(t.ID)
	if l == nil {
		return false
	}
	st := l.State()
	log.Printf("[budget] task %s planner round: %s", t.ID, st.Line())
	if st.Dispatch {
		return false
	}
	// Adaptive soft-backstop (#3): the soft cap is reached. Before forcing wrap-up,
	// if the task is still productive (a new finding since the last check) and not
	// circling, extend the task cap by one soft increment toward the hard ceiling
	// and keep going. Circling, no new findings, or the hard ceiling reached all
	// fall through to the unchanged forced-wrap-up path below. Off unless adaptive.
	if l.Adaptive() {
		findingNodes, _ := t.Store.ListByKind(db.KindFinding, 1000)
		intentNodes, _ := t.Store.ListByKind(db.KindIntent, 300)
		var done []*db.Node
		for _, n := range intentNodes {
			switch n.State {
			case "done", "blocked", "exhausted":
				done = append(done, n)
			}
		}
		circling := agent.HasStagnation(done, findingNodes)
		progressing := l.ProgressSince(int64(len(findingNodes)))
		if !circling && progressing && l.TryExtend(l.SoftTask()) {
			st = l.State()
			log.Printf("[budget] task %s soft backstop reached but task is productive (findings=%d) and not circling; extending task budget to %s (hard ceiling %s)",
				t.ID, len(findingNodes), st.Task, l.HardTask())
			if st.Dispatch {
				return false
			}
		}
	}
	if l.BeginWrapup() {
		log.Printf("[budget] task %s cannot afford another worker (estimate %d tokens / %d turns), forced wrap-up",
			t.ID, st.Estimate.Tokens, st.Estimate.Turns)
		e.settleTask(ctx, t, true)
	}
	return true
}

// taskProductiveNotCircling reports the task's current finding count and whether
// it is circling — the same signal the adaptive budget uses. Shared by the
// adaptive-timeout backstop.
func (e *Engine) taskProductiveNotCircling(t *Task) (findings int, circling bool) {
	findingNodes, _ := t.Store.ListByKind(db.KindFinding, 1000)
	intentNodes, _ := t.Store.ListByKind(db.KindIntent, 300)
	var done []*db.Node
	for _, n := range intentNodes {
		switch n.State {
		case "done", "blocked", "exhausted":
			done = append(done, n)
		}
	}
	return len(findingNodes), agent.HasStagnation(done, findingNodes)
}

// budgetRoundCtx attaches a planner round's budget (the one-line remaining
// budget, the wrap-up flag) and meters the round's own calls into the task.
func (e *Engine) budgetRoundCtx(ctx context.Context, t *Task, wrapup bool) context.Context {
	l := e.budgetFor(t.ID)
	if l == nil {
		return ctx
	}
	ctx = agent.WithBudgetRound(ctx, agent.BudgetRound{Line: l.State().Line(), WrapUp: wrapup})
	return llmrec.WithUsageSink(ctx, l.Record)
}

// budgetBlocksClaim reports whether a worker must not claim a new intent: the
// remaining task budget is below one worker's cost estimate, or the wrap-up started.
func (e *Engine) budgetBlocksClaim(taskID string) bool {
	l := e.budgetFor(taskID)
	return l != nil && !l.State().Dispatch
}

// budgetIntent opens the meter of one worker run: ctx meters its calls and
// clamps its turns; the returned meter feeds the tool hook. nil = no budget.
func (e *Engine) budgetIntent(ctx context.Context, taskID string) (context.Context, *agent.IntentMeter) {
	l := e.budgetFor(taskID)
	if l == nil {
		return ctx, nil
	}
	m := l.StartIntent()
	return llmrec.WithUsageSink(agent.WithIntentMeter(ctx, m), m.Record), m
}
