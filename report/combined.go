package report

// Combined multi-task report (#7): merges the findings of several tasks into one
// deliverable — an aggregate executive summary followed by every finding in a
// single list, each tagged with its source task/target and carrying the #6
// CVSS/CWE classification and #2 verifier status. Same-issue recurrences across
// tasks are conservatively deduped at render time; stored findings are never
// mutated. Reuses the existing SingleFindingMarkdown / FindingsCSV renderers.

import (
	"fmt"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/Autumn-27/artex/db"
)

// CombinedOpts controls the combined render.
type CombinedOpts struct {
	// Dedupe collapses exact recurrences of the same issue across tasks into one
	// entry (conservative — different scope/class stay separate). Default true via
	// the handler; the zero value is false, so callers set it explicitly.
	Dedupe bool
}

// combinedGroup is one rendered entry: a representative finding plus the other
// tasks the same issue was seen in (when deduping).
type combinedGroup struct {
	rep    db.DBFinding
	alsoIn []int64 // task ids of the other members (dedupe only)
}

// CombinedFindingsMarkdown renders the combined report: title, executive summary,
// then the full findings list (deduped when opts.Dedupe).
func CombinedFindingsMarkdown(tasks []db.TaskMeta, fs []db.DBFinding, opts CombinedOpts) string {
	now := time.Now()
	targetOf := taskTargets(tasks)

	var b strings.Builder
	b.WriteString("# Combined Vulnerability Report\n\n")
	fmt.Fprintf(&b, "- **Generated at**: %s\n", now.Format("2006-01-02 15:04:05"))
	fmt.Fprintf(&b, "- **Tasks**: %d\n\n", len(tasks))

	writeCombinedExecSummary(&b, tasks, fs, targetOf)

	b.WriteString("## Findings\n\n")
	if len(fs) == 0 {
		b.WriteString("_No findings across the selected tasks._\n")
		return b.String()
	}

	groups := buildCombinedGroups(fs, opts.Dedupe)
	for i, g := range groups {
		f := g.rep
		fmt.Fprintf(&b, "**Source:** task #%d (%s)\n\n", derefTaskID(f.TaskID), nz(targetOf[derefTaskID(f.TaskID)], "—"))
		if len(g.alsoIn) > 0 {
			parts := make([]string, 0, len(g.alsoIn))
			for _, tid := range g.alsoIn {
				parts = append(parts, fmt.Sprintf("task #%d (%s)", tid, nz(targetOf[tid], "—")))
			}
			fmt.Fprintf(&b, "**Also seen in:** %s\n\n", strings.Join(parts, ", "))
		}
		b.WriteString(SingleFindingMarkdown(&f, now))
		if i < len(groups)-1 {
			b.WriteString("\n---\n\n")
		}
	}
	return b.String()
}

// CombinedFindingsCSV renders every finding of the set as one flat CSV sheet,
// reusing the per-finding CSV row shape (which already carries a Task column and
// the CVSS/CWE columns from #6).
func CombinedFindingsCSV(tasks []db.TaskMeta, fs []db.DBFinding) ([]byte, error) {
	ptrs := make([]*db.DBFinding, len(fs))
	for i := range fs {
		ptrs[i] = &fs[i]
	}
	return FindingsCSV(ptrs), nil
}

// ---- executive summary ----

func writeCombinedExecSummary(b *strings.Builder, tasks []db.TaskMeta, fs []db.DBFinding, targetOf map[int64]string) {
	b.WriteString("## Executive summary\n\n")

	distinctTargets := map[string]bool{}
	for _, t := range tasks {
		if s := strings.TrimSpace(t.Target); s != "" {
			distinctTargets[strings.ToLower(s)] = true
		}
	}
	fmt.Fprintf(b, "- **Scope**: %d task(s) across %d target(s), %d finding(s) total.\n\n", len(tasks), len(distinctTargets), len(fs))

	// Per-task breakdown.
	byTask := map[int64][]db.DBFinding{}
	for _, f := range fs {
		id := derefTaskID(f.TaskID)
		byTask[id] = append(byTask[id], f)
	}
	b.WriteString("| Task | Target | Findings | Highest severity | Highest CVSS |\n")
	b.WriteString("| --- | --- | ---: | --- | ---: |\n")
	for _, t := range tasks {
		tf := byTask[t.ID]
		sev, cvss := "—", "—"
		if len(tf) > 0 {
			sev = nz(mostSevere(tf), "info")
			if hc := highestCVSS(tf); hc > 0 {
				cvss = trimFloat(hc)
			}
		}
		fmt.Fprintf(b, "| #%d | %s | %d | %s | %s |\n", t.ID, mdCell(nz(t.Target, "—")), len(tf), sev, cvss)
	}
	b.WriteString("\n")

	// Aggregate severity counts.
	counts := map[string]int{}
	for _, f := range fs {
		counts[strings.ToLower(strings.TrimSpace(f.Severity))]++
	}
	b.WriteString("- **Severity totals**: ")
	segs := []string{}
	for _, s := range []string{"critical", "high", "medium", "low"} {
		segs = append(segs, fmt.Sprintf("%s %d", capFirst(s), counts[s]))
	}
	b.WriteString(strings.Join(segs, " · "))
	b.WriteString("\n")

	if hc := highestCVSS(fs); hc > 0 {
		fmt.Fprintf(b, "- **Highest CVSS**: %s\n", trimFloat(hc))
	}

	// Top CWEs.
	if top := topCWEs(fs, 10); len(top) > 0 {
		parts := make([]string, 0, len(top))
		for _, c := range top {
			parts = append(parts, fmt.Sprintf("%s (%d)", c.id, c.n))
		}
		fmt.Fprintf(b, "- **Top CWEs**: %s\n", strings.Join(parts, ", "))
	}
	b.WriteString("\n")
}

// ---- grouping / dedupe ----

func buildCombinedGroups(fs []db.DBFinding, dedupe bool) []combinedGroup {
	var groups []combinedGroup
	if !dedupe {
		groups = make([]combinedGroup, 0, len(fs))
		for _, f := range fs {
			groups = append(groups, combinedGroup{rep: f})
		}
		sortGroups(groups)
		return groups
	}
	// Group by the conservative dedupe key; pick the strongest representative.
	order := []string{}
	byKey := map[string][]db.DBFinding{}
	for _, f := range fs {
		k := dedupeKey(f)
		if _, ok := byKey[k]; !ok {
			order = append(order, k)
		}
		byKey[k] = append(byKey[k], f)
	}
	for _, k := range order {
		members := byKey[k]
		repIdx := 0
		for i := 1; i < len(members); i++ {
			if strongerFinding(members[i], members[repIdx]) {
				repIdx = i
			}
		}
		rep := members[repIdx]
		var alsoIn []int64
		seen := map[int64]bool{derefTaskID(rep.TaskID): true}
		for i, m := range members {
			if i == repIdx {
				continue
			}
			tid := derefTaskID(m.TaskID)
			if !seen[tid] {
				seen[tid] = true
				alsoIn = append(alsoIn, tid)
			}
		}
		sort.Slice(alsoIn, func(i, j int) bool { return alsoIn[i] < alsoIn[j] })
		groups = append(groups, combinedGroup{rep: rep, alsoIn: alsoIn})
	}
	sortGroups(groups)
	return groups
}

// dedupeKey is conservative: same CWE (or class when no CWE) + same normalized
// name + same affected scope (the finding's asset set). Any difference keeps the
// findings separate, so distinct endpoints/classes never over-merge.
func dedupeKey(f db.DBFinding) string {
	cls := strings.TrimSpace(f.CWE)
	if cls == "" {
		cls = f.VulnClass
	}
	return strings.ToLower(collapseWS(cls)) + "|" + strings.ToLower(collapseWS(findingTitle(&f))) + "|" + scopeKey(f)
}

// scopeKey derives the affected-scope component from the finding's asset set
// (sorted, deduped). Different assets → different scope → not merged.
func scopeKey(f db.DBFinding) string {
	ids := append([]int64(nil), f.AssetIDs...)
	sort.Slice(ids, func(i, j int) bool { return ids[i] < ids[j] })
	parts := make([]string, 0, len(ids))
	var last int64 = -1
	for _, id := range ids {
		if id == last {
			continue
		}
		last = id
		parts = append(parts, strconv.FormatInt(id, 10))
	}
	return strings.Join(parts, ",")
}

// strongerFinding reports whether a is a better representative than b: more
// severe, then higher CVSS, then verified over not.
func strongerFinding(a, b db.DBFinding) bool {
	ra, rb := sevRank[strings.ToLower(a.Severity)], sevRank[strings.ToLower(b.Severity)]
	if ra != rb {
		return ra < rb
	}
	if a.CVSSScore != b.CVSSScore {
		return a.CVSSScore > b.CVSSScore
	}
	return a.VerificationStatus == db.VerificationVerified && b.VerificationStatus != db.VerificationVerified
}

// sortGroups orders entries by severity desc, then CVSS desc, then task id.
func sortGroups(groups []combinedGroup) {
	sort.SliceStable(groups, func(i, j int) bool {
		a, b := groups[i].rep, groups[j].rep
		ra, rb := sevRank[strings.ToLower(a.Severity)], sevRank[strings.ToLower(b.Severity)]
		if ra != rb {
			return ra < rb
		}
		if a.CVSSScore != b.CVSSScore {
			return a.CVSSScore > b.CVSSScore
		}
		return derefTaskID(a.TaskID) < derefTaskID(b.TaskID)
	})
}

// ---- small helpers ----

func taskTargets(tasks []db.TaskMeta) map[int64]string {
	m := make(map[int64]string, len(tasks))
	for _, t := range tasks {
		m[t.ID] = t.Target
	}
	return m
}

func derefTaskID(p *int64) int64 {
	if p == nil {
		return 0
	}
	return *p
}

func mostSevere(fs []db.DBFinding) string {
	best := ""
	bestRank := 1 << 30
	for _, f := range fs {
		if r := sevRank[strings.ToLower(f.Severity)]; r < bestRank {
			bestRank = r
			best = f.Severity
		}
	}
	return best
}

func highestCVSS(fs []db.DBFinding) float64 {
	var hi float64
	for _, f := range fs {
		if f.CVSSScore > hi {
			hi = f.CVSSScore
		}
	}
	return hi
}

type cweCount struct {
	id string
	n  int
}

func topCWEs(fs []db.DBFinding, limit int) []cweCount {
	counts := map[string]int{}
	order := []string{}
	for _, f := range fs {
		c := strings.TrimSpace(f.CWE)
		if c == "" {
			continue
		}
		if _, ok := counts[c]; !ok {
			order = append(order, c)
		}
		counts[c]++
	}
	out := make([]cweCount, 0, len(order))
	for _, c := range order {
		out = append(out, cweCount{id: c, n: counts[c]})
	}
	sort.SliceStable(out, func(i, j int) bool {
		if out[i].n != out[j].n {
			return out[i].n > out[j].n
		}
		return out[i].id < out[j].id
	})
	if limit > 0 && len(out) > limit {
		out = out[:limit]
	}
	return out
}

func collapseWS(s string) string { return strings.Join(strings.Fields(s), " ") }

// capFirst upper-cases the first letter (ASCII) of a lower-case label.
func capFirst(s string) string {
	if s == "" {
		return s
	}
	return strings.ToUpper(s[:1]) + s[1:]
}

// mdCell makes a value safe inside a Markdown table cell.
func mdCell(s string) string {
	s = strings.ReplaceAll(s, "|", "\\|")
	return strings.ReplaceAll(s, "\n", " ")
}

// trimFloat renders a CVSS score without a trailing ".0".
func trimFloat(v float64) string { return strconv.FormatFloat(v, 'g', -1, 64) }
