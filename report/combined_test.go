package report

import (
	"strings"
	"testing"

	"github.com/Autumn-27/artex/db"
)

// Enhancement #7: combined multi-task report.

func i64p(v int64) *int64 { return &v }

func TestCombinedExecSummaryAcrossTasks(t *testing.T) {
	tasks := []db.TaskMeta{{ID: 1, Target: "app-a.example"}, {ID: 2, Target: "app-b.example"}}
	fs := []db.DBFinding{
		{ID: 10, TaskID: i64p(1), Name: "SQL injection", Severity: "critical", CVSSScore: 9.8},
		{ID: 11, TaskID: i64p(1), Name: "Reflected XSS", Severity: "high"},
		{ID: 12, TaskID: i64p(2), Name: "Open redirect", Severity: "medium"},
	}
	out := CombinedFindingsMarkdown(tasks, fs, CombinedOpts{Dedupe: false})

	if !strings.Contains(out, "**Tasks**: 2") {
		t.Errorf("exec summary should report 2 tasks:\n%s", out)
	}
	if !strings.Contains(out, "2 task(s) across 2 target(s), 3 finding(s) total") {
		t.Errorf("scope line wrong:\n%s", out)
	}
	if !strings.Contains(out, "Critical 1 · High 1 · Medium 1 · Low 0") {
		t.Errorf("severity totals wrong:\n%s", out)
	}
	if !strings.Contains(out, "Highest CVSS**: 9.8") {
		t.Errorf("highest CVSS missing:\n%s", out)
	}
	// Per-task rows.
	if !strings.Contains(out, "| #1 | app-a.example | 2 |") {
		t.Errorf("task #1 row wrong:\n%s", out)
	}
	if !strings.Contains(out, "| #2 | app-b.example | 1 |") {
		t.Errorf("task #2 row wrong:\n%s", out)
	}
}

func TestCombinedDedupeMergesSameIssue(t *testing.T) {
	tasks := []db.TaskMeta{{ID: 1, Target: "app-a"}, {ID: 2, Target: "app-b"}}
	fs := []db.DBFinding{
		{ID: 20, TaskID: i64p(1), Name: "SSRF to metadata", VulnClass: "ssrf", CWE: "CWE-918", Severity: "high"},
		{ID: 21, TaskID: i64p(2), Name: "SSRF to metadata", VulnClass: "ssrf", CWE: "CWE-918", Severity: "high"},
	}

	// Deduped: one entry, with an "Also seen in" referencing the other task.
	merged := CombinedFindingsMarkdown(tasks, fs, CombinedOpts{Dedupe: true})
	if got := strings.Count(merged, "**Source:** task #"); got != 1 {
		t.Errorf("deduped output should have exactly ONE finding entry, got %d:\n%s", got, merged)
	}
	if !strings.Contains(merged, "**Also seen in:**") || !strings.Contains(merged, "task #2 (app-b)") {
		t.Errorf("merged entry should note the other task:\n%s", merged)
	}

	// Not deduped: both entries present.
	both := CombinedFindingsMarkdown(tasks, fs, CombinedOpts{Dedupe: false})
	if got := strings.Count(both, "**Source:** task #"); got != 2 {
		t.Errorf("non-deduped output should have TWO entries, got %d:\n%s", got, both)
	}
	if strings.Contains(both, "**Also seen in:**") {
		t.Errorf("non-deduped output should not merge:\n%s", both)
	}
}

func TestCombinedPreservesClassificationAndVerification(t *testing.T) {
	tasks := []db.TaskMeta{{ID: 5, Target: "api.example"}}
	fs := []db.DBFinding{{
		ID: 30, TaskID: i64p(5), Name: "Blind SQLi in search", Severity: "critical",
		Summary: "boolean-based blind SQLi", Evidence: "1=1 vs 1=2 divergence",
		CVSSVector: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", CVSSScore: 9.8,
		CWE: "CWE-89", PoELevel: 3, VerificationStatus: "verified",
	}}
	out := CombinedFindingsMarkdown(tasks, fs, CombinedOpts{Dedupe: true})
	if !strings.Contains(out, "- **CVSS**: 9.8 (CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H)") {
		t.Errorf("CVSS classification not carried through:\n%s", out)
	}
	if !strings.Contains(out, "- **CWE**: CWE-89") {
		t.Errorf("CWE not carried through:\n%s", out)
	}
	if !strings.Contains(out, "Verification**: Verified") {
		t.Errorf("verifier status not carried through:\n%s", out)
	}
	if !strings.Contains(out, "**Source:** task #5 (api.example)") {
		t.Errorf("source tag missing:\n%s", out)
	}
}

func TestCombinedEmptyAndNoFindings(t *testing.T) {
	// Fully empty: no panic, clean "no findings".
	out := CombinedFindingsMarkdown(nil, nil, CombinedOpts{Dedupe: true})
	if !strings.Contains(out, "_No findings across the selected tasks._") {
		t.Errorf("empty set should render a clean no-findings notice:\n%s", out)
	}

	// Tasks present but zero findings: per-task rows still render with 0.
	tasks := []db.TaskMeta{{ID: 1, Target: "a"}, {ID: 2, Target: "b"}}
	out2 := CombinedFindingsMarkdown(tasks, []db.DBFinding{}, CombinedOpts{Dedupe: true})
	if !strings.Contains(out2, "| #1 | a | 0 |") || !strings.Contains(out2, "| #2 | b | 0 |") {
		t.Errorf("zero-finding tasks should still list rows:\n%s", out2)
	}
	if !strings.Contains(out2, "_No findings across the selected tasks._") {
		t.Errorf("no-findings notice expected:\n%s", out2)
	}

	// CSV of an empty set: header only, no panic.
	csv, err := CombinedFindingsCSV(tasks, nil)
	if err != nil {
		t.Fatalf("CombinedFindingsCSV empty: %v", err)
	}
	if !strings.Contains(string(csv), "CVSS Score") {
		t.Errorf("CSV should still have the header row:\n%s", string(csv))
	}
}
