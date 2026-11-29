package report

import (
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/artex/db"
)

// Enhancement #6: CVSS v3.1 + CWE classification surfaces in the exports.

func TestSingleFindingMarkdownRendersClassification(t *testing.T) {
	f := &db.DBFinding{
		ID:         7,
		Name:       "SSRF to internal metadata",
		Severity:   "critical",
		Summary:    "An authenticated SSRF reaches the internal metadata service.",
		Evidence:   "gopher payload returned the internal flag",
		CVSSVector: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H",
		CVSSScore:  10,
		CWE:        "CWE-918",
	}
	out := SingleFindingMarkdown(f, time.Now())
	if !strings.Contains(out, "- **CVSS**: 10 (CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H)") {
		t.Errorf("CVSS bullet missing from SingleFindingMarkdown:\n%s", out)
	}
	if !strings.Contains(out, "- **CWE**: CWE-918") {
		t.Errorf("CWE bullet missing from SingleFindingMarkdown:\n%s", out)
	}
}

func TestSingleFindingMarkdownNoClassificationWhenUnset(t *testing.T) {
	f := &db.DBFinding{ID: 8, Name: "unclassified", Severity: "low", Summary: "s", Evidence: "e"}
	out := SingleFindingMarkdown(f, time.Now())
	if strings.Contains(out, "**CVSS**") || strings.Contains(out, "**CWE**") {
		t.Errorf("unclassified finding should render no CVSS/CWE bullets:\n%s", out)
	}
}

func TestFindingsCSVHasClassificationColumns(t *testing.T) {
	f := &db.DBFinding{
		ID:         9,
		Name:       "SQLi in search",
		Severity:   "high",
		CVSSVector: "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N",
		CVSSScore:  7.1,
		CWE:        "CWE-89",
	}
	csv := string(FindingsCSV([]*db.DBFinding{f}))
	for _, want := range []string{"CVSS Score", "CVSS Vector", "CWE", "7.1", "CWE-89", "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N"} {
		if !strings.Contains(csv, want) {
			t.Errorf("FindingsCSV missing %q:\n%s", want, csv)
		}
	}
}
