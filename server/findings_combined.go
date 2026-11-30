package server

import (
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/Autumn-27/artex/report"
)

const combinedExportMaxTasks = 100

// findingsCombinedExport serves a combined multi-task report (#7) as Markdown or
// CSV, under the same auth middleware as the per-task findings export.
//
//	GET /api/exploration/findings/combined-export?task_ids=1,2,5&format=md|csv[&dedupe=true]
func (s *Server) findingsCombinedExport(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	q := r.URL.Query()
	ids, err := parseTaskIDList(q.Get("task_ids"))
	if err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	if len(ids) == 0 {
		writeErr(w, 400, "task_ids is required (comma-separated task ids)")
		return
	}
	if len(ids) > combinedExportMaxTasks {
		writeErr(w, 400, fmt.Sprintf("too many tasks (max %d)", combinedExportMaxTasks))
		return
	}
	format := q.Get("format")
	if format == "" {
		format = "md"
	}
	// dedupe defaults ON; an explicit false/0/no turns it off.
	dedupe := true
	if d := strings.ToLower(strings.TrimSpace(q.Get("dedupe"))); d == "0" || d == "false" || d == "no" {
		dedupe = false
	}

	tasks, err := pg.GetTasksMeta(ids)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	fs, err := pg.ListFindingsForTasks(ids)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}

	stamp := time.Now().Format("20060102-150405")
	switch format {
	case "md", "md-single", "markdown":
		w.Header().Set("Content-Type", "text/markdown; charset=utf-8")
		w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="artex-combined-report-%s.md"`, stamp))
		_, _ = w.Write([]byte(report.CombinedFindingsMarkdown(tasks, fs, report.CombinedOpts{Dedupe: dedupe})))
	case "csv":
		data, cerr := report.CombinedFindingsCSV(tasks, fs)
		if cerr != nil {
			writeErr(w, 500, cerr.Error())
			return
		}
		w.Header().Set("Content-Type", "text/csv; charset=utf-8")
		w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="artex-combined-report-%s.csv"`, stamp))
		_, _ = w.Write(data)
	default:
		writeErr(w, 400, "format must be md or csv")
	}
}

// parseTaskIDList parses a comma-separated list of positive int64 task ids,
// deduped, preserving first-seen order.
func parseTaskIDList(s string) ([]int64, error) {
	var out []int64
	seen := map[int64]bool{}
	for _, part := range strings.Split(s, ",") {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		id, err := strconv.ParseInt(part, 10, 64)
		if err != nil || id <= 0 {
			return nil, fmt.Errorf("bad task id: %q", part)
		}
		if !seen[id] {
			seen[id] = true
			out = append(out, id)
		}
	}
	return out, nil
}
