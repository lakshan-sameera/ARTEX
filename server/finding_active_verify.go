package server

import (
	"context"
	"fmt"
	"io"
	"log"
	"os"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/traffic"
)

// Active auto-verifier (#2). For an unverified finding that has a re-runnable
// bound PoC request, re-execute that request through the recording proxy (carrying
// session state via the #1 layer) and, if the finding's recorded evidence markers
// reproduce in the fresh response, promote verification_status to "verified".
// Env-gated by ARTEX_AUTO_VERIFY (default ON); runs once per task at settle.
//
// It never downgrades a passing finding to a worse-than-unverified state and only
// writes a verification row when it actually re-ran: the "nothing to re-run" cases
// (no PoC bound, no proxy, no recorded markers) leave the finding untouched.

const (
	autoVerifyMaxFindings  = 50
	autoVerifyBatchTimeout = 3 * time.Minute
	// Cap on the reconstructed PoC request body we re-send; larger bodies are sent
	// truncated (the proxy also enforces its own replay body limit).
	autoVerifyMaxReqBody = 2 << 20
)

// Notes returned by activeVerifyFinding that mean "not actually re-run", so the
// batch summary does not count them as re-runnable attempts.
const (
	verifyNoteNoPoC    = "no re-runnable PoC request bound"
	verifyNoteNoProxy  = "no recording proxy"
	verifyNoteNoQuotes = "no recorded evidence markers to confirm against"
)

// autoVerifyEnabled reports the ARTEX_AUTO_VERIFY switch. Default ON; disabled only
// by an explicit "0"/"false"/"off"/"no".
func autoVerifyEnabled() bool {
	switch strings.ToLower(strings.TrimSpace(os.Getenv("ARTEX_AUTO_VERIFY"))) {
	case "0", "false", "off", "no":
		return false
	}
	return true
}

// autoVerifyTaskFindings re-verifies a task's unverified findings at task end. It
// runs at most once per task id (process-wide, deduping the several terminal
// transitions of one task end), in its own bounded goroutine, and is fully
// non-fatal: every error is logged, never surfaced, and settle never waits on it.
// No-op when disabled or when there is no DB.
func (s *Server) autoVerifyTaskFindings(taskID string) {
	if !autoVerifyEnabled() || s == nil || s.m == nil || s.m.pg == nil || strings.TrimSpace(taskID) == "" {
		return
	}
	if _, loaded := s.autoVerified.LoadOrStore(taskID, true); loaded {
		return // already handled for this task end
	}
	go func() {
		ctx, cancel := context.WithTimeout(s.ctx, autoVerifyBatchTimeout)
		defer cancel()
		findings, err := s.m.pg.ListFindingsFiltered(db.FindingFilter{
			TaskID:             taskID,
			VerificationStatus: db.VerificationUnverified,
		}, autoVerifyMaxFindings)
		if err != nil {
			log.Printf("[verify] task %s: cannot list unverified findings: %v", taskID, err)
			return
		}
		verified, attempted := 0, 0
		for _, f := range findings {
			if ctx.Err() != nil {
				break
			}
			status, note, verr := s.activeVerifyFinding(ctx, f.ID)
			if verr != nil {
				log.Printf("[verify] task %s finding %d: %v", taskID, f.ID, verr)
				continue
			}
			// Count only findings we actually re-ran: a "verified" verdict, or an
			// "unverified" one carrying the re-run note (not the no-PoC sentinel). Every
			// other outcome (no proxy, no markers, could not reconstruct or re-send)
			// returns not_assessed / no-PoC and is skipped, not counted.
			switch {
			case status == db.VerificationVerified:
				attempted++
				verified++
			case status == db.VerificationUnverified && note != verifyNoteNoPoC:
				attempted++ // re-ran, markers did not reproduce
			}
		}
		log.Printf("[verify] task %s: verified %d/%d re-runnable findings", taskID, verified, attempted)
	}()
}

// activeVerifyFinding re-runs one finding's bound PoC and re-checks its recorded
// evidence markers. It returns the resulting verification status and a note.
// It only persists a verification row when it actually re-ran the PoC (steps 7-8);
// the "nothing to re-run" early returns change nothing.
func (s *Server) activeVerifyFinding(ctx context.Context, findingID int64) (status, note string, err error) {
	// 1. Pick a re-runnable snapshot: proof > supporting > baseline (never a prior
	//    "verification" exchange — that would be circular).
	tr, err := s.m.pg.GetFindingTraffic(ctx, findingID)
	if err != nil {
		return db.VerificationNotAssessed, "binding read error: " + err.Error(), err
	}
	snap, ok := pickReRunnableSnapshot(tr)
	if !ok {
		return db.VerificationUnverified, verifyNoteNoPoC, nil
	}
	// 3. Need the recording proxy to re-send (and capture) the request.
	if s.m.traffic == nil {
		return db.VerificationNotAssessed, verifyNoteNoProxy, nil
	}
	// 2. Reconstruct the replay request from the snapshot.
	req, rerr := s.reconstructReplayRequest(snap)
	if rerr != nil {
		return db.VerificationNotAssessed, "cannot reconstruct PoC request: " + rerr.Error(), nil
	}
	// The finding's task id scopes the verify session (its own fresh session name).
	f, ferr := s.m.pg.GetFinding(findingID)
	if ferr != nil {
		return db.VerificationNotAssessed, "finding read error: " + ferr.Error(), ferr
	}
	if f == nil {
		return db.VerificationNotAssessed, "finding not found", nil
	}
	var taskID int64
	if f.TaskID != nil {
		taskID = *f.TaskID
	}
	// 5. Need recorded markers to confirm against; never guess.
	quotes, qerr := s.m.pg.GetFindingEvidenceQuotes(findingID)
	if qerr != nil {
		return db.VerificationNotAssessed, "evidence markers read error: " + qerr.Error(), qerr
	}
	checked := qualifyingQuotes(quotes)
	if len(checked) == 0 {
		return db.VerificationNotAssessed, verifyNoteNoQuotes, nil
	}
	// 4. Re-run through the session layer (carries cookies/auth/CSRF; follows a
	//    login redirect chain).
	res, serr := s.m.traffic.ReplaySession(ctx, traffic.SessionRequest{
		Key:             traffic.SessionKey{TaskID: taskID, Name: fmt.Sprintf("verify-%d", findingID)},
		ReplayRequest:   req,
		FollowRedirects: true,
	})
	if serr != nil {
		return db.VerificationNotAssessed, "PoC re-run failed: " + serr.Error(), nil
	}
	freshBody := normalizeEvidenceText(responseBodyFromRaw(res.Raw))
	// 6-7. Every qualifying marker must reproduce in the fresh response body, using
	//      the SAME normalization + substring check as the passive gate.
	for _, q := range checked {
		nq := normalizeEvidenceText(q)
		if nq == "" || !strings.Contains(freshBody, nq) {
			note = "re-run did not reproduce marker: " + shortQuote(q)
			perr := s.m.pg.SetFindingVerification(findingID, db.VerificationUnverified, f.PoELevel, note)
			return db.VerificationUnverified, note, perr
		}
	}
	// 8. All markers reproduced -> verified; lift POE to at least L3.
	poe := f.PoELevel
	if poe < verificationMinPOE {
		poe = verificationMinPOE
	}
	note = fmt.Sprintf("actively re-verified: PoC re-run reproduced all %d evidence markers", len(checked))
	perr := s.m.pg.SetFindingVerification(findingID, db.VerificationVerified, poe, note)
	return db.VerificationVerified, note, perr
}

// qualifyingQuotes keeps only quotes long enough to prove something, matching the
// passive gate's verificationMinQuoteRunes threshold on the normalized text.
func qualifyingQuotes(quotes []string) []string {
	var out []string
	for _, q := range quotes {
		if utf8.RuneCountInString(normalizeEvidenceText(q)) >= verificationMinQuoteRunes {
			out = append(out, q)
		}
	}
	return out
}

// pickReRunnableSnapshot returns the first bound snapshot with a usable request,
// preferring proof, then supporting, then baseline. A "verification"-role binding
// is never chosen (re-running a prior verify exchange proves nothing).
func pickReRunnableSnapshot(tr *db.FindingTraffic) (db.TrafficEvidenceSnapshot, bool) {
	if tr == nil {
		return db.TrafficEvidenceSnapshot{}, false
	}
	pick := func(role string) (db.TrafficEvidenceSnapshot, bool) {
		for _, b := range tr.Bindings {
			if b.Role == role && snapshotHasRequest(b.Snapshot) {
				return b.Snapshot, true
			}
		}
		return db.TrafficEvidenceSnapshot{}, false
	}
	for _, role := range []string{"proof", "supporting", "baseline"} {
		if snap, ok := pick(role); ok {
			return snap, true
		}
	}
	return db.TrafficEvidenceSnapshot{}, false
}

// snapshotHasRequest reports whether a snapshot carries enough to rebuild a request.
func snapshotHasRequest(snap db.TrafficEvidenceSnapshot) bool {
	return strings.TrimSpace(snap.Method) != "" && strings.TrimSpace(snap.URL) != ""
}

// reconstructReplayRequest rebuilds a replay request from a snapshot: method and
// URL from the snapshot, headers parsed from its request head, and the request
// body (if any) read from the evidence store.
func (s *Server) reconstructReplayRequest(snap db.TrafficEvidenceSnapshot) (traffic.ReplayRequest, error) {
	method := strings.TrimSpace(snap.Method)
	url := strings.TrimSpace(snap.URL)
	if method == "" || url == "" {
		return traffic.ReplayRequest{}, fmt.Errorf("snapshot has no method/url")
	}
	req := traffic.ReplayRequest{
		Method:  method,
		URL:     url,
		Headers: parseReqHeadHeaders(snap.ReqHead),
	}
	if snap.ReqHash != "" && snap.ReqLen > 0 {
		store := s.evidenceStore()
		f, _, oerr := store.OpenBody(snap, "request")
		if oerr == nil {
			defer f.Close()
			if b, rerr := io.ReadAll(io.LimitReader(f, autoVerifyMaxReqBody)); rerr == nil {
				req.Body = b
			}
		}
	}
	return req, nil
}

// reqHeadDropHeaders are request headers we must not replay verbatim: hop-by-hop
// and framing fields the proxy/net-http recompute, Upgrade (the replay path
// rejects it outright), and Host (the absolute URL already carries the host).
var reqHeadDropHeaders = map[string]bool{
	"content-length":      true,
	"transfer-encoding":   true,
	"connection":          true,
	"proxy-connection":    true,
	"proxy-authorization": true,
	"keep-alive":          true,
	"te":                  true,
	"trailer":             true,
	"expect":              true,
	"upgrade":             true,
	"host":                true,
}

// parseReqHeadHeaders turns a raw request head block ("METHOD path proto\r\n
// Name: value\r\n...") into replay headers: it drops the request-line (first line),
// blank lines, and the hop-by-hop / framing / Host headers above. The auth-bearing
// Cookie / Authorization headers are preserved so the replay reproduces the
// original authenticated request.
func parseReqHeadHeaders(head string) []traffic.ReplayHeader {
	lines := strings.Split(head, "\n")
	out := make([]traffic.ReplayHeader, 0, len(lines))
	for i, ln := range lines {
		ln = strings.TrimRight(ln, "\r")
		if ln == "" {
			continue // blank separator
		}
		if i == 0 && looksLikeRequestLine(ln) {
			continue // drop the request-line; a headers-only head keeps its first line
		}
		name, value, ok := strings.Cut(ln, ":")
		if !ok {
			continue
		}
		name = strings.TrimSpace(name)
		if name == "" || reqHeadDropHeaders[strings.ToLower(name)] {
			continue
		}
		out = append(out, traffic.ReplayHeader{Name: name, Value: strings.TrimSpace(value)})
	}
	return out
}

// looksLikeRequestLine reports whether a head's first line is an HTTP request-line
// ("METHOD target HTTP/x.y") rather than a header. Every captured req_head starts
// with one (traffic.go / external.go / har.go all write it), but a headers-only
// input is handled gracefully: a line that has a colon and no " HTTP/" token is a
// header and is kept, not dropped. A CONNECT line keeps its " HTTP/" marker, so its
// host:port colon does not misclassify it.
func looksLikeRequestLine(line string) bool {
	if strings.Contains(strings.ToUpper(line), " HTTP/") {
		return true
	}
	return !strings.Contains(line, ":")
}

// responseBodyFromRaw returns the body portion of a ReplayResult.Raw dump
// ("status line\r\nheaders\r\n\r\nbody"): everything after the first blank line.
// When no blank-line separator is present the whole dump is returned (fail-open
// for the marker search, never a false "not reproduced").
func responseBodyFromRaw(raw string) string {
	if i := strings.Index(raw, "\r\n\r\n"); i >= 0 {
		return raw[i+4:]
	}
	if i := strings.Index(raw, "\n\n"); i >= 0 {
		return raw[i+2:]
	}
	return raw
}
