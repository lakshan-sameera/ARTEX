package server

import (
	"strings"
	"testing"

	"github.com/Autumn-27/artex/db"
)

func TestParseReqHeadHeaders(t *testing.T) {
	head := "POST /login HTTP/1.1\r\n" +
		"Host: app.example\r\n" +
		"Content-Type: application/x-www-form-urlencoded\r\n" +
		"Cookie: sid=abc\r\n" +
		"Authorization: Bearer tok\r\n" +
		"Content-Length: 23\r\n" +
		"Transfer-Encoding: chunked\r\n" +
		"Connection: keep-alive\r\n" +
		"Upgrade: websocket\r\n"
	got := parseReqHeadHeaders(head)
	byName := map[string]string{}
	for _, h := range got {
		byName[strings.ToLower(h.Name)] = h.Value
	}
	// Kept: content-type + the auth-bearing headers.
	if byName["content-type"] != "application/x-www-form-urlencoded" {
		t.Errorf("content-type dropped/wrong: %q", byName["content-type"])
	}
	if byName["cookie"] != "sid=abc" || byName["authorization"] != "Bearer tok" {
		t.Errorf("auth headers not preserved: cookie=%q auth=%q", byName["cookie"], byName["authorization"])
	}
	// Dropped: request-line (never a header), Host, framing + hop-by-hop + Upgrade.
	for _, drop := range []string{"host", "content-length", "transfer-encoding", "connection", "upgrade"} {
		if _, ok := byName[drop]; ok {
			t.Errorf("header %q should have been dropped", drop)
		}
	}
	// The request-line must not have leaked in as a bogus header.
	for _, h := range got {
		if strings.Contains(h.Name, "HTTP/1.1") || strings.Contains(h.Name, "POST ") {
			t.Errorf("request-line leaked as a header: %q", h.Name)
		}
	}
}

func TestParseReqHeadHeadersLFOnlyAndNoHeaders(t *testing.T) {
	// Bare LF line endings and no headers after the request-line.
	if got := parseReqHeadHeaders("GET / HTTP/1.1\n"); len(got) != 0 {
		t.Errorf("want no headers, got %+v", got)
	}
	got := parseReqHeadHeaders("GET /x HTTP/1.1\nX-Custom: 1\n")
	if len(got) != 1 || got[0].Name != "X-Custom" || got[0].Value != "1" {
		t.Errorf("LF-only parse wrong: %+v", got)
	}
}

func TestParseReqHeadHeadersHeadersOnlyKeepsFirstLine(t *testing.T) {
	// Defensive: if a head ever arrives without a request-line, the first header
	// must NOT be dropped (looksLikeRequestLine keeps a colon-bearing first line).
	got := parseReqHeadHeaders("Authorization: Bearer tok\r\nX-Api-Key: k\r\n")
	byName := map[string]string{}
	for _, h := range got {
		byName[strings.ToLower(h.Name)] = h.Value
	}
	if byName["authorization"] != "Bearer tok" || byName["x-api-key"] != "k" {
		t.Errorf("headers-only head lost a header: %+v", got)
	}
	// A CONNECT request-line (host:port colon + HTTP/) is still recognized and dropped.
	if got := parseReqHeadHeaders("CONNECT app.example:443 HTTP/1.1\r\nX-Keep: 1\r\n"); len(got) != 1 || got[0].Name != "X-Keep" {
		t.Errorf("CONNECT request-line mishandled: %+v", got)
	}
}

func TestResponseBodyFromRaw(t *testing.T) {
	crlf := "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n\r\n<b>secret flag ABC123</b>"
	if got := responseBodyFromRaw(crlf); got != "<b>secret flag ABC123</b>" {
		t.Errorf("CRLF body extraction wrong: %q", got)
	}
	lf := "HTTP/1.1 200 OK\nX: y\n\nbody here"
	if got := responseBodyFromRaw(lf); got != "body here" {
		t.Errorf("LF body extraction wrong: %q", got)
	}
	// No blank-line separator: return the whole dump (fail-open).
	whole := "no-separator-dump"
	if got := responseBodyFromRaw(whole); got != whole {
		t.Errorf("no-separator fallback wrong: %q", got)
	}
}

// markerMatch mirrors the verifier's final check so the test asserts the reuse of
// the passive gate's normalization + substring logic without a live re-run.
func markerMatch(quotes []string, freshBody string) (allFound bool, missing string) {
	body := normalizeEvidenceText(freshBody)
	checked := qualifyingQuotes(quotes)
	if len(checked) == 0 {
		return false, "(no qualifying quotes)"
	}
	for _, q := range checked {
		nq := normalizeEvidenceText(q)
		if nq == "" || !strings.Contains(body, nq) {
			return false, q
		}
	}
	return true, ""
}

func TestMarkerMatchReuse(t *testing.T) {
	body := "HTTP/1.1 200 OK\r\n\r\n{\"role\":\"admin\",\"token\":\"deadbeefcafe\"}"
	fresh := responseBodyFromRaw(body)

	// All markers reproduce -> verified. (Each is >= verificationMinQuoteRunes runes.)
	if ok, miss := markerMatch([]string{"\"role\":\"admin\"", "deadbeefcafe"}, fresh); !ok {
		t.Errorf("all markers present but match failed, missing=%q", miss)
	}
	// One marker missing -> unverified, and it is named.
	ok, miss := markerMatch([]string{"\"role\":\"admin\"", "not-in-the-response"}, fresh)
	if ok || miss != "not-in-the-response" {
		t.Errorf("expected a miss on the absent marker, ok=%v miss=%q", ok, miss)
	}
	// Whitespace differences are normalized away (collapsed runs match).
	if ok, _ := markerMatch([]string{"  \"role\":\"admin\"  "}, "   {  \"role\":\"admin\" }  "); !ok {
		t.Errorf("whitespace-normalized match should succeed")
	}
	// A too-short quote does not qualify, so there is nothing to confirm.
	if ok, _ := markerMatch([]string{"x7"}, fresh); ok {
		t.Errorf("a sub-threshold quote must not count as a confirmed marker")
	}
}

func TestPickReRunnableSnapshotPrefersProofSkipsVerification(t *testing.T) {
	bind := func(role, id, method string) db.FindingTrafficBinding {
		return db.FindingTrafficBinding{Role: role, Snapshot: db.TrafficEvidenceSnapshot{ID: id, Method: method, URL: "https://h/" + id}}
	}
	// proof wins over supporting/baseline; a "verification" binding is never picked.
	tr := &db.FindingTraffic{Bindings: []db.FindingTrafficBinding{
		bind("baseline", "b", "GET"),
		bind("verification", "v", "GET"),
		bind("supporting", "s", "GET"),
		bind("proof", "p", "POST"),
	}}
	got, ok := pickReRunnableSnapshot(tr)
	if !ok || got.ID != "p" {
		t.Fatalf("want proof snapshot 'p', got %q ok=%v", got.ID, ok)
	}

	// No proof -> falls back to supporting, then baseline.
	tr2 := &db.FindingTraffic{Bindings: []db.FindingTrafficBinding{
		bind("baseline", "b", "GET"),
		bind("supporting", "s", "GET"),
	}}
	if got, ok := pickReRunnableSnapshot(tr2); !ok || got.ID != "s" {
		t.Fatalf("want supporting 's', got %q ok=%v", got.ID, ok)
	}

	// Only a verification binding, or a snapshot with no method/url -> nothing to re-run.
	trV := &db.FindingTraffic{Bindings: []db.FindingTrafficBinding{bind("verification", "v", "GET")}}
	if _, ok := pickReRunnableSnapshot(trV); ok {
		t.Fatalf("a lone verification binding must not be re-runnable")
	}
	trEmpty := &db.FindingTraffic{Bindings: []db.FindingTrafficBinding{{Role: "proof", Snapshot: db.TrafficEvidenceSnapshot{ID: "x"}}}}
	if _, ok := pickReRunnableSnapshot(trEmpty); ok {
		t.Fatalf("a snapshot with no method/url must not be re-runnable")
	}
	if _, ok := pickReRunnableSnapshot(nil); ok {
		t.Fatalf("nil traffic must not be re-runnable")
	}
}
