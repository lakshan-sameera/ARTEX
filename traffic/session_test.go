package traffic

import (
	"net/http"
	"net/url"
	"testing"
	"time"
)

// resetSessions clears the package-global session map so tests do not leak state
// into one another.
func resetSessions() {
	sessions.mu.Lock()
	sessions.m = map[SessionKey]*sessionState{}
	sessions.mu.Unlock()
}

func TestConfigureSessionSetsAndClearsHeaders(t *testing.T) {
	resetSessions()
	var tr Traffic
	key := SessionKey{TaskID: 1, Name: "default"}
	if err := tr.ConfigureSession(key, SessionConfig{
		SetHeaders: []ReplayHeader{{Name: "Authorization", Value: "Bearer tok"}},
	}); err != nil {
		t.Fatalf("configure: %v", err)
	}
	st, _ := getSession(key)
	if got := st.headers.Get("Authorization"); got != "Bearer tok" {
		t.Fatalf("persistent header not set: %q", got)
	}
	if err := tr.ConfigureSession(key, SessionConfig{ClearHeaders: []string{"Authorization"}}); err != nil {
		t.Fatalf("clear: %v", err)
	}
	if got := st.headers.Get("Authorization"); got != "" {
		t.Fatalf("header not cleared: %q", got)
	}
}

func TestConfigureSessionRejectsBadHeader(t *testing.T) {
	resetSessions()
	var tr Traffic
	key := SessionKey{TaskID: 1, Name: "default"}
	if err := tr.ConfigureSession(key, SessionConfig{
		SetHeaders: []ReplayHeader{{Name: "X", Value: "a\r\nInjected: 1"}},
	}); err == nil {
		t.Fatalf("expected an error for a header value with a line break")
	}
}

func TestConfigureSessionResetDropsState(t *testing.T) {
	resetSessions()
	var tr Traffic
	key := SessionKey{TaskID: 2, Name: "s"}
	_ = tr.ConfigureSession(key, SessionConfig{
		SetHeaders: []ReplayHeader{{Name: "Authorization", Value: "Bearer x"}},
		CSRF:       &CSRFConfig{ExtractHeader: "X-CSRF", InjectHeader: "X-CSRF"},
		Tunnel:     &SSRFTunnel{Kind: "gopher", Endpoint: "https://a/f", InnerHost: "internal:1"},
	})
	st, _ := getSession(key)
	st.lastCSRF = "cached"
	if err := tr.ConfigureSession(key, SessionConfig{Reset: true}); err != nil {
		t.Fatalf("reset: %v", err)
	}
	if st.headers.Get("Authorization") != "" || st.lastCSRF != "" || st.tunnel != nil ||
		st.csrf.ExtractHeader != "" {
		t.Fatalf("reset did not clear all state: headers=%v csrf=%+v tunnel=%v last=%q",
			st.headers, st.csrf, st.tunnel, st.lastCSRF)
	}
}

func TestConfigureSessionTunnelSetThenClear(t *testing.T) {
	resetSessions()
	var tr Traffic
	key := SessionKey{TaskID: 3, Name: "s"}
	_ = tr.ConfigureSession(key, SessionConfig{Tunnel: &SSRFTunnel{Kind: "gopher", Endpoint: "https://a/f", InnerHost: "internal:1"}})
	st, _ := getSession(key)
	if st.tunnel == nil {
		t.Fatalf("tunnel not set")
	}
	// An empty-kind tunnel clears it (the documented clear sentinel).
	_ = tr.ConfigureSession(key, SessionConfig{Tunnel: &SSRFTunnel{}})
	if st.tunnel != nil {
		t.Fatalf("empty-kind tunnel should clear, got %+v", st.tunnel)
	}
}

func TestConfigureSessionSeedsCookies(t *testing.T) {
	resetSessions()
	var tr Traffic
	key := SessionKey{TaskID: 4, Name: "s"}
	err := tr.ConfigureSession(key, SessionConfig{
		SeedCookies: []*http.Cookie{{Name: "sid", Value: "abc"}},
		CookieURL:   "https://app.example/",
	})
	if err != nil {
		t.Fatalf("seed: %v", err)
	}
	st, _ := getSession(key)
	u, _ := url.Parse("https://app.example/")
	cookies := st.jar.Cookies(u)
	if len(cookies) != 1 || cookies[0].Value != "abc" {
		t.Fatalf("seeded cookie not in jar: %+v", cookies)
	}
}

func TestExtractCSRFHeaderBeatsBody(t *testing.T) {
	st := &sessionState{csrf: CSRFConfig{
		ExtractHeader: "X-CSRF-Token",
		ExtractRegex:  `name="csrf" value="([0-9a-f]+)"`,
	}}
	resp := &http.Response{Header: http.Header{"X-Csrf-Token": []string{"HDR123"}}}
	body := []byte(`<input name="csrf" value="deadbeef">`)
	if tok := st.extractCSRF(resp, body); tok != "HDR123" {
		t.Fatalf("header should win, got %q", tok)
	}
}

func TestExtractCSRFRegexSubmatch(t *testing.T) {
	st := &sessionState{csrf: CSRFConfig{ExtractRegex: `name="csrf" value="([0-9a-f]+)"`}}
	resp := &http.Response{Header: http.Header{}}
	body := []byte(`<input name="csrf" value="deadbeef">`)
	if tok := st.extractCSRF(resp, body); tok != "deadbeef" {
		t.Fatalf("regex submatch wrong, got %q", tok)
	}
	// No match -> empty, not a panic.
	if tok := st.extractCSRF(resp, []byte("nothing here")); tok != "" {
		t.Fatalf("expected empty token on no match, got %q", tok)
	}
}

func TestExtractCSRFInvalidRegexIsSafe(t *testing.T) {
	st := &sessionState{csrf: CSRFConfig{ExtractRegex: `([`}} // won't compile
	resp := &http.Response{Header: http.Header{}}
	if tok := st.extractCSRF(resp, []byte("x")); tok != "" {
		t.Fatalf("invalid regex should yield empty token, got %q", tok)
	}
}

func TestIsFormEncoded(t *testing.T) {
	h := http.Header{"Content-Type": []string{"application/x-www-form-urlencoded; charset=utf-8"}}
	if !isFormEncoded(h, []byte("a=1")) {
		t.Errorf("should detect form-encoded body")
	}
	if isFormEncoded(h, nil) {
		t.Errorf("empty body is not form-encoded")
	}
	if isFormEncoded(http.Header{"Content-Type": []string{"application/json"}}, []byte("{}")) {
		t.Errorf("json is not form-encoded")
	}
}

func TestClearTaskSessionsScopedToTask(t *testing.T) {
	resetSessions()
	a1, _ := getSession(SessionKey{TaskID: 10, Name: "default"})
	a2, _ := getSession(SessionKey{TaskID: 10, Name: "admin"})
	b1, _ := getSession(SessionKey{TaskID: 11, Name: "default"})
	_ = a1
	_ = a2
	_ = b1
	ClearTaskSessions(10)
	sessions.mu.Lock()
	defer sessions.mu.Unlock()
	if _, ok := sessions.m[SessionKey{TaskID: 10, Name: "default"}]; ok {
		t.Errorf("task 10 default session not cleared")
	}
	if _, ok := sessions.m[SessionKey{TaskID: 10, Name: "admin"}]; ok {
		t.Errorf("task 10 admin session not cleared")
	}
	if _, ok := sessions.m[SessionKey{TaskID: 11, Name: "default"}]; !ok {
		t.Errorf("task 11 session should survive clearing task 10")
	}
}

func TestGetSessionIsolatesByKey(t *testing.T) {
	resetSessions()
	a, _ := getSession(SessionKey{TaskID: 1, Name: "default"})
	b, _ := getSession(SessionKey{TaskID: 1, Name: "admin"})
	if a == b {
		t.Fatalf("different session names must be distinct states")
	}
	same, _ := getSession(SessionKey{TaskID: 1, Name: "default"})
	if same != a {
		t.Fatalf("same key must return the same session state")
	}
}

func TestGetSessionEvictsIdle(t *testing.T) {
	resetSessions()
	stale := SessionKey{TaskID: 99, Name: "old"}
	st, _ := getSession(stale)
	// Backdate beyond the idle TTL; the next getSession call evicts it opportunistically.
	st.lastUsed = time.Now().Add(-2 * sessionIdleTTL)
	_, _ = getSession(SessionKey{TaskID: 99, Name: "new"})
	sessions.mu.Lock()
	defer sessions.mu.Unlock()
	if _, ok := sessions.m[stale]; ok {
		t.Errorf("idle session past TTL should have been evicted")
	}
}
