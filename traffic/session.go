package traffic

// Stateful session-carrying request layer (Artex enhancement #1).
//
// Replay (replay.go) sends a single edited request and keeps NO state: its own
// doc says "Redirects are not followed, no cookie jar is kept". That makes
// multi-step authenticated exploitation unreliable — a login's Set-Cookie, a
// rotating CSRF token and bearer/session headers never carry into the next
// request in a chain, so the exploitation agents can find vulns but not land
// authenticated, multi-step exploits.
//
// ReplaySession adds that state. It reuses Replay's proxied, CA-trusting client
// (t.replayClient) so every session request is still captured by the recording
// proxy and shows up in the Traffic list exactly like a normal replay — we add
// state, we do not bypass recording. State is held per (taskID, session name)
// so several workers on one task share the authenticated session the planner
// established.

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"

	"golang.org/x/net/publicsuffix"
)

const (
	// maxSessionRedirects bounds a single FollowRedirects call so a redirect
	// loop on the target cannot spin forever.
	maxSessionRedirects = 10
	// sessionIdleTTL evicts a session that has not been used; a task's chain is
	// normally minutes, so an hour is generous while bounding memory.
	sessionIdleTTL = time.Hour
)

// CSRFConfig configures automatic CSRF-token handling for a session. All fields
// optional; zero value = no CSRF handling. When a response matches Extract, the
// captured token is injected into every subsequent request per Inject.
type CSRFConfig struct {
	// ExtractRegex captures the token from a response body; the first submatch
	// group is the token. Example: name="csrf" value="([0-9a-f]+)".
	ExtractRegex string
	// ExtractHeader, if set, reads the token from this response header instead
	// of the body (e.g. X-CSRF-Token). Takes precedence over ExtractRegex.
	ExtractHeader string
	// InjectHeader, if set, sends the captured token as this request header.
	InjectHeader string
	// InjectField, if set, appends/overrides this field in a form-encoded body.
	InjectField string
	// InjectParam, if set, appends/overrides this query parameter.
	InjectParam string

	re *regexp.Regexp // compiled ExtractRegex, lazily
}

// SSRFTunnel declares a target SSRF primitive the session routes requests
// through, so an authenticated inner request (including a POST body) is wrapped
// into the outer SSRF request instead of being sent directly. See ssrf_tunnel.go.
type SSRFTunnel struct {
	// Kind is "gopher" (full-control SSRF: the inner request line, headers AND
	// body are encoded into a gopher:// URL — this is what lands an internal
	// POST through SSRF) or "urlparam" (the SSRF endpoint fetches a URL given in
	// a parameter; GET is carried faithfully, a POST body is carried only if the
	// fetcher forwards it, else the limitation is reported — never dropped
	// silently, which was the old failure mode).
	Kind string
	// Endpoint is the outer SSRF request URL template. For "urlparam" it holds a
	// {TARGET} placeholder for the url-encoded inner URL, e.g.
	// https://app/reports/preview?url={TARGET}. For "gopher" it is the base used
	// to reach the SSRF (the request is sent to Endpoint with the gopher URL in
	// the configured parameter).
	Endpoint string
	// Param, for "urlparam"/"gopher" when Endpoint has no {TARGET}, names the
	// query parameter that carries the inner/gopher URL.
	Param string
	// InnerHost is the host:port the inner request targets through the SSRF
	// (e.g. an internal service "internal:5000"). Required for "gopher".
	InnerHost string
	// Method is the outer request method sent to the SSRF endpoint (default GET).
	Method string
}

// SessionKey identifies a session within a task.
type SessionKey struct {
	TaskID int64
	Name   string
}

type sessionState struct {
	mu       sync.Mutex
	jar      http.CookieJar
	headers  http.Header // persistent headers applied to every request
	csrf     CSRFConfig
	lastCSRF string
	tunnel   *SSRFTunnel
	lastUsed time.Time
}

var sessions struct {
	mu sync.Mutex
	m  map[SessionKey]*sessionState
}

func getSession(key SessionKey) (*sessionState, error) {
	sessions.mu.Lock()
	defer sessions.mu.Unlock()
	if sessions.m == nil {
		sessions.m = map[SessionKey]*sessionState{}
	}
	// opportunistic eviction of idle sessions
	for k, st := range sessions.m {
		if time.Since(st.lastUsed) > sessionIdleTTL {
			delete(sessions.m, k)
		}
	}
	st := sessions.m[key]
	if st == nil {
		jar, err := cookiejar.New(&cookiejar.Options{PublicSuffixList: publicsuffix.List})
		if err != nil {
			return nil, fmt.Errorf("session cookie jar: %w", err)
		}
		st = &sessionState{jar: jar, headers: http.Header{}}
		sessions.m[key] = st
	}
	st.lastUsed = time.Now()
	return st, nil
}

// ConfigureSession sets/clears persistent state on a session without sending a
// request. Any pointer left nil leaves that aspect unchanged; a non-nil empty
// value clears it.
type SessionConfig struct {
	SetHeaders   []ReplayHeader // added/overwritten as persistent headers
	ClearHeaders []string       // header names to drop
	SeedCookies  []*http.Cookie // cookies to seed into the jar (with a URL)
	CookieURL    string         // URL the seeded cookies belong to
	CSRF         *CSRFConfig    // nil = unchanged; &CSRFConfig{} = cleared
	Tunnel       *SSRFTunnel    // nil = unchanged; &SSRFTunnel{} = cleared
	Reset        bool           // drop all state (fresh jar, no headers/csrf/tunnel)
}

// ConfigureSession applies cfg to the named session, creating it if needed.
func (t *Traffic) ConfigureSession(key SessionKey, cfg SessionConfig) error {
	st, err := getSession(key)
	if err != nil {
		return err
	}
	st.mu.Lock()
	defer st.mu.Unlock()
	if cfg.Reset {
		jar, err := cookiejar.New(&cookiejar.Options{PublicSuffixList: publicsuffix.List})
		if err != nil {
			return fmt.Errorf("session cookie jar: %w", err)
		}
		st.jar, st.headers, st.csrf, st.lastCSRF, st.tunnel = jar, http.Header{}, CSRFConfig{}, "", nil
	}
	for _, h := range cfg.SetHeaders {
		name := strings.TrimSpace(h.Name)
		if !validHeaderName(name) {
			return replayInvalid("invalid header name %q", h.Name)
		}
		if strings.ContainsAny(h.Value, "\r\n\x00") {
			return replayInvalid("header %s contains a line break", name)
		}
		st.headers.Set(http.CanonicalHeaderKey(name), h.Value)
	}
	for _, name := range cfg.ClearHeaders {
		st.headers.Del(http.CanonicalHeaderKey(strings.TrimSpace(name)))
	}
	if len(cfg.SeedCookies) > 0 && cfg.CookieURL != "" {
		u, err := url.Parse(cfg.CookieURL)
		if err != nil {
			return replayInvalid("cookie url: %v", err)
		}
		st.jar.SetCookies(u, cfg.SeedCookies)
	}
	if cfg.CSRF != nil {
		st.csrf = *cfg.CSRF
		st.csrf.re = nil
	}
	if cfg.Tunnel != nil {
		if cfg.Tunnel.Kind == "" {
			st.tunnel = nil // cleared
		} else {
			tcopy := *cfg.Tunnel
			st.tunnel = &tcopy
		}
	}
	return nil
}

// SessionRequest is a ReplayRequest sent within a session: the session's cookie
// jar, persistent headers, CSRF token and (if declared) SSRF tunnel are applied.
type SessionRequest struct {
	Key SessionKey
	ReplayRequest
	// FollowRedirects follows up to maxSessionRedirects hops, carrying the jar
	// (so a login 302 chain completes in one call). Default false (matches Replay).
	FollowRedirects bool
}

// SessionResult is ReplayResult plus the cookies/token state captured on this
// call, so the agent can see what the session now holds.
type SessionResult struct {
	ReplayResult
	// CapturedCookies lists Set-Cookie names now held for the request host.
	CapturedCookies []string
	// CSRFToken is the token captured from this response, if CSRF extraction is
	// configured and matched.
	CSRFToken string
	// Tunneled reports the request was wrapped through the session's SSRF tunnel.
	Tunneled bool
	// Note carries a non-fatal explanation (e.g. a GET-only urlparam primitive
	// that could not carry a POST body).
	Note string
}

// ReplaySession sends req within its session, applying and capturing state. It
// goes through the same recording proxy as Replay, so the exchange is captured.
func (t *Traffic) ReplaySession(ctx context.Context, req SessionRequest) (SessionResult, error) {
	st, err := getSession(req.Key)
	if err != nil {
		return SessionResult{}, err
	}
	st.mu.Lock()
	defer st.mu.Unlock()

	var note string
	var tunneled bool
	effReq := req.ReplayRequest
	if st.tunnel != nil {
		wrapped, n, err := wrapSSRF(*st.tunnel, effReq)
		if err != nil {
			return SessionResult{}, err
		}
		effReq, note, tunneled = wrapped, n, true
	}

	method := strings.TrimSpace(effReq.Method)
	if method == "" || strings.EqualFold(method, http.MethodConnect) {
		return SessionResult{}, replayInvalid("method must be set and cannot be CONNECT")
	}
	if !validHeaderName(method) {
		return SessionResult{}, replayInvalid("method %q is not a valid token", method)
	}
	target, err := url.Parse(strings.TrimSpace(effReq.URL))
	if err != nil {
		return SessionResult{}, replayInvalid("url: %v", err)
	}
	if target.Scheme != "http" && target.Scheme != "https" {
		return SessionResult{}, replayInvalid("url must be absolute http or https")
	}
	if target.Host == "" || target.Hostname() == "" {
		return SessionResult{}, replayInvalid("url has no host")
	}
	if len(effReq.Body) > maxReplayBody {
		return SessionResult{}, fmt.Errorf("%w: body is %d bytes, over the %d-byte limit", ErrReplayTooLarge, len(effReq.Body), maxReplayBody)
	}
	if len(effReq.Headers) > maxReplayHeaders {
		return SessionResult{}, replayInvalid("%d headers, over the limit of %d", len(effReq.Headers), maxReplayHeaders)
	}

	// Build the request header: per-request headers first, then persistent
	// session headers (which win), dropping hop-by-hop/recomputed fields.
	header := http.Header{}
	for _, h := range effReq.Headers {
		name := strings.TrimSpace(h.Name)
		if !validHeaderName(name) {
			return SessionResult{}, replayInvalid("invalid header name %q", h.Name)
		}
		if strings.ContainsAny(h.Value, "\r\n\x00") {
			return SessionResult{}, replayInvalid("header %s contains a line break", name)
		}
		canonical := http.CanonicalHeaderKey(name)
		if canonical == "Upgrade" {
			return SessionResult{}, replayInvalid("Upgrade requests cannot be replayed")
		}
		if replayDropped[canonical] {
			continue
		}
		header.Add(canonical, h.Value)
	}
	for name, vals := range st.headers {
		header.Del(name)
		for _, v := range vals {
			header.Add(name, v)
		}
	}
	if _, ok := header["User-Agent"]; !ok {
		header["User-Agent"] = []string{""}
	}

	// CSRF injection: use the last token captured in this session.
	body := effReq.Body
	if st.lastCSRF != "" {
		if st.csrf.InjectHeader != "" {
			header.Set(http.CanonicalHeaderKey(st.csrf.InjectHeader), st.lastCSRF)
		}
		if st.csrf.InjectParam != "" {
			q := target.Query()
			q.Set(st.csrf.InjectParam, st.lastCSRF)
			target.RawQuery = q.Encode()
		}
		if st.csrf.InjectField != "" && isFormEncoded(header, body) {
			if form, err := url.ParseQuery(string(body)); err == nil {
				form.Set(st.csrf.InjectField, st.lastCSRF)
				body = []byte(form.Encode())
			}
		}
	}

	client, closeIdle, err := t.replayClient()
	if err != nil {
		return SessionResult{}, err
	}
	defer closeIdle()
	// The session's jar carries cookies across this call (and across redirect
	// hops when following): the stdlib client stores Set-Cookie into it and
	// sends matching cookies automatically.
	client.Jar = st.jar
	if req.FollowRedirects {
		client.CheckRedirect = func(_ *http.Request, via []*http.Request) error {
			if len(via) >= maxSessionRedirects {
				return fmt.Errorf("stopped after %d redirects", maxSessionRedirects)
			}
			return nil
		}
	} // else: replayClient already set ErrUseLastResponse

	var bodyReader io.Reader
	if len(body) > 0 {
		bodyReader = bytes.NewReader(body)
	}
	httpReq, err := http.NewRequestWithContext(ctx, method, target.String(), bodyReader)
	if err != nil {
		return SessionResult{}, replayInvalid("%v", err)
	}
	httpReq.Header = header

	if !effReq.ApplyRules && t.replayRecorded(target.Scheme, target.Host) {
		nonce, err := registerReplayNonce()
		if err != nil {
			return SessionResult{}, err
		}
		defer deleteReplayNonce(nonce)
		httpReq.Header.Set(replayNonceHeader, nonce)
	}

	start := time.Now()
	resp, err := client.Do(httpReq)
	if err != nil {
		return SessionResult{}, fmt.Errorf("session replay %s %s: %w", method, target.Redacted(), err)
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(io.LimitReader(resp.Body, maxReplayResponse+1))
	if err != nil {
		return SessionResult{}, fmt.Errorf("session replay %s %s: reading response: %w", method, target.Redacted(), err)
	}

	res := SessionResult{Tunneled: tunneled, Note: note}
	res.Status = resp.StatusCode
	res.Recorded = t.replayRecorded(target.Scheme, target.Host)
	keys := make([]string, 0, len(resp.Header))
	for k := range resp.Header {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	res.Headers = make([]ReplayHeader, 0, len(keys))
	for _, k := range keys {
		for _, v := range resp.Header[k] {
			res.Headers = append(res.Headers, ReplayHeader{Name: k, Value: v})
		}
	}
	if len(data) > maxReplayResponse {
		data = data[:maxReplayResponse]
		res.Truncated = true
	}
	res.DurationMS = time.Since(start).Milliseconds()
	res.Raw = fmt.Sprintf("%s %s\n%s\n%s", resp.Proto, resp.Status, headerLines(resp.Header), data)

	// Report cookies now held for this host.
	for _, c := range st.jar.Cookies(target) {
		res.CapturedCookies = append(res.CapturedCookies, c.Name)
	}

	// CSRF extraction for the next request in the chain.
	if tok := st.extractCSRF(resp, data); tok != "" {
		st.lastCSRF = tok
		res.CSRFToken = tok
	}
	return res, nil
}

func (st *sessionState) extractCSRF(resp *http.Response, body []byte) string {
	if st.csrf.ExtractHeader != "" {
		if v := resp.Header.Get(st.csrf.ExtractHeader); v != "" {
			return v
		}
	}
	if st.csrf.ExtractRegex != "" {
		if st.csrf.re == nil {
			re, err := regexp.Compile(st.csrf.ExtractRegex)
			if err != nil {
				return ""
			}
			st.csrf.re = re
		}
		if m := st.csrf.re.FindSubmatch(body); len(m) >= 2 {
			return string(m[1])
		}
	}
	return ""
}

func isFormEncoded(h http.Header, body []byte) bool {
	ct := h.Get("Content-Type")
	return strings.HasPrefix(strings.ToLower(ct), "application/x-www-form-urlencoded") && len(body) > 0
}

// ClearTaskSessions drops every session for a task (called when a task ends).
func ClearTaskSessions(taskID int64) {
	sessions.mu.Lock()
	defer sessions.mu.Unlock()
	for k := range sessions.m {
		if k.TaskID == taskID {
			delete(sessions.m, k)
		}
	}
}
