package traffic

import (
	"net/url"
	"strings"
	"testing"
)

// decodeGopher reverses gopherEncode so a test can assert on the raw inner HTTP
// request a gopher tunnel carries.
func decodeGopher(t *testing.T, gopherURL string) (host, raw string) {
	t.Helper()
	const scheme = "gopher://"
	if !strings.HasPrefix(gopherURL, scheme) {
		t.Fatalf("not a gopher url: %q", gopherURL)
	}
	rest := gopherURL[len(scheme):]
	slash := strings.IndexByte(rest, '/')
	if slash < 0 {
		t.Fatalf("gopher url has no path: %q", gopherURL)
	}
	host = rest[:slash]
	path := rest[slash+1:]
	// Path is "_<percent-encoded raw request>".
	if !strings.HasPrefix(path, "_") {
		t.Fatalf("gopher path missing _ prefix: %q", path)
	}
	dec, err := url.QueryUnescape(strings.ReplaceAll(path[1:], "+", "%2B"))
	if err != nil {
		t.Fatalf("decoding gopher payload: %v", err)
	}
	return host, dec
}

func TestWrapSSRFGopherPreservesPOSTBody(t *testing.T) {
	tun := SSRFTunnel{
		Kind:      "gopher",
		Endpoint:  "https://app.example/fetch",
		Param:     "url",
		InnerHost: "internal:5000",
		Method:    "GET",
	}
	inner := ReplayRequest{
		Method: "POST",
		URL:    "http://internal:5000/login",
		Headers: []ReplayHeader{
			{Name: "Content-Type", Value: "application/x-www-form-urlencoded"},
			{Name: "Cookie", Value: "sid=abc"},
		},
		Body: []byte("user=admin&pass=hunter2"),
	}

	out, note, err := wrapSSRF(tun, inner)
	if err != nil {
		t.Fatalf("wrapSSRF: %v", err)
	}
	if out.Method != "GET" {
		t.Errorf("outer method = %q, want GET", out.Method)
	}
	// The outer URL carries the gopher URL in the configured param.
	u, err := url.Parse(out.URL)
	if err != nil {
		t.Fatalf("outer url parse: %v", err)
	}
	gopherURL := u.Query().Get("url")
	if gopherURL == "" {
		t.Fatalf("outer url has no url param: %q", out.URL)
	}
	host, raw := decodeGopher(t, gopherURL)
	if host != "internal:5000" {
		t.Errorf("gopher host = %q, want internal:5000", host)
	}

	// The raw inner request must be a complete, valid HTTP/1.1 message that
	// preserves the POST body — this is the exact failure the tunnel fixes.
	if !strings.HasPrefix(raw, "POST /login HTTP/1.1\r\n") {
		t.Errorf("raw request line wrong:\n%q", raw)
	}
	if !strings.Contains(raw, "Content-Length: 23\r\n") {
		t.Errorf("Content-Length missing/wrong (body is 23 bytes):\n%q", raw)
	}
	if !strings.Contains(raw, "Cookie: sid=abc\r\n") {
		t.Errorf("auth cookie not carried:\n%q", raw)
	}
	if !strings.HasSuffix(raw, "\r\n\r\nuser=admin&pass=hunter2") {
		t.Errorf("body not preserved at end of request:\n%q", raw)
	}
	if !strings.Contains(raw, "Host: internal:5000\r\n") {
		t.Errorf("Host header not set to inner host:\n%q", raw)
	}
	if note == "" {
		t.Errorf("expected a non-empty note confirming the tunnel")
	}
}

func TestWrapSSRFGopherRecomputesContentLength(t *testing.T) {
	// A caller-supplied Content-Length / Transfer-Encoding must be dropped and the
	// real body length used, else the internal server mis-reads the body.
	tun := SSRFTunnel{Kind: "gopher", Endpoint: "https://app/fetch", Param: "u", InnerHost: "internal:5000"}
	inner := ReplayRequest{
		Method: "POST",
		URL:    "http://internal:5000/x",
		Headers: []ReplayHeader{
			{Name: "Content-Length", Value: "9999"},
			{Name: "Transfer-Encoding", Value: "chunked"},
		},
		Body: []byte("abcd"),
	}
	out, _, err := wrapSSRF(tun, inner)
	if err != nil {
		t.Fatalf("wrapSSRF: %v", err)
	}
	u, _ := url.Parse(out.URL)
	_, raw := decodeGopher(t, u.Query().Get("u"))
	if strings.Contains(raw, "9999") || strings.Contains(strings.ToLower(raw), "transfer-encoding") {
		t.Errorf("stale Content-Length/Transfer-Encoding leaked:\n%q", raw)
	}
	if !strings.Contains(raw, "Content-Length: 4\r\n") {
		t.Errorf("Content-Length not recomputed to 4:\n%q", raw)
	}
}

func TestWrapSSRFGopherExplicitHostHeaderWins(t *testing.T) {
	tun := SSRFTunnel{Kind: "gopher", Endpoint: "https://app/fetch", Param: "u", InnerHost: "internal:5000"}
	inner := ReplayRequest{
		Method:  "GET",
		URL:     "http://internal:5000/",
		Headers: []ReplayHeader{{Name: "Host", Value: "vhost.internal"}},
	}
	out, _, err := wrapSSRF(tun, inner)
	if err != nil {
		t.Fatalf("wrapSSRF: %v", err)
	}
	u, _ := url.Parse(out.URL)
	_, raw := decodeGopher(t, u.Query().Get("u"))
	if !strings.Contains(raw, "Host: vhost.internal\r\n") {
		t.Errorf("explicit Host header not honored:\n%q", raw)
	}
	if strings.Contains(raw, "Host: internal:5000\r\n") {
		t.Errorf("tunnel host leaked a second Host header:\n%q", raw)
	}
}

func TestWrapSSRFGopherRejectsHeaderInjection(t *testing.T) {
	tun := SSRFTunnel{Kind: "gopher", Endpoint: "https://app/fetch", Param: "u", InnerHost: "internal:5000"}
	inner := ReplayRequest{
		Method:  "GET",
		URL:     "http://internal:5000/",
		Headers: []ReplayHeader{{Name: "X-Evil", Value: "a\r\nX-Injected: 1"}},
	}
	if _, _, err := wrapSSRF(tun, inner); err == nil {
		t.Fatalf("expected an error for a CRLF-bearing header value")
	}
}

func TestWrapSSRFGopherRequiresInnerHost(t *testing.T) {
	tun := SSRFTunnel{Kind: "gopher", Endpoint: "https://app/fetch", Param: "u"}
	inner := ReplayRequest{Method: "GET", URL: "http://internal:5000/"}
	if _, _, err := wrapSSRF(tun, inner); err == nil {
		t.Fatalf("expected an error when inner_host is missing for a gopher tunnel")
	}
}

func TestWrapSSRFURLParamCarriesGET(t *testing.T) {
	tun := SSRFTunnel{Kind: "urlparam", Endpoint: "https://app/preview?url={TARGET}"}
	inner := ReplayRequest{Method: "GET", URL: "http://internal:5000/admin"}
	out, note, err := wrapSSRF(tun, inner)
	if err != nil {
		t.Fatalf("wrapSSRF: %v", err)
	}
	if note != "" {
		t.Errorf("GET through urlparam should carry cleanly, got note: %q", note)
	}
	if !strings.Contains(out.URL, url.QueryEscape("http://internal:5000/admin")) {
		t.Errorf("inner url not placed in {TARGET}: %q", out.URL)
	}
}

func TestWrapSSRFURLParamReportsDroppedPOSTBody(t *testing.T) {
	// The key regression guard: a POST through a GET-only urlparam primitive must
	// RETURN A NOTE, never silently drop the body (the old failure mode).
	tun := SSRFTunnel{Kind: "urlparam", Endpoint: "https://app/preview", Param: "url"}
	inner := ReplayRequest{Method: "POST", URL: "http://internal:5000/login", Body: []byte("x=1")}
	_, note, err := wrapSSRF(tun, inner)
	if err != nil {
		t.Fatalf("wrapSSRF: %v", err)
	}
	if note == "" || !strings.Contains(note, "gopher") {
		t.Errorf("expected a note steering to a gopher primitive, got %q", note)
	}
}

func TestWrapSSRFUnknownKind(t *testing.T) {
	tun := SSRFTunnel{Kind: "carrier-pigeon", Endpoint: "https://app/x", Param: "u"}
	inner := ReplayRequest{Method: "GET", URL: "http://internal/"}
	if _, _, err := wrapSSRF(tun, inner); err == nil {
		t.Fatalf("expected an error for an unknown tunnel kind")
	}
}

func TestWrapSSRFRequiresEndpoint(t *testing.T) {
	if _, _, err := wrapSSRF(SSRFTunnel{Kind: "gopher"}, ReplayRequest{URL: "http://x/"}); err == nil {
		t.Fatalf("expected an error when endpoint is empty")
	}
}

func TestGopherEncodeOnlyUnreserved(t *testing.T) {
	got := gopherEncode("GET / HTTP/1.1\r\nHost: a\r\n\r\n")
	// Reserved bytes (space, CR, LF, colon, slash) must all be percent-encoded.
	for _, bad := range []string{" ", "\r", "\n", ":", "/"} {
		if strings.Contains(got, bad) {
			t.Errorf("gopherEncode left a raw %q in %q", bad, got)
		}
	}
	if !strings.Contains(got, "%20") || !strings.Contains(got, "%0D%0A") {
		t.Errorf("expected space -> %%20 and CRLF -> %%0D%%0A, got %q", got)
	}
	// Unreserved bytes pass through.
	if !strings.Contains(got, "GET") || !strings.Contains(got, "Host") {
		t.Errorf("unreserved bytes should pass through unescaped: %q", got)
	}
}

func TestPlaceTargetParamFallback(t *testing.T) {
	// No {TARGET} placeholder: the target goes into the named query param.
	out, err := placeTarget("https://app/preview?existing=1", "url", "http://internal/x")
	if err != nil {
		t.Fatalf("placeTarget: %v", err)
	}
	u, _ := url.Parse(out)
	if u.Query().Get("url") != "http://internal/x" {
		t.Errorf("param not set: %q", out)
	}
	if u.Query().Get("existing") != "1" {
		t.Errorf("existing query param dropped: %q", out)
	}
}

func TestPlaceTargetNoPlaceholderNoParam(t *testing.T) {
	if _, err := placeTarget("https://app/preview", "", "http://internal/x"); err == nil {
		t.Fatalf("expected an error with neither {TARGET} nor a param")
	}
}
