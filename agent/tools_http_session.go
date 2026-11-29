package agent

// http_session_* tools (Artex enhancement #1): a session-carrying request layer
// for the exploitation agents. Unlike WebFetch (one-shot, stateless) and the
// operator-only traffic replay, these tools keep a per-task cookie jar, bearer/
// auth headers and CSRF tokens across a chain, and can tunnel an inner request
// — including a POST body — through a target SSRF primitive. All requests still
// go through the recording proxy (see traffic.ReplaySession), so they are
// captured in the Traffic list like any other exchange.
//
// The tools are host-provided: the server builds them with the live
// *traffic.Traffic (which satisfies SessionRequester) and passes them to the
// worker as extra tools (NewWorker's variadic extra). The task id comes from the
// run context (RunInfoFrom), so the session is scoped to the task and shared by
// the workers on it.

import (
	"context"
	"encoding/json"
	"strings"

	"github.com/Autumn-27/artex/traffic"
	acperm "github.com/Autumn-27/norma/permission"
	actool "github.com/Autumn-27/norma/tool"
)

// SessionRequester is the slice of *traffic.Traffic the session tools need. An
// interface keeps the tools testable and the dependency explicit.
type SessionRequester interface {
	ReplaySession(ctx context.Context, req traffic.SessionRequest) (traffic.SessionResult, error)
	ConfigureSession(key traffic.SessionKey, cfg traffic.SessionConfig) error
}

// NewSessionTools returns the http_session_send and http_session_set tools bound
// to req. When req is nil (no recording proxy), the tools report unavailable
// rather than panicking, so a worker built without traffic still runs.
func NewSessionTools(req SessionRequester) []actool.CoreTool {
	return []actool.CoreTool{sessionSendTool(req), sessionSetTool(req)}
}

func headerArraySchema(desc string) map[string]any {
	return map[string]any{
		"type":        "array",
		"description": desc,
		"items": map[string]any{
			"type": "object",
			"properties": map[string]any{
				"name":  str("header name"),
				"value": str("header value"),
			},
			"required": []string{"name", "value"},
		},
	}
}

type sessionHeaderIn struct {
	Name  string `json:"name"`
	Value string `json:"value"`
}

func toReplayHeaders(in []sessionHeaderIn) []traffic.ReplayHeader {
	out := make([]traffic.ReplayHeader, 0, len(in))
	for _, h := range in {
		out = append(out, traffic.ReplayHeader{Name: h.Name, Value: h.Value})
	}
	return out
}

func sessionName(s string) string {
	if strings.TrimSpace(s) == "" {
		return "default"
	}
	return strings.TrimSpace(s)
}

func sessionSendTool(req SessionRequester) actool.CoreTool {
	const name = "http_session_send"
	schema := obj(map[string]any{
		"session": str("session name within this task (default \"default\"); all requests sharing a name share a cookie jar, persistent headers and CSRF state"),
		"method":  str("HTTP method, e.g. GET, POST"),
		"url":     str("absolute http/https URL"),
		"headers": headerArraySchema("per-request headers (merged under the session's persistent headers, which win)"),
		"body":    str("request body (sent as-is)"),
		"follow_redirects": map[string]any{
			"type":        "boolean",
			"description": "follow up to 10 redirects carrying the cookie jar (so a login 302 chain completes in one call); default false",
		},
		"apply_rules": map[string]any{
			"type":        "boolean",
			"description": "apply the capture rewrite rules to this request; default false (send raw, so exploit payloads are not rewritten)",
		},
	}, "method", "url")

	return actool.Build(actool.Spec{
		Name: name,
		Description: "Send an HTTP request inside a stateful session. The session's cookie jar (Set-Cookie captured automatically), persistent headers (Authorization/custom), and CSRF token are applied; the response's cookies and any CSRF token are captured for the next request. If the session has an SSRF tunnel configured (http_session_set), the request — including a POST body — is wrapped through it. Goes through the recording proxy, so it appears in the Traffic list. Use this (not WebFetch) for any multi-step authenticated exploitation: log in once, then every subsequent request stays authenticated.",
		Schema:      schema,
		Permissions: func(context.Context, json.RawMessage, acperm.Context) acperm.Decision { return acperm.Allowed() },
		Run: func(ctx context.Context, in json.RawMessage, _ *actool.ToolContext) (actool.Result, error) {
			if req == nil {
				return actool.Errorf("http_session_send unavailable: no recording proxy is wired for this run"), nil
			}
			var a struct {
				Session         string            `json:"session"`
				Method          string            `json:"method"`
				URL             string            `json:"url"`
				Headers         []sessionHeaderIn `json:"headers"`
				Body            string            `json:"body"`
				FollowRedirects bool              `json:"follow_redirects"`
				ApplyRules      bool              `json:"apply_rules"`
			}
			if err := json.Unmarshal(in, &a); err != nil {
				return actool.Errorf("invalid input: " + err.Error()), nil
			}
			key := traffic.SessionKey{TaskID: RunInfoFrom(ctx).TaskID, Name: sessionName(a.Session)}
			sreq := traffic.SessionRequest{
				Key:             key,
				FollowRedirects: a.FollowRedirects,
				ReplayRequest: traffic.ReplayRequest{
					Method:     a.Method,
					URL:        a.URL,
					Headers:    toReplayHeaders(a.Headers),
					Body:       []byte(a.Body),
					ApplyRules: a.ApplyRules,
				},
			}
			res, err := req.ReplaySession(ctx, sreq)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			out := map[string]any{
				"status":      res.Status,
				"duration_ms": res.DurationMS,
				"recorded":    res.Recorded,
				"raw":         res.Raw,
			}
			if res.Truncated {
				out["truncated"] = true
			}
			if len(res.CapturedCookies) > 0 {
				out["session_cookies"] = res.CapturedCookies
			}
			if res.CSRFToken != "" {
				out["csrf_token_captured"] = true
			}
			if res.Tunneled {
				out["tunneled"] = true
			}
			if res.Note != "" {
				out["note"] = res.Note
			}
			return jsonResult(out)
		},
	})
}

func sessionSetTool(req SessionRequester) actool.CoreTool {
	const name = "http_session_set"
	schema := obj(map[string]any{
		"session":       str("session name within this task (default \"default\")"),
		"set_headers":   headerArraySchema("persistent headers attached to every request in this session (e.g. Authorization: Bearer …)"),
		"clear_headers": map[string]any{"type": "array", "description": "persistent header names to remove", "items": map[string]any{"type": "string"}},
		"reset":         map[string]any{"type": "boolean", "description": "drop all session state (cookies, headers, CSRF, tunnel)"},
		"csrf": obj(map[string]any{
			"extract_regex":  str("capture the CSRF token from a response body; first submatch group is the token"),
			"extract_header": str("read the token from this response header instead (takes precedence)"),
			"inject_header":  str("send the captured token as this request header"),
			"inject_field":   str("set this field in a form-urlencoded request body to the captured token"),
			"inject_param":   str("set this query parameter to the captured token"),
		}),
		"tunnel": obj(map[string]any{
			"kind":       str("\"gopher\" (encodes the full inner request incl. body into a gopher:// URL — lands authenticated internal POSTs) or \"urlparam\" (a ?url= fetcher; GET only, a body cannot be carried)"),
			"endpoint":   str("the SSRF endpoint URL; may contain {TARGET} for the url-encoded inner/gopher URL"),
			"param":      str("query parameter carrying the inner/gopher URL when endpoint has no {TARGET}"),
			"inner_host": str("host:port the inner request targets through the SSRF (required for gopher), e.g. internal:5000"),
			"method":     str("outer request method to the SSRF endpoint (default GET)"),
		}),
	}, "")

	return actool.Build(actool.Spec{
		Name: name,
		Description: "Configure a session without sending a request: set/clear persistent headers (bearer tokens, custom headers), configure automatic CSRF handling, declare an SSRF tunnel to route subsequent requests through (so an authenticated POST body is carried, not dropped), or reset all state. Cookies are captured automatically by http_session_send, so a login needs no setup here.",
		Schema:      schema,
		Permissions: func(context.Context, json.RawMessage, acperm.Context) acperm.Decision { return acperm.Allowed() },
		Run: func(ctx context.Context, in json.RawMessage, _ *actool.ToolContext) (actool.Result, error) {
			if req == nil {
				return actool.Errorf("http_session_set unavailable: no recording proxy is wired for this run"), nil
			}
			var a struct {
				Session      string            `json:"session"`
				SetHeaders   []sessionHeaderIn `json:"set_headers"`
				ClearHeaders []string          `json:"clear_headers"`
				Reset        bool              `json:"reset"`
				CSRF         *struct {
					ExtractRegex  string `json:"extract_regex"`
					ExtractHeader string `json:"extract_header"`
					InjectHeader  string `json:"inject_header"`
					InjectField   string `json:"inject_field"`
					InjectParam   string `json:"inject_param"`
				} `json:"csrf"`
				Tunnel *struct {
					Kind      string `json:"kind"`
					Endpoint  string `json:"endpoint"`
					Param     string `json:"param"`
					InnerHost string `json:"inner_host"`
					Method    string `json:"method"`
				} `json:"tunnel"`
			}
			if err := json.Unmarshal(in, &a); err != nil {
				return actool.Errorf("invalid input: " + err.Error()), nil
			}
			cfg := traffic.SessionConfig{
				SetHeaders:   toReplayHeaders(a.SetHeaders),
				ClearHeaders: a.ClearHeaders,
				Reset:        a.Reset,
			}
			if a.CSRF != nil {
				cfg.CSRF = &traffic.CSRFConfig{
					ExtractRegex:  a.CSRF.ExtractRegex,
					ExtractHeader: a.CSRF.ExtractHeader,
					InjectHeader:  a.CSRF.InjectHeader,
					InjectField:   a.CSRF.InjectField,
					InjectParam:   a.CSRF.InjectParam,
				}
			}
			if a.Tunnel != nil {
				cfg.Tunnel = &traffic.SSRFTunnel{
					Kind:      a.Tunnel.Kind,
					Endpoint:  a.Tunnel.Endpoint,
					Param:     a.Tunnel.Param,
					InnerHost: a.Tunnel.InnerHost,
					Method:    a.Tunnel.Method,
				}
			}
			key := traffic.SessionKey{TaskID: RunInfoFrom(ctx).TaskID, Name: sessionName(a.Session)}
			if err := req.ConfigureSession(key, cfg); err != nil {
				return actool.Errorf(err.Error()), nil
			}
			return jsonResult(map[string]any{"ok": true, "session": sessionName(a.Session)})
		},
	})
}
