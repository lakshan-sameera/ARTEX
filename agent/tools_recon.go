package agent

// recon tools (Artex enhancement #4): first-class, binary-free reconnaissance
// that feeds discovered subdomains and open ports straight into the asset store
// (and therefore the task scope and exploration surface), so the exploitation
// agents act on a broader attack surface. Unlike hand-assembled Bash + ingest,
// these are catalogued tools the model reaches for by name.
//
// Pure Go: subdomain enumeration is a passive Certificate-Transparency lookup
// (crt.sh over net/http); the port scan is a bounded TCP connect scan
// (net.Dialer). Neither needs subfinder/nmap/nuclei in the container, which
// sidesteps the binary-availability problem. Discovered assets are upserted via
// the same AssetStore the ingest tools use, attributed to "recon", and
// auto-scoped to the task.

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	acperm "github.com/Autumn-27/norma/permission"
	actool "github.com/Autumn-27/norma/tool"

	"github.com/Autumn-27/artex/db"
)

var reconHTTPClient = &http.Client{Timeout: 35 * time.Second}

// reconDefaultPorts is a compact high-signal port list used when the caller
// gives no explicit ports (common web, db, admin, and service ports).
var reconDefaultPorts = []int{
	21, 22, 23, 25, 53, 80, 110, 111, 135, 139, 143, 161, 389, 443, 445,
	465, 587, 993, 995, 1433, 1521, 2049, 2375, 3000, 3306, 3389, 5000,
	5432, 5601, 5900, 5985, 6379, 7001, 8000, 8008, 8080, 8081, 8443,
	8888, 9000, 9090, 9200, 11211, 27017,
}

// reconNormalizeHost lowercases, trims, strips a leading wildcard, and drops any
// scheme/port/path so a hostname or a URL both reduce to a bare host.
func reconNormalizeHost(s string) string {
	s = strings.TrimSpace(strings.ToLower(s))
	if s == "" {
		return ""
	}
	s = strings.TrimPrefix(s, "*.")
	if i := strings.Index(s, "://"); i >= 0 {
		s = s[i+3:]
	}
	if i := strings.IndexAny(s, "/:"); i >= 0 {
		s = s[:i]
	}
	return strings.Trim(s, ".")
}

func (t *ToolSet) reconSubdomains() actool.CoreTool {
	const name = "recon_subdomains"
	schema := obj(map[string]any{
		"domain": str("apex/root domain to enumerate, e.g. example.com (no scheme, no path)"),
		"limit":  map[string]any{"type": "integer", "description": "max subdomains to record (default 500, cap 5000)"},
	}, "domain")
	return actool.Build(actool.Spec{
		Name:        name,
		Description: "Passively enumerate subdomains of a domain from Certificate Transparency logs (crt.sh) and record each as a scoped subdomain asset, broadening the attack surface for the exploitation agents. Passive and binary-free: no DNS brute force, no packets sent to the target. Use early on an in-scope root domain, then probe the discovered hosts.",
		Schema:      schema,
		Permissions: func(context.Context, json.RawMessage, acperm.Context) acperm.Decision { return acperm.Allowed() },
		Run: func(ctx context.Context, in json.RawMessage, _ *actool.ToolContext) (actool.Result, error) {
			if t.as == nil {
				return actool.Errorf("recon_subdomains is not enabled: AssetStore is not initialized"), nil
			}
			var a struct {
				Domain string `json:"domain"`
				Limit  int    `json:"limit"`
			}
			if err := json.Unmarshal(in, &a); err != nil {
				return actool.Errorf("invalid input: " + err.Error()), nil
			}
			domain := reconNormalizeHost(a.Domain)
			if domain == "" {
				return actool.Errorf("domain is required (bare apex domain, e.g. example.com)"), nil
			}
			limit := a.Limit
			if limit <= 0 || limit > 5000 {
				limit = 500
			}
			subs, err := reconFetchSubdomains(ctx, domain)
			if err != nil {
				return actool.Errorf("crt.sh query failed: " + err.Error()), nil
			}
			if len(subs) > limit {
				subs = subs[:limit]
			}
			recorded := 0
			for _, sub := range subs {
				id, uerr := t.as.UpsertSubdomain(db.UpsertSubdomainReq{Domain: sub, TaskID: t.taskID})
				if uerr != nil {
					continue
				}
				_ = t.as.SetTaskAssetSource(t.taskID, id, "recon", "crt.sh certificate transparency", nil)
				_ = t.as.AddAutoScope(t.taskID, "subdomain", sub, "", "")
				recorded++
			}
			out := map[string]any{
				"domain":     domain,
				"discovered": len(subs),
				"recorded":   recorded,
				"source":     "crt.sh",
			}
			if len(subs) > 0 {
				preview := subs
				if len(preview) > 20 {
					preview = preview[:20]
				}
				out["sample"] = preview
			}
			return jsonResult(out)
		},
	})
}

// reconFetchSubdomains queries crt.sh for the domain and returns the deduped,
// in-scope subdomains. Parsing is split into reconParseCrtShRows for testing.
func reconFetchSubdomains(ctx context.Context, domain string) ([]string, error) {
	q := url.Values{}
	q.Set("q", "%."+domain)
	q.Set("output", "json")
	reqURL := "https://crt.sh/?" + q.Encode()
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, reqURL, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", "artex-recon")
	req.Header.Set("Accept", "application/json")
	resp, err := reconHTTPClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("crt.sh returned status %d", resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, 48<<20))
	if err != nil {
		return nil, err
	}
	return reconParseCrtShRows(body, domain)
}

func reconParseCrtShRows(body []byte, domain string) ([]string, error) {
	var rows []struct {
		NameValue  string `json:"name_value"`
		CommonName string `json:"common_name"`
	}
	if err := json.Unmarshal(body, &rows); err != nil {
		return nil, fmt.Errorf("decode crt.sh json: %w", err)
	}
	seen := map[string]bool{}
	var out []string
	suffix := "." + domain
	add := func(h string) {
		h = reconNormalizeHost(h)
		if h == "" || seen[h] {
			return
		}
		if h != domain && !strings.HasSuffix(h, suffix) {
			return
		}
		seen[h] = true
		out = append(out, h)
	}
	for _, r := range rows {
		for _, n := range strings.Split(r.NameValue, "\n") {
			add(n)
		}
		add(r.CommonName)
	}
	sort.Strings(out)
	return out, nil
}

func (t *ToolSet) reconPortScan() actool.CoreTool {
	const name = "recon_portscan"
	schema := obj(map[string]any{
		"target": str("host or IP to scan (a host in scope). A hostname is resolved to an IP first."),
		"ports":  str("comma-separated ports and ranges, e.g. \"80,443,8000-8100\". Default: a common-ports list."),
	}, "target")
	return actool.Build(actool.Spec{
		Name:        name,
		Description: "TCP connect-scan a host for open ports and record them on the host's IP asset, broadening the surface for exploitation. Pure-Go connect scan (no nmap, no raw/SYN sockets), bounded concurrency and per-port timeout. Only scan hosts you are authorized to and that are in the task scope.",
		Schema:      schema,
		Permissions: func(context.Context, json.RawMessage, acperm.Context) acperm.Decision { return acperm.Allowed() },
		Run: func(ctx context.Context, in json.RawMessage, _ *actool.ToolContext) (actool.Result, error) {
			if t.as == nil {
				return actool.Errorf("recon_portscan is not enabled: AssetStore is not initialized"), nil
			}
			var a struct {
				Target string `json:"target"`
				Ports  string `json:"ports"`
			}
			if err := json.Unmarshal(in, &a); err != nil {
				return actool.Errorf("invalid input: " + err.Error()), nil
			}
			host := reconNormalizeHost(a.Target)
			if host == "" {
				return actool.Errorf("target is required"), nil
			}
			ports, perr := reconParsePortSpec(a.Ports)
			if perr != nil {
				return actool.Errorf(perr.Error()), nil
			}
			ip := host
			if net.ParseIP(host) == nil {
				addrs, rerr := net.DefaultResolver.LookupHost(ctx, host)
				if rerr != nil || len(addrs) == 0 {
					return actool.Errorf("could not resolve " + host + ": " + reconErrString(rerr)), nil
				}
				ip = addrs[0]
			}
			open := reconScanPorts(ctx, ip, ports)
			svcs := make([]db.PortService, 0, len(open))
			for _, p := range open {
				svcs = append(svcs, db.PortService{Port: p})
			}
			if id, uerr := t.as.UpsertIP(db.UpsertIPReq{IP: ip, OpenPorts: svcs, TaskID: t.taskID}); uerr == nil {
				_ = t.as.SetTaskAssetSource(t.taskID, id, "recon", "tcp connect scan", nil)
				_ = t.as.AddAutoScope(t.taskID, "ip", "", "", ip)
			}
			return jsonResult(map[string]any{
				"target":     host,
				"ip":         ip,
				"scanned":    len(ports),
				"open_ports": open,
			})
		},
	})
}

// reconScanPorts runs a bounded concurrent TCP connect scan and returns the
// sorted open ports. It stops early if ctx is cancelled.
func reconScanPorts(ctx context.Context, ip string, ports []int) []int {
	const concurrency = 100
	const perPort = 1500 * time.Millisecond
	sem := make(chan struct{}, concurrency)
	var mu sync.Mutex
	var open []int
	var wg sync.WaitGroup
	for _, p := range ports {
		select {
		case <-ctx.Done():
			wg.Wait()
			sort.Ints(open)
			return open
		default:
		}
		wg.Add(1)
		sem <- struct{}{}
		go func(port int) {
			defer wg.Done()
			defer func() { <-sem }()
			d := net.Dialer{Timeout: perPort}
			conn, err := d.DialContext(ctx, "tcp", net.JoinHostPort(ip, strconv.Itoa(port)))
			if err == nil {
				_ = conn.Close()
				mu.Lock()
				open = append(open, port)
				mu.Unlock()
			}
		}(p)
	}
	wg.Wait()
	sort.Ints(open)
	return open
}

// reconParsePortSpec parses "80,443,8000-8100" into a deduped sorted port list,
// defaulting to reconDefaultPorts when empty. Ranges are capped to keep a scan
// bounded.
func reconParsePortSpec(spec string) ([]int, error) {
	spec = strings.TrimSpace(spec)
	if spec == "" {
		out := make([]int, len(reconDefaultPorts))
		copy(out, reconDefaultPorts)
		return out, nil
	}
	seen := map[int]bool{}
	var out []int
	addPort := func(p int) error {
		if p < 1 || p > 65535 {
			return fmt.Errorf("port out of range: %d", p)
		}
		if !seen[p] {
			seen[p] = true
			out = append(out, p)
		}
		return nil
	}
	for _, part := range strings.Split(spec, ",") {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		if i := strings.IndexByte(part, '-'); i >= 0 {
			lo, err1 := strconv.Atoi(strings.TrimSpace(part[:i]))
			hi, err2 := strconv.Atoi(strings.TrimSpace(part[i+1:]))
			if err1 != nil || err2 != nil {
				return nil, fmt.Errorf("invalid port range %q", part)
			}
			if lo > hi {
				lo, hi = hi, lo
			}
			if hi-lo > 5000 {
				return nil, fmt.Errorf("port range too large (max 5000): %q", part)
			}
			for p := lo; p <= hi; p++ {
				if err := addPort(p); err != nil {
					return nil, err
				}
			}
		} else {
			p, err := strconv.Atoi(part)
			if err != nil {
				return nil, fmt.Errorf("invalid port %q", part)
			}
			if err := addPort(p); err != nil {
				return nil, err
			}
		}
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("no valid ports parsed")
	}
	if len(out) > 10000 {
		return nil, fmt.Errorf("too many ports (max 10000)")
	}
	sort.Ints(out)
	return out, nil
}

func reconErrString(err error) string {
	if err == nil {
		return "no addresses"
	}
	return err.Error()
}
