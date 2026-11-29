package agent

import (
	"reflect"
	"testing"
)

// Enhancement #4: pure-function recon helpers (no network).

func TestReconNormalizeHost(t *testing.T) {
	cases := map[string]string{
		"  Example.COM ":       "example.com",
		"*.foo.com":            "foo.com",
		"https://bar.com/path": "bar.com",
		"baz.com:8080":         "baz.com",
		"host.":                "host",
		"":                     "",
	}
	for in, want := range cases {
		if got := reconNormalizeHost(in); got != want {
			t.Errorf("reconNormalizeHost(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestReconParseCrtShRows(t *testing.T) {
	body := []byte(`[
		{"name_value":"www.example.com\n*.example.com","common_name":"api.example.com"},
		{"name_value":"mail.example.com","common_name":"example.com"},
		{"name_value":"evil.notexample.com","common_name":""},
		{"name_value":"WWW.EXAMPLE.COM","common_name":"api.example.com"}
	]`)
	got, err := reconParseCrtShRows(body, "example.com")
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	want := []string{"api.example.com", "example.com", "mail.example.com", "www.example.com"}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("got %v, want %v", got, want)
	}
}

func TestReconParseCrtShRowsBadJSON(t *testing.T) {
	if _, err := reconParseCrtShRows([]byte("<html>not json</html>"), "example.com"); err == nil {
		t.Errorf("expected an error decoding non-JSON crt.sh body")
	}
}

func TestReconParsePortSpecDefault(t *testing.T) {
	got, err := reconParsePortSpec("")
	if err != nil {
		t.Fatalf("default: %v", err)
	}
	if len(got) == 0 {
		t.Fatalf("default port list is empty")
	}
	if !containsInt(got, 80) || !containsInt(got, 443) {
		t.Errorf("default ports missing 80/443: %v", got)
	}
}

func TestReconParsePortSpecExplicit(t *testing.T) {
	got, err := reconParsePortSpec("80, 443, 8000-8002, 80")
	if err != nil {
		t.Fatalf("explicit: %v", err)
	}
	want := []int{80, 443, 8000, 8001, 8002}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("got %v, want %v", got, want)
	}
}

func TestReconParsePortSpecErrors(t *testing.T) {
	for _, bad := range []string{"70000", "abc", "0", "10-200000"} {
		if _, err := reconParsePortSpec(bad); err == nil {
			t.Errorf("reconParsePortSpec(%q) expected error", bad)
		}
	}
}

func containsInt(xs []int, v int) bool {
	for _, x := range xs {
		if x == v {
			return true
		}
	}
	return false
}
