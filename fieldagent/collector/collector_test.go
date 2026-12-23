package collector_test

import (
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"meshvpn.local/lab/fieldagent/collector"
)

func TestRefusals(t *testing.T) {
	dir := t.TempDir()
	testers := filepath.Join(dir, "testers")
	if err := os.WriteFile(testers, []byte("alice "+collector.TokenHash("tok")+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	s := &collector.Server{Secret: "s3cret", TestersFile: testers, DataDir: dir, ReportDir: filepath.Join(dir, "reports")}
	for name, tc := range map[string]struct {
		method, path, token, body string
		want                      int
	}{
		"ok":            {"POST", "/s3cret/report", "tok", `{"v":1}`, 200},
		"wrong secret":  {"POST", "/other/report", "tok", `{"v":1}`, 404},
		"no secret":     {"GET", "/", "tok", "", 404},
		"wrong token":   {"POST", "/s3cret/report", "nope", `{"v":1}`, 404},
		"no token":      {"GET", "/s3cret/manifest", "", "", 404},
		"testers file":  {"GET", "/s3cret/bin/../testers", "tok", "", 404},
		"not json":      {"POST", "/s3cret/report", "tok", "x", 400},
		"too large":     {"POST", "/s3cret/report", "tok", strings.Repeat("x", collector.MaxReportBytes+1), 413},
		"wrong version": {"POST", "/s3cret/report", "tok", `{"v":2}`, 400},
	} {
		r := httptest.NewRequest(tc.method, tc.path, strings.NewReader(tc.body))
		if tc.token != "" {
			r.Header.Set("Authorization", "Bearer "+tc.token)
		}
		w := httptest.NewRecorder()
		s.ServeHTTP(w, r)
		if w.Code != tc.want {
			t.Errorf("%s: status %d, want %d (%s)", name, w.Code, tc.want, http.StatusText(w.Code))
		}
	}
}
