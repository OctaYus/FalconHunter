package main

import (
	"bufio"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"
)

func TestNormalizeDomains(t *testing.T) {
	got := normalizeDomains([]string{"https://Example.com/path", "example.com", "*.foo.org",
		"bar.net:8443", "# comment", "", "  baz.io  extra"})
	want := []string{"example.com", "foo.org", "bar.net", "baz.io"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("got %v, want %v", got, want)
	}
}

func TestWithParamKeepsPayloadVerbatim(t *testing.T) {
	got, err := withParam("https://a.com/x?file=a.php&id=1", "file", "..%2F..%2Fetc%2Fpasswd%00")
	if err != nil {
		t.Fatal(err)
	}
	if want := "https://a.com/x?file=..%2F..%2Fetc%2Fpasswd%00&id=1"; got != want {
		t.Fatalf("got %s, want %s", got, want)
	}
}

func TestDMARCPolicyRegex(t *testing.T) {
	for rec, want := range map[string]string{
		"v=DMARC1; p=reject; rua=mailto:x@y": "reject",
		"v=DMARC1; sp=reject; p=none":        "none",
	} {
		if m := dmarcPolicyRe.FindStringSubmatch(rec); m == nil || m[1] != want {
			t.Errorf("%q: got %v, want %s", rec, m, want)
		}
	}
}

func TestRunTimeout(t *testing.T) {
	start := time.Now()
	if _, _, err := run(300*time.Millisecond, "sleep", "5"); err == nil || !strings.Contains(err.Error(), "timed out") {
		t.Fatalf("expected timeout error, got %v", err)
	}
	if time.Since(start) > 3*time.Second {
		t.Fatal("timeout did not kill the process promptly")
	}
}

func TestScanStateResume(t *testing.T) {
	dir := t.TempDir()
	newScanState(dir, false).markDone("dirs")
	if !newScanState(dir, true).isDone("dirs") {
		t.Fatal("resume should load finished phases")
	}
	if newScanState(dir, false).isDone("dirs") {
		t.Fatal("a fresh scan should start empty")
	}
}

func TestRunPhaseDoesNotMarkPanickedPhaseDone(t *testing.T) {
	state := newScanState(t.TempDir(), false)
	if !runPhase(state, "boom", func() { panic("x") }) {
		t.Fatal("expected failure to be reported")
	}
	if state.isDone("boom") {
		t.Fatal("panicked phase must not be marked done")
	}
}

func TestFilterURLsMatchesPathOnly(t *testing.T) {
	if !toolInPath("anew") {
		t.Skip("anew not installed")
	}
	dir := t.TempDir()
	src := filepath.Join(dir, "all.txt")
	os.WriteFile(src, []byte("https://docs.foo.com/a\nhttps://x.com/r.PDF?x=1\nhttps://x.com/a?next=/b.pdf\n"), 0644)
	dest := filepath.Join(dir, "docs.txt")
	filterURLsByRegex(src, `\.(pdf|docx?)$`, dest)
	data, _ := os.ReadFile(dest)
	if string(data) != "https://x.com/r.PDF\n" {
		t.Fatalf("got %q", data)
	}
}

func TestOpenRedirectKeepsOnlyPayloadChains(t *testing.T) {
	dir := t.TempDir()
	os.MkdirAll(filepath.Join(dir, "urls"), 0755)
	os.MkdirAll(filepath.Join(dir, "vuln"), 0755)
	os.WriteFile(filepath.Join(dir, "urls", "gf-redirect.txt"),
		[]byte("https://t.com/r?next=/a\nhttps://t.com/r?next=/b\nhttps://t.com/nop\n"), 0644)

	binDir := t.TempDir()
	seenInput := filepath.Join(binDir, "stdin.txt")
	stub := "#!/bin/sh\ncat > " + seenInput + "\n" +
		"printf 'banner\\n'\n" +
		"printf '\\033[32m[FOUND]\\033[0m https://t.com/r?next=//google.com redirects to https://t.com/r?next=//google.com --> https://google.com/\\n'\n" +
		"printf '[FOUND] https://t.com/a redirects to https://t.com/a --> https://t.com/b\\n'\n"
	os.WriteFile(filepath.Join(binDir, "openredirex"), []byte(stub), 0755)
	t.Setenv("PATH", binDir+string(os.PathListSeparator)+os.Getenv("PATH"))

	openRedirectScan(dir)

	in, _ := os.ReadFile(seenInput)
	if string(in) != "https://t.com/r?next=/a\n" {
		t.Fatalf("stdin = %q (want deduped, param-less URL dropped)", in)
	}
	out, _ := os.ReadFile(filepath.Join(dir, "vuln", "open-redirects.txt"))
	lines := strings.Split(strings.TrimSpace(string(out)), "\n")
	if len(lines) != 1 || !strings.Contains(lines[0], "--> https://google.com/") {
		t.Fatalf("hits = %q", out)
	}
}

func lfiTestServer() *httptest.Server {
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		v, _ := url.QueryUnescape(r.URL.RawQuery)
		v, _ = url.QueryUnescape(v)
		switch {
		case r.URL.Path == "/view" && strings.Contains(v, "..") && strings.Contains(v, "etc/passwd"):
			w.Write([]byte("root:x:0:0:root:/root:/bin/bash\n"))
		case r.URL.Path == "/docs":
			w.Write([]byte("<pre>Example: root:x:0:0:root:/root:/bin/bash</pre>"))
		default:
			w.Write([]byte("<html>not found</html>"))
		}
	}))
}

func runLFI(t *testing.T, urls ...string) []lfiHit {
	dir := t.TempDir()
	os.MkdirAll(filepath.Join(dir, "vuln"), 0755)
	os.WriteFile(filepath.Join(dir, "vuln", "lfi-urls.txt"), []byte(strings.Join(urls, "\n")+"\n"), 0644)
	lfiScan(dir, 4, 5)
	f, err := os.Open(filepath.Join(dir, "vuln", "lfi-findings.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	var hits []lfiHit
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		var h lfiHit
		json.Unmarshal(sc.Bytes(), &h)
		hits = append(hits, h)
	}
	return hits
}

func TestLFIDetectsTraversal(t *testing.T) {
	srv := lfiTestServer()
	defer srv.Close()
	hits := runLFI(t, srv.URL+"/view?file=a.txt", srv.URL+"/view?file=b.txt")
	if len(hits) != 1 || hits[0].Confidence != "high" {
		t.Fatalf("hits = %+v (want one deduped high-confidence hit)", hits)
	}
}

func TestLFIIgnoresSignatureAlreadyOnPage(t *testing.T) {
	srv := lfiTestServer()
	defer srv.Close()
	if hits := runLFI(t, srv.URL+"/docs?page=x"); len(hits) != 0 {
		t.Fatalf("expected no hits, got %+v", hits)
	}
}
