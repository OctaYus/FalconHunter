package main

import (
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"
	"time"
)

func TestCnameLineRejectsSelfReferenceAndNormalizes(t *testing.T) {
	cases := []struct {
		host, target string
		want         string
		ok           bool
	}{
		// Trailing dots are stripped on both sides.
		{"a.example.com", "t.cloudfront.net.", "a.example.com > t.cloudfront.net", true},
		{"a.example.com.", "t.cloudfront.net", "a.example.com > t.cloudfront.net", true},
		{" a.example.com ", " t.s3.amazonaws.com. ", "a.example.com > t.s3.amazonaws.com", true},
		// A resolver reports "no CNAME" by echoing the host back; that is not a hop.
		{"a.example.com", "a.example.com.", "", false},
		{"a.example.com", "A.EXAMPLE.COM", "", false},
		// Empty either side is never a usable line.
		{"", "t.example.com", "", false},
		{"a.example.com", "", "", false},
		{"a.example.com", ".", "", false},
	}
	for _, c := range cases {
		got, ok := cnameLine(c.host, c.target)
		if ok != c.ok || got != c.want {
			t.Errorf("cnameLine(%q, %q) = (%q, %v), want (%q, %v)",
				c.host, c.target, got, ok, c.want, c.ok)
		}
	}
}

// The format is a contract with bucketsCLI, which splits on whitespace and reads
// parts[2] as the target. If that ever stops holding, bucket discovery goes blind.
func TestCnameLineStaysParsableByBucketsCLI(t *testing.T) {
	line, ok := cnameLine("assets.example.com", "my-bucket.s3.amazonaws.com.")
	if !ok {
		t.Fatal("expected a line")
	}
	parts := strings.Fields(line)
	if len(parts) < 3 {
		t.Fatalf("bucketsCLI needs >=3 fields, got %d from %q", len(parts), line)
	}
	if parts[2] != "my-bucket.s3.amazonaws.com" {
		t.Errorf("parts[2] = %q, want the CNAME target", parts[2])
	}
}

func TestParseDNSXCNAMEsHandlesChainsJunkAndDuplicates(t *testing.T) {
	// First record is real dnsx -cname -json output, captured verbatim.
	input := []byte(`{"host":"www.github.com","ttl":3589,"resolver":["8.8.8.8:53"],"cname":["github.com"],"all":["www.github.com.\t3589\tIN\tCNAME\tgithub.com."],"status_code":"NOERROR"}
` + `{"host":"a.example.com","cname":["cdn.example.net","bucket.s3.amazonaws.com"]}
` + `{"host":"a.example.com","cname":["cdn.example.net"]}
` + `{"host":"noc.example.com","cname":[]}
` + `{"host":"self.example.com","cname":["self.example.com."]}

                  _             __  __
not json at all
{"host":"truncated.example.com","cname":["x.exa`)

	seen := map[string]struct{}{}
	parseDNSXCNAMEs(input, seen)

	got := make([]string, 0, len(seen))
	for k := range seen {
		got = append(got, k)
	}
	sort.Strings(got)

	want := []string{
		// Both hops of the chain are kept, so a bucket behind a CDN is still found.
		"a.example.com > bucket.s3.amazonaws.com",
		"a.example.com > cdn.example.net", // deduped across two records
		"www.github.com > github.com",
	}
	if strings.Join(got, "\n") != strings.Join(want, "\n") {
		t.Errorf("parsed:\n%s\nwant:\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
}

// getCNAME must leave no stale CNAMEs behind: bucketsCLI would otherwise scan
// targets the current scan never resolved.
func TestGetCNAMEDropsStaleOutputWhenNoSourceAvailable(t *testing.T) {
	dir := t.TempDir()
	hosts := filepath.Join(dir, "hosts")
	if err := os.MkdirAll(hosts, 0755); err != nil {
		t.Fatal(err)
	}
	subs := filepath.Join(hosts, "subs-all.txt")
	if err := os.WriteFile(subs, []byte("a.invalid-tld-for-test\n"), 0644); err != nil {
		t.Fatal(err)
	}
	out := filepath.Join(hosts, "cnames.txt")
	stale := "old.example.com > deleted-bucket.s3.amazonaws.com\n"
	if err := os.WriteFile(out, []byte(stale), 0644); err != nil {
		t.Fatal(err)
	}

	// Point tool lookup at an empty dir so neither cnfinder nor dnsx is found.
	t.Setenv("PATH", t.TempDir())
	t.Setenv("HOME", t.TempDir())
	t.Setenv("USERPROFILE", t.TempDir())

	getCNAME(dir)

	data, err := os.ReadFile(out)
	if err == nil && string(data) == stale {
		t.Error("stale cnames.txt survived a run with no CNAME source")
	}
}

// ─── chain walk ──────────────────────────────────────────────────────────────

// stubChain makes dnsxCNAMEsFn answer from a fixed host→target map, so the walk's
// loop prevention, depth cap and dedupe are testable without a resolver.
func stubChain(t *testing.T, graph map[string][]string) *[]int {
	t.Helper()
	prev := dnsxCNAMEsFn
	t.Cleanup(func() { dnsxCNAMEsFn = prev })

	var rounds []int
	dnsxCNAMEsFn = func(listFile string, seen map[string]struct{}) []string {
		hosts, err := readLines(listFile)
		if err != nil {
			t.Fatalf("stub could not read %s: %v", listFile, err)
		}
		rounds = append(rounds, len(hosts))
		var targets []string
		for _, h := range hosts {
			for _, target := range graph[h] {
				if key, ok := cnameLine(h, target); ok {
					seen[key] = struct{}{}
					targets = append(targets, target)
				}
			}
		}
		return targets
	}
	return &rounds
}

func sortedKeys(m map[string]struct{}) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

func TestChainWalkFollowsEveryHop(t *testing.T) {
	rounds := stubChain(t, map[string][]string{
		"www.example.com":  {"a.edgekey.net"},
		"a.edgekey.net":    {"b.akamaiedge.net"},
		"b.akamaiedge.net": {"c.deep.net"},
	})
	seen := map[string]struct{}{}
	dnsxCNAMEChain([]string{"www.example.com"}, seen)

	want := []string{
		"a.edgekey.net > b.akamaiedge.net",
		"b.akamaiedge.net > c.deep.net",
		"www.example.com > a.edgekey.net",
	}
	if got := sortedKeys(seen); strings.Join(got, "|") != strings.Join(want, "|") {
		t.Errorf("hops = %v, want %v", got, want)
	}
	// One round per hop, then a round that finds nothing and stops the walk.
	if len(*rounds) != 4 {
		t.Errorf("rounds = %v, want 4 (3 hops + 1 terminating)", *rounds)
	}
}

// A CNAME loop must not spin: each host is queried at most once.
func TestChainWalkStopsOnLoop(t *testing.T) {
	rounds := stubChain(t, map[string][]string{
		"a.example.com": {"b.example.com"},
		"b.example.com": {"a.example.com"},
	})
	seen := map[string]struct{}{}

	done := make(chan struct{})
	go func() { dnsxCNAMEChain([]string{"a.example.com"}, seen); close(done) }()
	select {
	case <-done:
	case <-time.After(10 * time.Second):
		t.Fatal("chain walk spun on a CNAME loop")
	}

	want := []string{"a.example.com > b.example.com", "b.example.com > a.example.com"}
	if got := sortedKeys(seen); strings.Join(got, "|") != strings.Join(want, "|") {
		t.Errorf("hops = %v, want %v", got, want)
	}
	for i, n := range *rounds {
		if n != 1 {
			t.Errorf("round %d queried %d hosts, want 1 (a host was requeued)", i, n)
		}
	}
}

// An unbounded chain must stop at maxCNAMEDepth rather than run forever.
func TestChainWalkHonoursDepthCap(t *testing.T) {
	graph := map[string][]string{}
	for i := 0; i < 50; i++ {
		graph[fmt.Sprintf("h%d.example.com", i)] = []string{fmt.Sprintf("h%d.example.com", i+1)}
	}
	rounds := stubChain(t, graph)
	seen := map[string]struct{}{}
	dnsxCNAMEChain([]string{"h0.example.com"}, seen)

	if len(*rounds) != maxCNAMEDepth {
		t.Errorf("rounds = %d, want the %d-deep cap", len(*rounds), maxCNAMEDepth)
	}
	if len(seen) != maxCNAMEDepth {
		t.Errorf("hops = %d, want %d", len(seen), maxCNAMEDepth)
	}
}
