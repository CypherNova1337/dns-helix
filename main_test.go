package main

import (
	"context"
	"math/rand"
	"net"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"
)

func TestNormalizeDomain(t *testing.T) {
	cases := map[string]string{
		"API.Example.com":                    "api.example.com",
		"  www.example.com.  ":               "www.example.com",
		"*.dev.example.com":                  "dev.example.com",
		"https://app.example.com/login?x":    "app.example.com",
		"http://user@host.example.com:8443/": "host.example.com",
		"mail.example.com:25":                "mail.example.com",
		"_dmarc.example.com":                 "_dmarc.example.com",
		"10.0.0.1":                           "",
		"bad..example.com":                   "",
		"-bad.example.com":                   "",
		"spaces in.example.com":              "",
		"":                                   "",
	}
	for in, want := range cases {
		if got := normalizeDomain(in); got != want {
			t.Errorf("normalizeDomain(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestLoadSeedsRejectsPublicSuffixesAndDupes(t *testing.T) {
	seeds, skipped := loadSeeds([]string{"com", "co.uk", "api.example.com", "API.example.com", "1.2.3.4", "example.co.uk"})
	want := []string{"api.example.com", "example.co.uk"}
	if !reflect.DeepEqual(seeds, want) {
		t.Fatalf("seeds = %v, want %v", seeds, want)
	}
	if skipped != 3 {
		t.Fatalf("skipped = %d, want 3", skipped)
	}
}

func TestSplitDomain(t *testing.T) {
	parts, root, ok := splitDomain("a.b.example.co.uk")
	if !ok || root != "example.co.uk" || !reflect.DeepEqual(parts, []string{"a", "b"}) {
		t.Fatalf("got %v %q %v", parts, root, ok)
	}
	if parts, root, ok := splitDomain("example.com"); !ok || root != "example.com" || len(parts) != 0 {
		t.Fatalf("apex: got %v %q %v", parts, root, ok)
	}
	if _, _, ok := splitDomain("com"); ok {
		t.Fatal("bare TLD must not be expandable")
	}
}

func collect(parts []string, root string, words []string) map[string]bool {
	got := map[string]bool{}
	generate(parts, root, words, func(s string) bool { got[s] = true; return true })
	return got
}

func TestGenerateStrategies(t *testing.T) {
	got := collect([]string{"api"}, "example.com", []string{"dev"})
	for _, want := range []string{
		"dev.api.example.com", "api.dev.example.com", // insertion
		"dev.example.com",                            // sibling substitution
		"dev-api.example.com", "api-dev.example.com", // dash joins
		"api1.example.com", "api2.example.com", "api3.example.com", // numeric suffix
		"staging.api.example.com", "us-east-1.api.example.com", // prefixes
	} {
		if !got[want] {
			t.Errorf("missing %s", want)
		}
	}
	for name := range got {
		if !validName(name) || !strings.HasSuffix(name, ".example.com") {
			t.Errorf("generated invalid or out-of-scope name %q", name)
		}
	}
}

func TestGenerateNumbersEditInPlaceAndKeepPadding(t *testing.T) {
	got := collect([]string{"web01"}, "example.com", nil)
	for _, want := range []string{"web02.example.com", "web04.example.com", "web00.example.com"} {
		if !got[want] {
			t.Errorf("missing %s", want)
		}
	}
	if got["web2.example.com"] {
		t.Error("padding was dropped")
	}

	// The second number must be edited, not the first occurrence of its digits.
	got = collect([]string{"api10-1"}, "example.com", nil)
	if !got["api10-2.example.com"] {
		t.Error("expected api10-2 (edit the trailing number)")
	}
	if !got["api11-1.example.com"] {
		t.Error("expected api11-1 (edit the leading number)")
	}
}

func TestGenerateStopsWhenEmitRefuses(t *testing.T) {
	calls := 0
	complete := generate([]string{"api"}, "example.com", []string{"a", "b", "c"}, func(string) bool {
		calls++
		return calls < 3
	})
	if complete || calls != 3 {
		t.Fatalf("complete=%v calls=%d, want early stop after 3", complete, calls)
	}
}

func TestResumeRoundTrip(t *testing.T) {
	path := filepath.Join(t.TempDir(), "run.state")
	if err := writeResume(path, []string{"api.example.com"}, []string{"dev.api.example.com"}); err != nil {
		t.Fatal(err)
	}
	lines, err := readLines(path)
	if err != nil {
		t.Fatal(err)
	}
	seeds, exact := parseResume(lines)
	if !reflect.DeepEqual(seeds, []string{"api.example.com"}) || !reflect.DeepEqual(exact, []string{"dev.api.example.com"}) {
		t.Fatalf("seeds=%v exact=%v", seeds, exact)
	}

	// Files from older versions are plain lines: all seeds.
	seeds, exact = parseResume([]string{"a.example.com", "b.example.com"})
	if len(seeds) != 2 || len(exact) != 0 {
		t.Fatalf("legacy: seeds=%v exact=%v", seeds, exact)
	}
}

func TestPacerRate(t *testing.T) {
	p := newPacer(200) // 5ms apart
	ctx := context.Background()
	start := time.Now()
	for i := 0; i < 21; i++ {
		p.wait(ctx)
	}
	if el := time.Since(start); el < 90*time.Millisecond {
		t.Fatalf("21 waits at 200/s took %v, expected ~100ms", el)
	}
	if newPacer(0) != nil || newPacer(2_000_000_000) != nil {
		t.Fatal("expected unlimited pacer")
	}
	cctx, cancel := context.WithCancel(ctx)
	cancel()
	if newPacer(1).wait(cctx) {
		t.Fatal("wait should fail on a cancelled context")
	}
}

// fakeDNS answers A queries from a fixed table. A key starting with "*."
// acts as a wildcard for any deeper name, and a comma-separated value
// answers with one of its addresses at random.
func fakeDNS(t *testing.T, records map[string]string) string {
	return fakeDNSWith(t, records, fakeOpts{})
}

type fakeOpts struct {
	refuseFirst int64  // answer the first N queries with REFUSED
	hijack      string // answer NXDOMAIN with this address instead
}

func fakeDNSWith(t *testing.T, records map[string]string, opts fakeOpts) string {
	t.Helper()
	var served atomic.Int64
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { pc.Close() })
	go func() {
		buf := make([]byte, 1500)
		for {
			n, addr, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}
			var msg dnsmessage.Message
			if msg.Unpack(buf[:n]) != nil || len(msg.Questions) == 0 {
				continue
			}
			q := msg.Questions[0]
			name := strings.TrimSuffix(strings.ToLower(q.Name.String()), ".")
			ip, ok := records[name]
			if !ok {
				for k, v := range records {
					if strings.HasPrefix(k, "*.") && strings.HasSuffix(name, k[1:]) {
						ip, ok = v, true
						break
					}
				}
			}
			resp := dnsmessage.Message{
				Header:    dnsmessage.Header{ID: msg.ID, Response: true, Authoritative: true, RCode: dnsmessage.RCodeSuccess},
				Questions: msg.Questions,
			}
			if !ok && opts.hijack != "" {
				ip, ok = opts.hijack, true
			}
			if pool := strings.Split(ip, ","); len(pool) > 1 {
				ip = pool[rand.Intn(len(pool))]
			}
			if served.Add(1) <= opts.refuseFirst {
				resp.RCode = dnsmessage.RCodeRefused
			} else if !ok {
				resp.RCode = dnsmessage.RCodeNameError
			} else if q.Type == dnsmessage.TypeA {
				var a [4]byte
				copy(a[:], net.ParseIP(ip).To4())
				resp.Answers = []dnsmessage.Resource{{
					Header: dnsmessage.ResourceHeader{Name: q.Name, Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET, TTL: 60},
					Body:   &dnsmessage.AResource{A: a},
				}}
			}
			out, err := resp.Pack()
			if err == nil {
				pc.WriteTo(out, addr)
			}
		}
	}()
	return pc.LocalAddr().String()
}

func TestLookupAndWildcardFilter(t *testing.T) {
	addr := fakeDNS(t, map[string]string{
		"real.example.com":     "10.0.0.1",
		"*.wild.example.com":   "10.9.9.9",
		"api.wild.example.com": "10.0.0.2",
	})
	r := newResolver([]string{addr}, time.Second)
	ctx := context.Background()

	if ips, res := lookup(ctx, r, nil, "real.example.com", 2, time.Second); res != found || ips[0] != "10.0.0.1" {
		t.Fatalf("real: %v %v", ips, res)
	}
	if _, res := lookup(ctx, r, nil, "nope.example.com", 2, time.Second); res != notFound {
		t.Fatalf("nope: %v", res)
	}

	wf := &wildcardFilter{attempts: 2, timeout: time.Second}
	check := func(name string) bool {
		ips, res := lookup(ctx, r, nil, name, 2, time.Second)
		if res != found {
			t.Fatalf("%s did not resolve", name)
		}
		return wf.matches(ctx, r, name, ips)
	}
	if check("real.example.com") {
		t.Error("real.example.com flagged as wildcard")
	}
	if !check("anything.wild.example.com") {
		t.Error("anything.wild.example.com should be wildcard noise")
	}
	if check("api.wild.example.com") {
		t.Error("api.wild.example.com has its own address and must be kept")
	}

	cctx, cancel := context.WithCancel(ctx)
	cancel()
	if _, res := lookup(cctx, r, nil, "real.example.com", 2, time.Second); res != cancelled {
		t.Fatalf("cancelled ctx: %v", res)
	}
}

func TestLookupRetriesRefused(t *testing.T) {
	addr := fakeDNSWith(t, map[string]string{"real.example.com": "10.0.0.1"}, fakeOpts{refuseFirst: 12})
	r := newResolver([]string{addr}, time.Second)
	p := newPacer(1000)
	if ips, res := lookup(context.Background(), r, p, "real.example.com", 1, time.Second); res != found || ips[0] != "10.0.0.1" {
		t.Fatalf("REFUSED should be retried, got %v %v", ips, res)
	}
	if p.interval <= p.base {
		t.Fatalf("pacer should have slowed down after REFUSED: %v", p.interval)
	}
}

func TestRotatingWildcard(t *testing.T) {
	addr := fakeDNS(t, map[string]string{
		"*.cdn.example.com":    "10.8.0.1,10.8.0.2,10.8.0.3,10.8.0.4,10.8.0.5,10.8.0.6,10.8.0.7,10.8.0.8",
		"shop.cdn.example.com": "10.0.0.5",
	})
	r := newResolver([]string{addr}, time.Second)
	ctx := context.Background()
	wf := &wildcardFilter{attempts: 2, timeout: time.Second}
	for i := 0; i < 20; i++ {
		name := randomLabel() + ".cdn.example.com"
		ips, res := lookup(ctx, r, nil, name, 2, time.Second)
		if res != found {
			t.Fatalf("%s did not resolve", name)
		}
		if !wf.matches(ctx, r, name, ips) {
			t.Fatalf("%s (%v) slipped through the rotating wildcard", name, ips)
		}
	}
	ips, _ := lookup(ctx, r, nil, "shop.cdn.example.com", 2, time.Second)
	if wf.matches(ctx, r, "shop.cdn.example.com", ips) {
		t.Fatal("a real host under a rotating wildcard must be kept")
	}
}

func TestDropHijackers(t *testing.T) {
	honest := fakeDNS(t, map[string]string{"real.example.com": "10.0.0.1"})
	hijack := fakeDNSWith(t, map[string]string{"real.example.com": "10.0.0.1"}, fakeOpts{hijack: "10.6.6.6"})
	kept, dropped := dropHijackers([]string{honest, hijack}, time.Second)
	if dropped != 1 || len(kept) != 1 || kept[0] != honest {
		t.Fatalf("kept %v, dropped %d", kept, dropped)
	}
}

func TestWriteFileAtomicReplaces(t *testing.T) {
	path := filepath.Join(t.TempDir(), "out.txt")
	if err := os.WriteFile(path, []byte("old\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := writeFileAtomic(path, "new\n"); err != nil {
		t.Fatal(err)
	}
	b, _ := os.ReadFile(path)
	info, _ := os.Stat(path)
	if string(b) != "new\n" || info.Mode().Perm() != 0o600 {
		t.Fatalf("content %q mode %v", b, info.Mode().Perm())
	}
}
