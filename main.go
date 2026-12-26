package main

import (
	"bufio"
	"context"
	_ "embed"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"math/rand"
	"net"
	"os"
	"os/signal"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"golang.org/x/net/publicsuffix"
)

const version = "1.2.0"

// Bundled defaults compiled into the binary so a scan works from any directory,
// even when no words.txt / resolver list is present on disk. An on-disk file
// (default filename in the CWD, or one passed via -w / -r) always wins.
var (
	//go:embed words.txt
	embeddedWords string
	//go:embed recommended_resolvers.txt
	embeddedResolvers string
)

const (
	colorCyan  = "\033[96m"
	colorReset = "\033[0m"

	// maxLabels caps how deep a seed may be before word insertion is skipped,
	// so we don't emit absurdly long names that no resolver will ever answer.
	maxLabels = 6

	maxLabelLen = 63
	maxNameLen  = 253

	// wildcardProbes is how many random names are looked up under a parent
	// zone to learn the addresses its wildcard record hands out.
	wildcardProbes = 3

	// Resume files list seeds (re-expanded on resume) one per line. Lines
	// starting with exactPrefix are names that were already generated and are
	// resolved as-is, never expanded again.
	resumeHeader = "# dns-helix resume v2"
	exactPrefix  = "="
)

var (
	environments = []string{"dev", "staging", "uat", "prod", "test", "qa"}
	regions      = []string{"us-east-1", "us-west-2", "eu-west-1", "eu-central-1", "ap-southeast-1"}
	numRegex     = regexp.MustCompile(`\d{1,3}`)
)

// ASCII art banner
var banner = colorCyan + `
__/\\\\\\\\\\\\_____/\\\\\_____/\\\_____/\\\\\\\\\\\______________/\\\________/\\\__/\\\\\\\\\\\\\\\__/\\\______________/\\\\\\\\\\\__/\\\_______/\\\_
 _\/\\\////////\\\__\/\\\\\\___\/\\\___/\\\/////////\\\___________\/\\\_______\/\\\_\/\\\///////////__\/\\\_____________\/////\\\///__\///\\\___/\\\/__
  _\/\\\______\//\\\_\/\\\/\\\__\/\\\__\//\\\______\///____________\/\\\_______\/\\\_\/\\\_____________\/\\\_________________\/\\\_______\///\\\\\\/____
   _\/\\\_______\/\\\_\/\\\//\\\_\/\\\___\////\\\___________________\/\\\\\\\\\\\\\\\_\/\\\\\\\\\\\_____\/\\\_________________\/\\\_________\//\\\\______
    _\/\\\_______\/\\\_\/\\\\//\\\\/\\\______\////\\\________________\/\\\/////////\\\_\/\\\///////______\/\\\_________________\/\\\__________\/\\\\______
     _\/\\\_______\/\\\_\/\\\_\//\\\/\\\_________\////\\\_____________\/\\\_______\/\\\_\/\\\_____________\/\\\_________________\/\\\__________/\\\\\\_____
      _\/\\\_______/\\\__\/\\\__\//\\\\\\__/\\\______\//\\\____________\/\\\_______\/\\\_\/\\\_____________\/\\\_________________\/\\\________/\\\////\\\___
       _\/\\\\\\\\\\\\/___\/\\\___\//\\\\\_\///\\\\\\\\\\\/_____________\/\\\_______\/\\\_\/\\\\\\\\\\\\\\\_\/\\\\\\\\\\\\\\\__/\\\\\\\\\\\__/\\\/___\///\\\_
        _\////////////_____\///_____\/////____\///////////_______________\///________\///__\///////////////__\///////////////__\///////////__\///_______\///__
` + colorReset

// ---------------------------------------------------------------------------
// Input handling
// ---------------------------------------------------------------------------

// parseLines trims whitespace and drops blank/comment (#) lines, the shared
// filtering used for both on-disk files and the embedded defaults.
func parseLines(text string) []string {
	var lines []string
	scanner := bufio.NewScanner(strings.NewReader(text))
	scanner.Buffer(make([]byte, 0, 64*1024), 1024*1024)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line != "" && !strings.HasPrefix(line, "#") {
			lines = append(lines, line)
		}
	}
	return lines
}

func readLines(path string) ([]string, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	return parseLines(string(data)), nil
}

// validName reports whether name is a syntactically valid hostname we are
// willing to query: lowercase LDH labels (underscore allowed for service
// names), no empty labels, and within the DNS length limits.
func validName(name string) bool {
	if name == "" || len(name) > maxNameLen {
		return false
	}
	for _, label := range strings.Split(name, ".") {
		if label == "" || len(label) > maxLabelLen || label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for i := 0; i < len(label); i++ {
			c := label[i]
			if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-' || c == '_') {
				return false
			}
		}
	}
	return true
}

// normalizeDomain turns whatever upstream tools hand us (URLs, "*.wildcard"
// entries, host:port, trailing dots, mixed case) into a bare lowercase
// hostname, or "" if the line isn't a usable name.
func normalizeDomain(s string) string {
	s = strings.ToLower(strings.TrimSpace(s))
	if i := strings.Index(s, "://"); i >= 0 {
		s = s[i+3:]
	}
	if i := strings.IndexAny(s, "/?#"); i >= 0 {
		s = s[:i]
	}
	if i := strings.LastIndexByte(s, '@'); i >= 0 {
		s = s[i+1:]
	}
	if i := strings.LastIndexByte(s, ':'); i >= 0 {
		s = s[:i]
	}
	for strings.HasPrefix(s, "*.") {
		s = s[2:]
	}
	s = strings.Trim(s, ".")
	if net.ParseIP(s) != nil || !validName(s) {
		return ""
	}
	return s
}

// splitDomain separates a hostname into its subdomain labels and registrable
// root ("a.b.example.co.uk" -> ["a","b"], "example.co.uk"). ok is false for
// names that have no registrable part (bare TLDs, public suffixes), which must
// never be expanded: permuting "com" would mean scanning other people's
// domains.
func splitDomain(domain string) (parts []string, root string, ok bool) {
	root, err := publicsuffix.EffectiveTLDPlusOne(domain)
	if err != nil {
		return nil, "", false
	}
	if domain == root {
		return nil, root, true
	}
	return strings.Split(strings.TrimSuffix(domain, "."+root), "."), root, true
}

// loadSeeds normalizes, validates and de-duplicates raw input lines,
// preserving order. It returns the usable seeds and how many lines were
// dropped.
func loadSeeds(lines []string) (seeds []string, skipped int) {
	seen := make(map[string]struct{}, len(lines))
	for _, line := range lines {
		d := normalizeDomain(line)
		if d == "" {
			skipped++
			continue
		}
		if _, _, ok := splitDomain(d); !ok {
			skipped++
			continue
		}
		if _, dup := seen[d]; dup {
			continue
		}
		seen[d] = struct{}{}
		seeds = append(seeds, d)
	}
	return seeds, skipped
}

// parseResume splits resume-file lines into seeds (to expand) and exact names
// (to resolve as-is). Files written by older versions contain only plain lines
// and are treated as all seeds.
func parseResume(lines []string) (seeds, exact []string) {
	var rawSeeds []string
	seen := make(map[string]struct{})
	for _, line := range lines {
		if strings.HasPrefix(line, exactPrefix) {
			if d := normalizeDomain(line[len(exactPrefix):]); d != "" {
				if _, dup := seen[d]; !dup {
					seen[d] = struct{}{}
					exact = append(exact, d)
				}
			}
			continue
		}
		rawSeeds = append(rawSeeds, line)
	}
	seeds, _ = loadSeeds(rawSeeds)
	return seeds, exact
}

// writeResume writes the resume file atomically so an interrupted save never
// leaves a truncated file behind.
func writeResume(path string, seeds, exact []string) error {
	var b strings.Builder
	b.WriteString(resumeHeader + "\n")
	for _, s := range seeds {
		b.WriteString(s + "\n")
	}
	for _, e := range exact {
		b.WriteString(exactPrefix + e + "\n")
	}
	return writeFileAtomic(path, b.String())
}

func writeFileAtomic(path, content string) error {
	tmp, err := os.CreateTemp(filepath.Dir(path), ".dns-helix-*.tmp")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name()) // no-op after a successful rename
	if _, err := tmp.WriteString(content); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if info, err := os.Stat(path); err == nil {
		_ = os.Chmod(tmp.Name(), info.Mode().Perm())
	} else {
		_ = os.Chmod(tmp.Name(), 0o644)
	}
	return os.Rename(tmp.Name(), path)
}

// ---------------------------------------------------------------------------
// Permutation generation
// ---------------------------------------------------------------------------

// generate emits every permutation of one seed. emit returns false when the
// scan is shutting down, at which point generation stops immediately; the
// return value reports whether generation ran to completion.
//
// Strategies:
//  1. insert each word as a new label at every position   dev.api / api.dev
//  2. swap the leftmost label for each word, and           dev (sibling of api)
//     dash-join each word with it                          dev-api / api-dev
//  3. append 1-3 to a leftmost label that has no digits    api1 api2 api3
//  4. step every number up/down by 1-3, keeping padding    web01 -> web02
//  5. prefix environment and cloud-region labels           staging.api / us-east-1.api
func generate(parts []string, root string, words []string, emit func(string) bool) bool {
	send := func(sub string) bool {
		name := root
		if sub != "" {
			name = sub + "." + root
		}
		if !validName(name) {
			return true // skip, keep going
		}
		return emit(name)
	}
	n := len(parts)
	sub := strings.Join(parts, ".")

	// 1. Word insertion.
	if n+strings.Count(root, ".") <= maxLabels {
		labels := make([]string, n+1)
		for _, w := range words {
			for i := 0; i <= n; i++ {
				copy(labels, parts[:i])
				labels[i] = w
				copy(labels[i+1:], parts[i:])
				if !send(strings.Join(labels, ".")) {
					return false
				}
			}
		}
	}

	if n > 0 {
		first := parts[0]
		rest := ""
		if n > 1 {
			rest = "." + strings.Join(parts[1:], ".")
		}

		// 2. Sibling substitution and dash joins on the leftmost label. Seeds
		// that share a parent zone produce the same siblings, which the workers'
		// de-duplication collapses into one lookup each.
		for _, w := range words {
			if w == first {
				continue
			}
			if !send(w+rest) || !send(w+"-"+first+rest) || !send(first+"-"+w+rest) {
				return false
			}
		}

		// 3. Numeric suffix on a label that has none.
		if !strings.ContainsAny(first, "0123456789") {
			for i := 1; i <= 3; i++ {
				if !send(first + strconv.Itoa(i) + rest) {
					return false
				}
			}
		}

		// 4. Number stepping, editing each number in place.
		for _, loc := range numRegex.FindAllStringIndex(sub, -1) {
			d := sub[loc[0]:loc[1]]
			val, err := strconv.Atoi(d)
			if err != nil {
				continue
			}
			for delta := -3; delta <= 3; delta++ {
				if delta == 0 || val+delta < 0 {
					continue
				}
				num := strconv.Itoa(val + delta)
				if len(num) < len(d) {
					num = strings.Repeat("0", len(d)-len(num)) + num
				}
				if !send(sub[:loc[0]] + num + sub[loc[1]:]) {
					return false
				}
			}
		}
	}

	// 5. Environment and region prefixes.
	for _, list := range [][]string{environments, regions} {
		for _, p := range list {
			label := p
			if sub != "" {
				label = p + "." + sub
			}
			if !send(label) {
				return false
			}
		}
	}
	return true
}

// ---------------------------------------------------------------------------
// Resolution
// ---------------------------------------------------------------------------

// newResolver builds a single resolver that picks a fresh random upstream on
// every dial. Reusing one resolver per worker (instead of allocating one per
// query) avoids per-lookup garbage while still spreading load across the pool
// and giving each retry a different upstream.
func newResolver(resolvers []string, dialTimeout time.Duration) *net.Resolver {
	return &net.Resolver{
		PreferGo: true,
		Dial: func(ctx context.Context, network, _ string) (net.Conn, error) {
			d := net.Dialer{Timeout: dialTimeout}
			// Honour the network Go asks for so truncated answers can fall
			// back to TCP instead of being forced onto UDP.
			return d.DialContext(ctx, network, resolvers[rand.Intn(len(resolvers))])
		},
	}
}

type outcome int

const (
	notFound outcome = iota
	found
	cancelled
)

// lookup resolves name's A records. The name is queried fully qualified so the
// system resolver's search domains are never appended (which would cost extra
// queries per miss and can produce false positives). Transient failures are
// retried against a fresh upstream; only NXDOMAIN or an empty answer is final.
// A REFUSED answer usually means "slow down", so it slows the pacer and is
// retried with backoff without using up the normal attempts.
func lookup(ctx context.Context, r *net.Resolver, pace *pacer, name string, attempts int, timeout time.Duration) ([]string, outcome) {
	ips, res := lookupFamily(ctx, r, pace, "ip4", name, attempts, timeout)
	if res != notFound || !lookupIPv6 {
		return ips, res
	}
	// Asked separately: a combined lookup can report "not found" when the
	// A query was lost but the AAAA query came back empty.
	return lookupFamily(ctx, r, pace, "ip6", name, attempts, timeout)
}

func lookupFamily(ctx context.Context, r *net.Resolver, pace *pacer, family, name string, attempts int, timeout time.Duration) ([]string, outcome) {
	fqdn := name + "."
	refused := 0
	for a := 0; a < attempts; {
		if !pace.wait(ctx) {
			return nil, cancelled
		}
		qctx, cancel := context.WithTimeout(ctx, timeout)
		ips, err := r.LookupIP(qctx, family, fqdn)
		cancel()
		if err == nil && len(ips) > 0 {
			pace.speedUp()
			out := make([]string, len(ips))
			for i, ip := range ips {
				out[i] = ip.String()
			}
			return out, found
		}
		if ctx.Err() != nil {
			return nil, cancelled
		}
		var dnsErr *net.DNSError
		if errors.As(err, &dnsErr) {
			if dnsErr.IsNotFound {
				pace.speedUp()
				return nil, notFound
			}
			if !dnsErr.IsTemporary && !dnsErr.IsTimeout && refused < refusedRetries {
				refused++
				pace.slowDown()
				if !sleepCtx(ctx, refusedBackoff(refused)) {
					return nil, cancelled
				}
				continue
			}
		}
		a++
	}
	return nil, notFound
}

const refusedRetries = 8

// lookupIPv6 (-6) adds an AAAA lookup for names with no A record.
var lookupIPv6 = false

func refusedBackoff(n int) time.Duration {
	d := 50 * time.Millisecond << n
	if d > 2*time.Second {
		d = 2 * time.Second
	}
	return d/2 + time.Duration(rand.Int63n(int64(d/2)))
}

func sleepCtx(ctx context.Context, d time.Duration) bool {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-t.C:
		return true
	case <-ctx.Done():
		return false
	}
}

// wildcardFilter recognises answers that only exist because a parent zone has
// a wildcard record. For each parent it looks up a few random names once,
// remembers the addresses the wildcard hands out, and treats any candidate
// whose addresses are all from that set as wildcard noise.
//
// Some wildcards hand out a different address per query, like a CDN pool.
// When the probes show that, probing continues until no new addresses turn
// up. Under any wildcard parent, a candidate with an unseen address is also
// re-resolved: a real host gives the same answer again, a rotating wildcard
// doesn't.
type wildcardFilter struct {
	attempts int
	timeout  time.Duration
	pace     *pacer
	cache    sync.Map // parent zone -> *wildcardEntry
}

type wildcardEntry struct {
	once     sync.Once
	extend   sync.Once
	mu       sync.Mutex
	ips      map[string]struct{}
	rotating bool
}

func (e *wildcardEntry) covers(ips []string) (known, empty bool) {
	e.mu.Lock()
	defer e.mu.Unlock()
	return subset(ips, e.ips), len(e.ips) == 0
}

const (
	maxWildcardProbes = 48
	stableProbes      = 6 // stop once this many probes in a row add no new address
	recheckLookups    = 3
)

func (w *wildcardFilter) matches(ctx context.Context, r *net.Resolver, name string, ips []string) bool {
	dot := strings.IndexByte(name, '.')
	if dot < 0 || len(ips) == 0 {
		return false
	}
	parent := name[dot+1:]
	// Never probe a public suffix ("com", "co.uk"): it's outside the target.
	if _, err := publicsuffix.EffectiveTLDPlusOne(parent); err != nil {
		return false
	}
	v, _ := w.cache.LoadOrStore(parent, &wildcardEntry{})
	entry := v.(*wildcardEntry)
	entry.once.Do(func() { entry.ips, entry.rotating = w.probe(ctx, r, parent, false) })
	known, empty := entry.covers(ips)
	if empty {
		return false
	}
	if known {
		return true
	}
	// The first unseen address under a wildcard parent means the first
	// probes missed part of its pool: probe again until it stops growing.
	entry.extend.Do(func() {
		more, _ := w.probe(ctx, r, parent, true)
		entry.mu.Lock()
		for ip := range more {
			entry.ips[ip] = struct{}{}
		}
		entry.mu.Unlock()
	})
	if known, _ = entry.covers(ips); known {
		return true
	}
	want := sortedKey(ips)
	for i := 0; i < recheckLookups; i++ {
		again, res := lookup(ctx, r, w.pace, name, w.attempts, w.timeout)
		if res == found && sortedKey(again) != want {
			return true
		}
	}
	return false
}

func (w *wildcardFilter) probe(ctx context.Context, r *net.Resolver, parent string, rotating bool) (map[string]struct{}, bool) {
	set := make(map[string]struct{})
	quiet := 0
	for i := 0; i < maxWildcardProbes; i++ {
		if i >= wildcardProbes && (!rotating || quiet >= stableProbes) {
			break
		}
		ips, res := lookup(ctx, r, w.pace, randomLabel()+"."+parent, w.attempts, w.timeout)
		if res == cancelled {
			break
		}
		if res != found {
			quiet++
			continue
		}
		added := false
		for _, ip := range ips {
			if _, ok := set[ip]; !ok {
				set[ip] = struct{}{}
				added = true
			}
		}
		if added && i > 0 && len(set) > 1 {
			rotating = true
		}
		if added {
			quiet = 0
		} else {
			quiet++
		}
	}
	return set, rotating
}

func subset(ips []string, set map[string]struct{}) bool {
	for _, ip := range ips {
		if _, ok := set[ip]; !ok {
			return false
		}
	}
	return true
}

func sortedKey(ips []string) string {
	s := append([]string(nil), ips...)
	sort.Strings(s)
	return strings.Join(s, ",")
}

// dropHijackers removes resolvers that hand out an address for names that
// can't exist. Those resolvers rewrite NXDOMAIN (often to an ad or search
// page) and would make every candidate look real.
func dropHijackers(resolvers []string, timeout time.Duration) (kept []string, dropped int) {
	bad := make([]bool, len(resolvers))
	sem := make(chan struct{}, 50)
	var wg sync.WaitGroup
	for i, addr := range resolvers {
		wg.Add(1)
		sem <- struct{}{}
		go func(i int, addr string) {
			defer wg.Done()
			defer func() { <-sem }()
			r := newResolver([]string{addr}, timeout)
			for p := 0; p < 2; p++ {
				if _, res := lookup(context.Background(), r, nil, randomLabel()+".com", 2, timeout); res == found {
					bad[i] = true
					return
				}
			}
		}(i, addr)
	}
	wg.Wait()
	for i, addr := range resolvers {
		if bad[i] {
			dropped++
		} else {
			kept = append(kept, addr)
		}
	}
	return kept, dropped
}

func randomLabel() string {
	const chars = "abcdefghijklmnopqrstuvwxyz0123456789"
	b := make([]byte, 16)
	for i := range b {
		b[i] = chars[rand.Intn(len(chars))]
	}
	return string(b)
}

// pacer is a global query-rate limiter. Unlike a shared time.Ticker it never
// drops ticks while workers are busy, so the configured rate is actually
// reached, and it does not burst after an idle period.
//
// It also backs off when resolvers push back: slowDown halves the rate when a
// query is refused, and speedUp creeps back toward the configured rate on
// every answer.
type pacer struct {
	mu       sync.Mutex
	next     time.Time
	base     time.Duration
	interval time.Duration
	lastSlow time.Time
}

const (
	maxPaceInterval = 250 * time.Millisecond // never slower than 4 queries a second
	slowDownEvery   = 250 * time.Millisecond
)

// newPacer returns nil (unlimited) for a non-positive rate or one too high to
// express as a non-zero interval.
func newPacer(perSecond int) *pacer {
	if perSecond <= 0 {
		return nil
	}
	interval := time.Second / time.Duration(perSecond)
	if interval <= 0 {
		return nil
	}
	return &pacer{base: interval, interval: interval}
}

func (p *pacer) slowDown() {
	if p == nil {
		return
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if time.Since(p.lastSlow) < slowDownEvery {
		return
	}
	p.lastSlow = time.Now()
	p.interval *= 2
	if p.interval > maxPaceInterval {
		p.interval = maxPaceInterval
	}
}

func (p *pacer) speedUp() {
	if p == nil {
		return
	}
	p.mu.Lock()
	if p.interval > p.base {
		p.interval -= p.interval / 50
		if p.interval < p.base {
			p.interval = p.base
		}
	}
	p.mu.Unlock()
}

// wait blocks until the caller may send its next query. It returns false if
// ctx is cancelled first.
func (p *pacer) wait(ctx context.Context) bool {
	if p == nil {
		return ctx.Err() == nil
	}
	p.mu.Lock()
	now := time.Now()
	if p.next.Before(now) {
		p.next = now
	}
	at := p.next
	p.next = p.next.Add(p.interval)
	p.mu.Unlock()

	d := time.Until(at)
	if d <= 0 {
		return ctx.Err() == nil
	}
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-t.C:
		return true
	case <-ctx.Done():
		return false
	}
}

func isTerminal(f *os.File) bool {
	info, err := f.Stat()
	return err == nil && info.Mode()&os.ModeCharDevice != 0
}

// ---------------------------------------------------------------------------
// main
// ---------------------------------------------------------------------------

func main() {
	subdomainsFile := flag.String("s", "", "Path to the subdomains file (optional, reads from stdin).")
	wordlistFile := flag.String("w", "words.txt", "Path to the wordlist file (falls back to the built-in list).")
	resolversFile := flag.String("r", "recommended_resolvers.txt", "Path to the DNS resolvers file (falls back to the built-in list).")
	outputFile := flag.String("o", "resolved_subdomains.txt", "Path to the output file.")
	threads := flag.Int("t", 100, "Number of concurrent DNS resolving threads.")
	rateLimit := flag.Int("l", 1000, "Max queries per second to send (0 = unlimited).")
	retries := flag.Int("retries", 2, "Resolution attempts per domain before giving up (min 1).")
	preValidate := flag.Bool("pre-validate", false, "Pre-validate that base domains are resolvable before generating permutations.")
	keepWildcards := flag.Bool("keep-wildcards", false, "Keep names that only resolve because of a wildcard DNS record.")
	resumeFile := flag.String("resume", "", "Resume file: continues from it if it exists, and saves progress to it on Ctrl+C.")
	depth := flag.Int("depth", 1, "Expansion rounds. 2 also permutes the names found in round 1, and so on.")
	ipv6 := flag.Bool("6", false, "Also look up AAAA records for names without an A record, so IPv6-only hosts are found.")
	noResolverCheck := flag.Bool("no-resolver-check", false, "Skip the startup check that drops resolvers which answer for names that don't exist.")
	versionFlag := flag.Bool("version", false, "Print version and exit.")
	flag.Parse()

	// Printed before the banner so `-version` is machine-readable on its own.
	if *versionFlag {
		fmt.Printf("dns-helix %s\n", version)
		return
	}

	// Everything human-facing goes to stderr so stdout stays clean for piping.
	fmt.Fprintln(os.Stderr, banner)
	fmt.Fprintf(os.Stderr, "%78s\n\n", colorCyan+"by CypherNova"+colorReset)

	// Track which flags the user explicitly set so a missing default file can
	// silently fall back to the embedded list, while an explicit -w/-r path that
	// is missing is treated as a real error the user asked for.
	flagSet := make(map[string]bool)
	flag.Visit(func(f *flag.Flag) { flagSet[f.Name] = true })

	// --- Input validation: bad flags should be a clean error, never a panic. ---
	if *threads < 1 {
		log.Fatalf("❌ -t (threads) must be at least 1, got %d", *threads)
	}
	if *rateLimit < 0 {
		log.Fatalf("❌ -l (rate limit) cannot be negative, got %d", *rateLimit)
	}
	if *retries < 1 {
		*retries = 1
	}
	if *depth < 1 {
		*depth = 1
	}
	lookupIPv6 = *ipv6

	log.Println("🚀 Starting DNS-Helix...")

	// --- Load the work: either a resume file, or fresh seeds. ---
	var seeds, exact []string
	isResuming := false
	if *resumeFile != "" {
		if _, err := os.Stat(*resumeFile); err == nil {
			isResuming = true
		} else {
			log.Printf("Resume file %s not found; starting a fresh scan (progress is saved there on Ctrl+C).", *resumeFile)
		}
	}

	if isResuming {
		lines, err := readLines(*resumeFile)
		if err != nil {
			log.Fatalf("❌ Could not read resume file: %v", err)
		}
		seeds, exact = parseResume(lines)
		log.Printf("Resuming scan from %s: %d seeds to expand, %d names to resolve.", *resumeFile, len(seeds), len(exact))
		if len(seeds)+len(exact) == 0 {
			log.Println("Nothing left to resume. Removing the resume file.")
			_ = os.Remove(*resumeFile)
			return
		}
	} else {
		var lines []string
		var err error
		if *subdomainsFile != "" {
			lines, err = readLines(*subdomainsFile)
			if err != nil {
				log.Fatalf("❌ Could not read subdomains file: %v", err)
			}
		} else if !isTerminal(os.Stdin) {
			log.Println("📖 Reading base subdomains from stdin...")
			data, err := io.ReadAll(os.Stdin)
			if err != nil {
				log.Fatalf("❌ Could not read from stdin: %v", err)
			}
			lines = parseLines(string(data))
		} else {
			log.Fatalf("❌ No subdomains provided. Use -s or -resume, or pipe input.")
		}
		var skipped int
		seeds, skipped = loadSeeds(lines)
		if skipped > 0 {
			log.Printf("⚠️  Skipped %d input lines that aren't usable hostnames (IPs, bare TLDs, malformed).", skipped)
		}
		if len(seeds) == 0 {
			log.Fatalf("❌ No base domains to process.")
		}
		log.Printf("Loaded %d domains to process.", len(seeds))
	}

	// The wordlist drives permutation generation, which runs for both fresh and
	// resumed scans, so it is always loaded. If the on-disk file is missing we
	// fall back to the built-in list (unless the user explicitly pointed -w at a
	// path); a genuinely empty wordlist is non-fatal because the number and
	// prefix mutations still generate useful candidates.
	rawWords, err := readLines(*wordlistFile)
	if err != nil {
		if !flagSet["w"] {
			rawWords = parseLines(embeddedWords)
			log.Printf("Loaded %d words from built-in wordlist.", len(rawWords))
		} else {
			log.Printf("⚠️  Could not read wordlist file (%v); continuing with number/prefix mutations only.", err)
		}
	} else {
		log.Printf("Loaded %d words from wordlist.", len(rawWords))
	}
	words := make([]string, 0, len(rawWords))
	seenWords := make(map[string]struct{}, len(rawWords))
	for _, w := range rawWords {
		w = strings.ToLower(w)
		if _, dup := seenWords[w]; dup || !validName(w) || strings.Contains(w, ".") {
			continue
		}
		seenWords[w] = struct{}{}
		words = append(words, w)
	}

	resolvers, err := readLines(*resolversFile)
	if err != nil {
		if !flagSet["r"] {
			resolvers = parseLines(embeddedResolvers)
			log.Printf("Loaded %d DNS resolvers from built-in list.", len(resolvers))
		} else {
			log.Fatalf("❌ Could not read resolvers file: %v", err)
		}
	}
	for i, r := range resolvers {
		if _, _, err := net.SplitHostPort(r); err != nil {
			resolvers[i] = net.JoinHostPort(strings.Trim(r, "[]"), "53")
		}
	}
	if len(resolvers) == 0 {
		log.Fatalf("❌ No DNS resolvers loaded from %s.", *resolversFile)
	}
	log.Printf("Loaded %d DNS resolvers.", len(resolvers))

	const dialTimeout = 1 * time.Second
	const queryTimeout = 2 * time.Second

	if !*noResolverCheck {
		kept, dropped := dropHijackers(resolvers, queryTimeout)
		if dropped > 0 {
			log.Printf("⚠️  Dropped %d resolver(s) that return addresses for names that don't exist.", dropped)
		}
		if len(kept) == 0 {
			log.Fatalf("❌ Every resolver failed the NXDOMAIN check. Use honest resolvers, or -no-resolver-check to use them anyway.")
		}
		resolvers = kept
	}

	pace := newPacer(*rateLimit)

	if *preValidate && !isResuming {
		log.Println("🔍 Pre-validation enabled. Checking base domains first...")
		jobs := make(chan string)
		var mu sync.Mutex
		live := make(map[string]struct{}, len(seeds))
		var wg sync.WaitGroup
		for i := 0; i < *threads; i++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				r := newResolver(resolvers, dialTimeout)
				for d := range jobs {
					if _, res := lookup(context.Background(), r, pace, d, *retries, queryTimeout); res == found {
						mu.Lock()
						live[d] = struct{}{}
						mu.Unlock()
					}
				}
			}()
		}
		for _, d := range seeds {
			jobs <- d
		}
		close(jobs)
		wg.Wait()

		valid := seeds[:0]
		for _, d := range seeds {
			if _, ok := live[d]; ok {
				valid = append(valid, d)
			}
		}
		log.Printf("✅ Pre-validation complete. %d of %d base domains are valid.", len(valid), len(seeds))
		seeds = valid
		if len(seeds) == 0 {
			log.Println("No valid base domains to process. Exiting.")
			return
		}
	}

	// Seeds of a fresh run are names the user already found, so they are never
	// discarded as wildcard noise even if they share the wildcard's address.
	trusted := make(map[string]struct{})
	if !isResuming {
		for _, d := range seeds {
			trusted[d] = struct{}{}
		}
	}

	shutdownCtx, cancelShutdown := context.WithCancel(context.Background())
	defer cancelShutdown()

	workChan := make(chan string, *threads*4)
	resolvedChan := make(chan string, *threads*4)
	var resolverWg, collectorWg sync.WaitGroup
	var generatedCount, attemptedCount, resolvedCount, wildcardCount atomic.Int64

	// attempted tracks every name a worker has picked up so the same name is
	// never looked up twice, even when different strategies overlap.
	var attempted sync.Map

	// Cursors into seeds/exact: on interrupt, everything from the cursor on was
	// never (fully) dispatched and must be preserved for -resume.
	var seedCursor, exactCursor atomic.Int64

	// pending counts names handed to workers and not finished yet, so a
	// round can wait for its last lookups before expanding what it found.
	var pending atomic.Int64
	var roundMu sync.Mutex
	var roundFinds []string
	curSeeds := seeds

	// Names that were in flight when the scan was interrupted.
	var inflightMu sync.Mutex
	var inflight []string
	keepInflight := func(d string) {
		inflightMu.Lock()
		inflight = append(inflight, d)
		inflightMu.Unlock()
	}

	wildcards := &wildcardFilter{attempts: *retries, timeout: queryTimeout, pace: pace}

	// When stdout is piped, stream each new find so dns-helix can feed the
	// next tool directly (e.g. `... | dns-helix | httpx`).
	streamOut := !isTerminal(os.Stdout)
	var stdout *bufio.Writer
	if streamOut {
		stdout = bufio.NewWriter(os.Stdout)
	}

	collectorWg.Add(1)
	foundSubdomains := make(map[string]struct{})
	go func() {
		defer collectorWg.Done()
		for domain := range resolvedChan {
			if _, exists := foundSubdomains[domain]; exists {
				continue
			}
			foundSubdomains[domain] = struct{}{}
			resolvedCount.Add(1)
			if streamOut {
				fmt.Fprintln(stdout, domain)
				stdout.Flush()
			}
		}
	}()

	resolverWg.Add(*threads)
	for i := 0; i < *threads; i++ {
		go func() {
			defer resolverWg.Done()
			r := newResolver(resolvers, dialTimeout)
			for {
				var domain string
				var ok bool
				select {
				case domain, ok = <-workChan:
					if !ok {
						return
					}
				case <-shutdownCtx.Done():
					return
				}
				stop := func() bool {
					defer pending.Add(-1)
					if _, loaded := attempted.LoadOrStore(domain, struct{}{}); loaded {
						return false
					}
					attemptedCount.Add(1)
					ips, res := lookup(shutdownCtx, r, pace, domain, *retries, queryTimeout)
					switch res {
					case cancelled:
						keepInflight(domain)
						return true
					case found:
						if _, isSeed := trusted[domain]; !isSeed && !*keepWildcards {
							wild := wildcards.matches(shutdownCtx, r, domain, ips)
							if shutdownCtx.Err() != nil {
								// Shutdown cut the wildcard check short, so the
								// verdict can't be trusted: decide on resume.
								keepInflight(domain)
								return true
							}
							if wild {
								wildcardCount.Add(1)
								return false
							}
						}
						roundMu.Lock()
						roundFinds = append(roundFinds, domain)
						roundMu.Unlock()
						// The collector drains until resolvedChan is closed after
						// all workers exit, so this send can't block forever and a
						// find is never lost to a shutdown race.
						resolvedChan <- domain
					}
					return false
				}()
				if stop {
					return
				}
			}
		}()
	}

	go func() {
		defer close(workChan)
		emit := func(name string) bool {
			select {
			case workChan <- name:
				generatedCount.Add(1)
				pending.Add(1)
				return true
			case <-shutdownCtx.Done():
				return false
			}
		}
		for i, name := range exact {
			exactCursor.Store(int64(i))
			if !emit(name) {
				return
			}
		}
		exactCursor.Store(int64(len(exact)))
		expanded := make(map[string]struct{})
		round := seeds
		for level := 1; ; level++ {
			roundMu.Lock()
			curSeeds = round
			seedCursor.Store(0)
			roundMu.Unlock()
			for i, seed := range round {
				seedCursor.Store(int64(i))
				expanded[seed] = struct{}{}
				if !emit(seed) {
					return
				}
				parts, root, ok := splitDomain(seed)
				if !ok {
					continue
				}
				if !generate(parts, root, words, emit) {
					return
				}
			}
			seedCursor.Store(int64(len(round)))
			if level >= *depth {
				return
			}
			for pending.Load() > 0 {
				if !sleepCtx(shutdownCtx, 20*time.Millisecond) {
					return
				}
			}
			roundMu.Lock()
			finds := roundFinds
			roundFinds = nil
			roundMu.Unlock()
			var next []string
			for _, f := range finds {
				if _, done := expanded[f]; !done {
					next = append(next, f)
				}
			}
			if len(next) == 0 {
				return
			}
			sort.Strings(next)
			log.Printf("🔁 Round %d: expanding %d names found in round %d.", level+1, len(next), level)
			round = next
		}
	}()

	log.Println("🔥 Processing domains...")
	startTime := time.Now()
	sigs := make(chan os.Signal, 1)
	signal.Notify(sigs, syscall.SIGINT, syscall.SIGTERM)
	ticker := time.NewTicker(1 * time.Second)
	defer ticker.Stop()
	showProgress := isTerminal(os.Stderr)
	done := make(chan struct{})
	go func() {
		resolverWg.Wait()
		close(done)
	}()

	interrupted := false
	for running := true; running; {
		select {
		case <-done:
			running = false
		case <-sigs:
			interrupted = true
			running = false
			cancelShutdown()
			if showProgress {
				fmt.Fprintln(os.Stderr)
			}
			log.Println("⚠️  Ctrl+C detected. Shutting down (press again to quit immediately)...")
			go func() {
				<-sigs
				fmt.Fprintln(os.Stderr)
				log.Println("Forced exit; progress was not saved.")
				os.Exit(130)
			}()
		case <-ticker.C:
			if !showProgress {
				continue
			}
			elapsed := time.Since(startTime).Seconds()
			var qps float64
			if elapsed > 0 {
				qps = float64(attemptedCount.Load()) / elapsed
			}
			fmt.Fprintf(os.Stderr, "\r💡 Generated: %-8d | Attempted: %-8d | Resolved: %-5d | Wildcard: %-5d | %.0f q/s   ",
				generatedCount.Load(), attemptedCount.Load(), resolvedCount.Load(), wildcardCount.Load(), qps)
		}
	}
	if showProgress && !interrupted {
		fmt.Fprintln(os.Stderr)
	}

	resolverWg.Wait()
	close(resolvedChan)
	collectorWg.Wait()

	if wc := wildcardCount.Load(); wc > 0 {
		log.Printf("🃏 Discarded %d names that only resolved through wildcard DNS (use -keep-wildcards to keep them).", wc)
	}

	if interrupted {
		resumePath := *resumeFile
		if resumePath == "" {
			resumePath = fmt.Sprintf("resume-%s.log", time.Now().Format("20060102-150405"))
		}
		// Seeds from the cursor on are re-expanded in full (including the one
		// that was mid-generation). Already-generated names that never got a
		// lookup are kept as exact names so they aren't expanded a second time.
		var remSeeds, remExact []string
		roundMu.Lock()
		if c := int(seedCursor.Load()); c < len(curSeeds) {
			remSeeds = curSeeds[c:]
		}
		roundMu.Unlock()
		seen := make(map[string]struct{})
		for _, s := range remSeeds {
			seen[s] = struct{}{}
		}
		addExact := func(d string) {
			if _, dup := seen[d]; dup {
				return
			}
			if _, done := attempted.Load(d); done {
				return
			}
			seen[d] = struct{}{}
			remExact = append(remExact, d)
		}
		for _, d := range inflight {
			seen[d] = struct{}{}
			remExact = append(remExact, d)
		}
		if c := int(exactCursor.Load()); c < len(exact) {
			for _, d := range exact[c:] {
				addExact(d)
			}
		}
		for d := range workChan {
			addExact(d)
		}

		if len(remSeeds)+len(remExact) == 0 {
			log.Println("No remaining work to save.")
			if isResuming {
				_ = os.Remove(*resumeFile)
			}
		} else if err := writeResume(resumePath, remSeeds, remExact); err != nil {
			log.Printf("❌ Could not write resume file: %v", err)
		} else {
			log.Printf("✅ Saved %d seeds and %d pending names to %s.", len(remSeeds), len(remExact), resumePath)
			log.Printf("   Continue with: dns-helix -resume %s", resumePath)
		}
	} else if isResuming {
		_ = os.Remove(*resumeFile)
		log.Printf("Scan finished; removed resume file %s.", *resumeFile)
	}

	// anew-style output: merge with whatever the output file already holds.
	finalMap := make(map[string]struct{}, len(foundSubdomains))
	if existing, err := readLines(*outputFile); err == nil {
		log.Printf("📖 Found existing output file. Merging %d domains.", len(existing))
		for _, d := range existing {
			finalMap[d] = struct{}{}
		}
	}
	for d := range foundSubdomains {
		finalMap[d] = struct{}{}
	}
	finalDomains := make([]string, 0, len(finalMap))
	for d := range finalMap {
		finalDomains = append(finalDomains, d)
	}
	sort.Strings(finalDomains)

	var out strings.Builder
	for _, d := range finalDomains {
		out.WriteString(d + "\n")
	}
	if err := writeFileAtomic(*outputFile, out.String()); err != nil {
		log.Fatalf("❌ Could not write output file: %v", err)
	}
	log.Printf("✨ %d resolved this run, %d unique in total.", len(foundSubdomains), len(finalDomains))
	log.Printf("🎉 Success! All unique results saved to %s", *outputFile)
}
