package main

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestSafeName(t *testing.T) {
	for name, want := range map[string]string{
		"plain.txt": "plain.txt", ".env": ".env", "a/b\\c": "a_b_c", `<>:"|?*`: "_______", "nul\x00byte": "nulbyte", "bell\a": "bell_",
		"": "unnamed", ".": "unnamed", "..": "unnamed", " . ": "unnamed", "\x00": "unnamed", " trim. . ": "trim", "日本.txt": "日本.txt",
		"con": "_con", "AUX.txt": "_AUX.txt", "com1 .log": "_com1 .log", "LPT².x": "_LPT².x", "CONIN$": "_CONIN$", "console": "console",
		"com10": "com10", "PROGRA~1": "PROGRA_1", "a~1.txt": "a_1.txt", "éééé~1.TXT": "éééé_1.TXT", "a~b~1": "a_b_1", "mine~2020.txt": "mine_2020.txt", "a~": "a~", "toolong~1": "toolong~1",
		"con" + strings.Repeat(" ", 300) + "x": "_con", "ABCDEF~1" + strings.Repeat(" ", 300) + "x": "ABCDEF_1", "\x00 00": "00", "a\u00a0.": "a",
		"evil\u202egpj.exe": "evil_gpj.exe", "\u202a\u202e\u2066\u2069": "____", "a\u2029\u202f\u2065\u206ab": "a\u2029\u202f\u2065\u206ab",
	} {
		if got := safeName(name, maxName); got != want {
			t.Errorf("%q became %q, not %q", name, got, want)
		}
	}
	dir := t.TempDir()
	for _, name := range []string{strings.Repeat("a", 400) + ".txt", strings.Repeat("é", 400) + ".txt. .", strings.Repeat("𝄞", 400), "a." + strings.Repeat("b", 400)} {
		got := safeName(name, maxName)
		if err := os.WriteFile(filepath.Join(dir, got), nil, 0o600); err != nil || strings.Contains(name, ".txt") != strings.HasSuffix(got, ".txt") {
			t.Error(err, got)
		}
		if os.WriteFile(filepath.Join(dir, "long"+got), nil, 0o600) == nil {
			t.Errorf("%q is shorter than necessary", got)
		}
	}
}

func FuzzSafeName(f *testing.F) {
	f.Add("../../etc/passwd")
	f.Add("C:\\x")
	f.Add("aux~1. .")
	f.Fuzz(func(t *testing.T, name string) {
		got := safeName(name, maxName)
		if !filepath.IsLocal(got) || filepath.Base(got) != got || got != safeName(got, maxName) || nameLength(got) > maxName {
			t.Errorf("%q became %q", name, got)
		}
	})
}

func TestClaim(t *testing.T) {
	l := newNames()
	for _, c := range [][2]string{{"a.txt", "a.txt"}, {"A.txt", "A (1).txt"}, {"a.txt", "a (2).txt"}, {"a (1).txt", "a (1) (1).txt"},
		{"b/a.txt", "b/a.txt"}, {"x", "x"}, {"x.part", "x (1).part"}, {"y.part", "y.part"}, {"y", "y (1)"}, {".env", ".env"}, {".env", ".env (1)"},
		{"é", "é"}, {"e\u0301", "e\u0301 (1)"}, {"ß", "ß"}, {"SS", "SS (1)"}} {
		if got := l.claim(c[0]); got != c[1] {
			t.Errorf("%q became %q, not %q", c[0], got, c[1])
		}
	}
	long, seen, began := strings.Repeat("n", 246), map[string]bool{}, time.Now()
	for i := range 5000 { // they differ only where the number goes
		got := l.claim(long + fmt.Sprintf("%04d", i/2))
		if nameLength(got) > maxName-len(".part") || seen[got] {
			t.Fatalf("%q is too long or not new", got)
		}
		seen[got] = true
	}
	if took := time.Since(began); took > 10*time.Second {
		t.Errorf("%d names took %v", len(seen), took)
	}
}

func TestEach(t *testing.T) {
	var now, most atomic.Int64
	var mu sync.Mutex
	var order []int
	sizes := []int{1, 1, 1, 9, 2, 2, 1, 4, 1, 3} // 9 is more than there is room for
	err := each(t.Context(), len(sizes), 4, func(i int) int { return sizes[i] }, func(_ context.Context, i int) error {
		mu.Lock()
		order = append(order, i)
		mu.Unlock()
		size := int64(min(sizes[i], 4))
		most.Store(max(most.Load(), now.Add(size)))
		time.Sleep(5 * time.Millisecond)
		now.Add(-size)
		return nil
	})
	if err != nil || most.Load() > 4 || most.Load() < 3 || len(order) != len(sizes) {
		t.Error(err, most.Load(), order)
	}
	bad := errors.New("bad")
	err = each(t.Context(), 1000, 5, one, func(ctx context.Context, i int) error {
		if i == 3 {
			return bad
		}
		<-ctx.Done()
		return ctx.Err()
	})
	if err != bad {
		t.Error(err)
	}
	ctx, stop := context.WithCancel(t.Context())
	stop()
	if err := each(ctx, 5, 5, one, func(context.Context, int) error { t.Error("started"); return nil }); !errors.Is(err, context.Canceled) {
		t.Error(err)
	}
}

func TestTerminal(t *testing.T) {
	var out, errs strings.Builder
	stdout, stderr = &out, &errs
	s := terminal{live: true}
	s.begin(3 << 20)
	s.add(1<<20, 0)
	if s.last.IsZero() {
		t.Error("it prints every time")
	}
	s.last = time.Time{}
	s.add(1<<20, 1<<20)
	s.say("Name %s", "a\x1bb\nnext")
	s.last = time.Time{}
	s.add(5<<20, 5<<20) // the file has grown
	s.warn("oops")
	s.trouble(errors.New("slow"))
	s.trouble(errors.New("slow"))
	if out.String() != "Name a_b_next\n" {
		t.Errorf("printed %q", out.String())
	}
	lines := strings.Split(errs.String(), "\r")
	if !strings.HasPrefix(lines[1], "  33.3%  1.0 MiB / 3.0 MiB  0 B/s") || !strings.HasPrefix(lines[2], "  66.7%") ||
		strings.TrimSpace(lines[3]) != "" || len(lines[3]) < len(lines[2]) || !strings.HasPrefix(lines[5], "  100.0%  7.0 MiB / 7.0 MiB") ||
		!strings.HasSuffix(errs.String(), "\roops\nTrouble: slow. Still trying...\n") {
		t.Errorf("progress was %q", errs.String())
	}
	for n, want := range map[int64]string{0: "0 B", 1023: "1023 B", 1024: "1.0 KiB", 1536: "1.5 KiB", 5 << 40: "5.0 TiB", 5 << 50: "5120.0 TiB"} {
		if got := readable(n); got != want {
			t.Errorf("%d is %q", n, got)
		}
	}
}
