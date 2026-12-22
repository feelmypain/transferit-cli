package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"math/rand/v2"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// sample returns random bytes that are the same every time.
func sample(size int) string {
	b := make([]byte, size)
	rand.NewChaCha8([32]byte{byte(size), byte(size >> 8), byte(size >> 16)}).Read(b)
	return string(b)
}

// stuff makes a folder with everything that is hard about folders, and returns where it
// is and what is in it.
func stuff(t *testing.T) (string, map[string]string) {
	files := map[string]string{"stuff/none/": "", "stuff/a/b/c/deep.txt": "x", "stuff/ünï – 日本.txt": "y", "stuff/a&b 100% #1+.txt": "z"}
	for _, size := range []int{0, 1, 15, 16, 17, 1<<17 - 1, 1 << 17, 1<<17 + 1, 3 << 17, 2<<20 - 1, 2 << 20, 2<<20 + 1, 7654321} {
		files[fmt.Sprintf("stuff/%d.bin", size)] = sample(size)
	}
	dir := write(t, t.TempDir(), files)
	return filepath.Join(dir, "stuff"), read(t, dir)
}

// published returns the transfer whose link the program printed.
func (s *fake) published(t *testing.T, out string) (xh string, x *fakeTransfer) {
	t.Helper()
	_, xh, _ = strings.Cut(out, "Link: https://transfer.it/t/")
	xh, _, _ = strings.Cut(xh, "\n")
	if x = s.transfers[xh]; x == nil || !x.closed {
		t.Fatalf("no finished transfer %q in %q", xh, out)
	}
	return xh, x
}

func TestRoundTrip(t *testing.T) {
	for _, workers := range []string{"1", "16"} {
		s := start(t)
		src, want := stuff(t)
		out := must(t, "upload", "--upload-workers", workers, "--title", "My: files", src)
		xh, x := s.published(t, out)
		same(t, x.tree(), want)
		if n := strings.Count(out, "Uploaded: stuff/"); n != 16 {
			t.Errorf("%d of 16 files were mentioned", n)
		}
		if workers == "1" && s.most["ul"] != 1 {
			t.Errorf("one worker made %d uploads at once", s.most["ul"])
		}
		dir := t.TempDir()
		must(t, "transfer.it/t/"+xh, "--out", dir)
		same(t, read(t, filepath.Join(dir, "My_ files")), want)
		downloads := s.count["dl"]
		again := must(t, "transfer.it/t/"+xh, "--out", dir)
		if n := strings.Count(again, "Already complete"); n != 16 || s.count["dl"] != downloads {
			t.Errorf("%d of 16 files were complete, and %d requests followed", n, s.count["dl"]-downloads)
		}
	}
}

// Whatever goes wrong for a while, everything arrives, and nothing arrives twice.
func TestFaults(t *testing.T) {
	limit(t, time.Second, time.Minute)
	often := func(kinds string, f fault) func(string, int, string) *fault {
		return func(kind string, n int, _ string) *fault {
			if strings.Contains(kinds, kind) && (n%4 == 1 && f.stall == 0 && f.status != 403 || n == 2) {
				return &f
			}
			return nil
		}
	}
	refused := false
	for name, spoil := range map[string]func(kind string, n int, what string) *fault{
		"no answer":         often("cs ul dl", fault{}),
		"lost answers":      often("cs ul dl", fault{act: true}),
		"cut answers":       often("cs ul dl", fault{cut: 7}),
		"server errors":     often("cs ul dl", fault{status: 503, body: "-3"}),
		"rate limits":       often("cs ul dl", fault{status: 429}),
		"stalls":            often("cs ul dl", fault{stall: time.Hour}),
		"busy":              often("cs", fault{status: 200, body: "-3"}),
		"busy storage":      often("ul", fault{status: 200, body: "-4"}),
		"web pages":         often("cs dl", fault{status: 200, body: "<html>sign in"}),
		"expired links":     often("ul dl", fault{status: 403}),
		"downloads cut off": often("dl", fault{cut: 1 << 20}),
		"silence halfway": func(kind string, n int, _ string) *fault {
			if kind == "dl" && n == 2 {
				return &fault{cut: 100, hush: time.Hour}
			}
			return nil
		},
		"upload refused halfway": func(kind string, _ int, what string) *fault {
			if kind == "ul" && !strings.HasSuffix(what, "/0") && !refused {
				refused = true
				return &fault{status: 403, stall: 100 * time.Millisecond} // when other parts are there and counted
			}
			return nil
		},
		"one command busy": func(_ string, _ int, what string) *fault {
			if n := strings.Count(what, ","); n > 0 && rand.N(3) == 0 {
				return &fault{status: 200, body: "[-3" + strings.Repeat(",-4", n) + "]"}
			}
			return nil
		},
	} {
		t.Run(name, func(t *testing.T) {
			s := start(t)
			s.fault = spoil
			src, want := stuff(t)
			xh, x := s.published(t, must(t, "upload", "--title", "T", "--to", "a@b.c,d@e.f", src))
			same(t, x.tree(), want)
			if len(x.nodes) != len(want)+1 || len(x.recipients) != 2 || len(s.transfers) != 1 {
				t.Errorf("%d nodes for %d files, %d mails, %d transfers", len(x.nodes)-1, len(want), len(x.recipients), len(s.transfers))
			}
			dir := t.TempDir()
			must(t, "transfer.it/t/"+xh, "--out", dir)
			same(t, read(t, filepath.Join(dir, "T")), want)
		})
	}
}

// If the API is out of order for some minutes, a big file that is on its way still gets through, and
// the others do later. If that does not end, the run does.
func TestDeadAPI(t *testing.T) {
	files := map[string]string{"T/!": "x", "T/!big": sample(20000000)}
	for i := range 300 {
		files[fmt.Sprint("T/", i)] = "x"
	}
	for back, answer := range map[time.Duration]fault{8 * time.Minute: {status: 500}, 24 * time.Hour: {status: 200, body: "-3"}} {
		for what, big := range map[string]time.Duration{"download": 10 * time.Minute, "upload": 20 * time.Minute} {
			virtual(t, func(t *testing.T, s *fake) {
				s.slow = 2 * time.Second // for 64 KiB, or 32 KiB of an upload
				args := []string{"upload", filepath.Join(write(t, t.TempDir(), files), "T")}
				if what == "download" {
					args = []string{"transfer.it/t/" + s.add("T", "", files), "--out", t.TempDir()}
				}
				began := time.Now()
				var gone time.Time // when the contents of the first file were on their way
				s.fault = func(kind string, _ int, _ string) *fault {
					if kind != "cs" && gone.IsZero() {
						gone = time.Now()
					} else if kind == "cs" && !gone.IsZero() && time.Since(gone) < back {
						return &answer
					}
					return nil
				}
				out, _, err := cli(t.Context(), "", args...)
				took, n := time.Since(began), strings.Count(out, "loaded: ")
				if ends := back > big; (err != nil) != ends || ends == (n == len(files)) || took < big || took > big+7*time.Minute {
					t.Errorf("%s: %v after %v, %d files got through", what, err, took, n)
				}
			})
		}
	}
}

// A slow line gets all the time it needs, as long as something moves.
func TestSlowLine(t *testing.T) {
	limit(t, time.Second, 10*time.Second)
	s := start(t)
	s.slow = 50 * time.Millisecond
	want := map[string]string{"f": sample(2 << 20)}
	xh, x := s.published(t, must(t, "upload", filepath.Join(write(t, t.TempDir(), want), "f")))
	same(t, x.tree(), want)
	dir := t.TempDir()
	must(t, "transfer.it/t/"+xh, "--out", dir)
	same(t, read(t, dir), want)
}

// A run that is interrupted at any point ends soon, even if the server has just gone
// silent. An upload leaves nothing behind, and a download goes on later.
func TestInterrupt(t *testing.T) {
	s := start(t)
	src, want := stuff(t)
	dir := t.TempDir()
	xh := s.add("T", "", want)
	upTo := func(requests int, args ...string) error {
		ctx, stop := context.WithCancel(t.Context())
		var stopped time.Time
		s.mu.Lock() // the last request of the run before may still be under way
		left := requests
		s.fault = func(_ string, _ int, what string) *fault {
			if left--; left == 0 {
				stopped = time.Now()
				stop()
				if requests%2 == 0 && what != "xc" { // an upload that gets closed waits for the answer
					return &fault{stall: time.Minute}
				}
			}
			return nil
		}
		s.mu.Unlock()
		_, _, err := cli(ctx, "", args...)
		s.mu.Lock()
		defer s.mu.Unlock()
		if err != nil && time.Since(stopped) > 30*time.Second { // long enough for a busy computer
			t.Errorf("%q took %v to stop after %d requests", args[0], time.Since(stopped), requests)
		}
		return err
	}
	for n := 1; ; n += 3 {
		up, down := upTo(n, "upload", src), upTo(n, "download", "transfer.it/t/"+xh, "--out", dir)
		s.mu.Lock()
		for _, x := range s.transfers {
			if !x.closed && len(x.nodes) > 1 {
				t.Errorf("an unfinished transfer is still there after %d requests", n)
			}
		}
		s.mu.Unlock()
		if up == nil && down == nil {
			break
		}
	}
	same(t, read(t, filepath.Join(dir, "T")), want)
}

type writerFunc func([]byte) (int, error)

func (f writerFunc) Write(p []byte) (int, error) { return f(p) }

// Ctrl-C while a file that is already here gets checked says nothing about its contents,
// so no download of it begins.
func TestInterruptedCheck(t *testing.T) {
	s := start(t)
	files := map[string]string{"big": sample(5 << 20)}
	dir := write(t, t.TempDir(), files)
	link := "transfer.it/t/" + s.add("T", "", files)
	ctx, stop := context.WithCancel(t.Context())
	defer func() { screen.live, screen.width = false, 0 }()
	screen.live, screen.last = true, time.Time{}
	stdout, stderr = io.Discard, writerFunc(func(p []byte) (int, error) { // the first sign of progress
		stop()
		return len(p), nil
	})
	if err := run(ctx, []string{link, "--out", dir}); !errors.Is(err, context.Canceled) {
		t.Error(err)
	}
	same(t, read(t, dir), files)
}
