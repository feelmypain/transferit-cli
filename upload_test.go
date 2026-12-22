package main

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"
)

// Everything that can be set reaches the server.
func TestOptions(t *testing.T) {
	s := start(t)
	dir := write(t, t.TempDir(), map[string]string{"one.txt": "1", "two.txt": "2"})
	one, two := filepath.Join(dir, "one.txt"), filepath.Join(dir, "two.txt")
	at := time.Now().Add(time.Hour).Unix()
	_, x := s.published(t, must(t, "upload", one, "--title", " Title ", "--message", "Hi – there", two, "--from", "me@x.y",
		"--expire", "30", "--password", "secret", "--to", "a@b.c; d@e.f,a@b.c,", "--to", "x@y.z", "--send-at", strconv.FormatInt(at, 10)))
	same(t, x.tree(), map[string]string{"one.txt": "1", "two.txt": "2"})
	got := fmt.Sprint(x.title, string(dec64(x.options["m"].(string))), x.options["se"], x.options["e"], x.password != "")
	if got != "TitleHi – thereme@x.y2.592e+06 true" {
		t.Error(got)
	}
	if len(x.recipients) != 3 || x.recipients[0]["s"] != float64(at) {
		t.Error(x.recipients)
	}
	_, x = s.published(t, must(t, "upload", one, "--expire", "0", "--to", "a@b.c", "--send-at", time.Now().Add(time.Hour).Format(time.RFC3339)))
	if x.title != "one.txt" || x.options["e"] != nil || x.options["pw"] != nil || x.recipients[0]["s"] == 0.0 {
		t.Error(x.title, x.options, x.recipients)
	}
	_, x = s.published(t, must(t, "upload", one, two, "--to", "a@b.c"))
	if !strings.HasPrefix(x.title, "Transfer.it 2") || x.options["e"] != 90*86400.0 || x.recipients[0]["s"] != 0.0 {
		t.Error(x.title, x.options, x.recipients)
	}
	longest := strings.Repeat("x", 254) // a file name can be longer than a title
	s.published(t, must(t, "upload", one, "--title", longest, "--from", longest, "--message", strings.Repeat("m", 16<<10)))
	name := "x" + strings.Repeat("ж", 127)
	write(t, dir, map[string]string{name: "3"})
	if _, x = s.published(t, must(t, "upload", filepath.Join(dir, name))); x.title != name[:253] {
		t.Error(x.title)
	}
	same(t, x.tree(), map[string]string{name: "3"})
	name = filepath.Join(dir, "\xed\xa0\x80") // not a letter of it is valid, but Windows and Linux allow that
	if os.WriteFile(name, nil, 0o600) == nil {
		if _, x = s.published(t, must(t, "upload", name)); !strings.HasPrefix(x.title, "Transfer.it 2") {
			t.Errorf("the title is %q", x.title)
		}
	}
}

// A file that cannot be uploaded is left out, but nobody gets a mail about the rest.
func TestLeftOut(t *testing.T) {
	s := start(t)
	files := map[string]string{"d/": "", "d/log": "x", "d/gone": "x", "d/ok": "ok"}
	dir := write(t, t.TempDir(), files)
	s.fault = func(_ string, _ int, what string) *fault {
		if what == "xn" { // the scan is over
			os.Remove(filepath.Join(dir, "d", "gone"))
		}
		if strings.Contains(","+what+",", ",u,") { // and this one grows whenever we look
			f, _ := os.OpenFile(filepath.Join(dir, "d", "log"), os.O_APPEND|os.O_WRONLY, 0)
			f.WriteString("more")
			f.Close()
		}
		return nil
	}
	out, errs, err := cli(t.Context(), "", "upload", filepath.Join(dir, "d"), "--to", "a@b.c")
	if err == nil || strings.Count(errs, "Left out: d/") != 2 {
		t.Error(err, errs)
	}
	_, x := s.published(t, out)
	same(t, x.tree(), map[string]string{"d/": "", "d/ok": "ok"})
	if len(x.recipients) > 0 {
		t.Error("someone got a mail")
	}
	os.Remove(filepath.Join(dir, "d", "ok"))
	if _, errs, err := cli(t.Context(), "", "upload", filepath.Join(dir, "d", "log")); err == nil || !strings.Contains(errs, "Left out: log: the file changed") {
		t.Error(err, errs)
	}
	if len(s.transfers) != 1 {
		t.Error("a transfer without any file was kept")
	}
}

// Files may change before it is their turn. The progress line counts what is there then.
func TestCountedAgain(t *testing.T) {
	s := start(t)
	dir := write(t, t.TempDir(), map[string]string{"d/log": sample(1000), "d/cut": sample(2000)})
	now := map[string]string{"d/": "", "d/log": sample(3000), "d/cut": sample(500)}
	s.fault = func(_ string, _ int, what string) *fault {
		if what == "xn" {
			write(t, dir, now)
		}
		return nil
	}
	_, x := s.published(t, must(t, "upload", filepath.Join(dir, "d")))
	same(t, x.tree(), now)
}

func TestRecipients(t *testing.T) {
	virtual(t, func(t *testing.T, s *fake) {
		file := filepath.Join(write(t, t.TempDir(), map[string]string{"f": "x"}), "f")
		s.fault = func(_ string, n int, what string) *fault {
			if strings.HasPrefix(what, "xr") && n%2 == 0 {
				return &fault{act: true}
			}
			return nil
		}
		s.refuse = map[string]int{"bad@b.c": -2}
		out, _, err := cli(t.Context(), "", "upload", file, "--to", "a@b.c,bad@b.c,d@e.f")
		if err == nil || !strings.Contains(err.Error(), "bad@b.c") || !strings.Contains(out, "a@b.c, d@e.f") {
			t.Error(err, out)
		}
		if _, x := s.published(t, out); len(x.recipients) != 2 {
			t.Error(x.recipients)
		}
		s.refuse, s.fault = map[string]int{"1@b.c": -3, "2@b.c": -3}, nil // for ever, but others must not suffer for it
		out, _, err = cli(t.Context(), "", "upload", file, "--to", "1@b.c,2@b.c,3@b.c")
		if _, x := s.published(t, out); err == nil || len(x.recipients) != 1 {
			t.Error(err, x.recipients)
		}
		s.refuse = nil
		for _, c := range []struct {
			trouble fault
			want    string
			minutes time.Duration // for all addresses, at most
		}{{fault{}, "the connection was cut off", 6}, {fault{status: 200, body: "[-3]"}, "server busy", 6}, {fault{status: 200, body: "-3"}, "server busy", 11}} {
			clear(s.transfers)
			s.fault = func(_ string, _ int, what string) *fault {
				if what == "xr" {
					return &c.trouble
				}
				return nil
			}
			began := time.Now()
			out, _, err = cli(t.Context(), "", "upload", file, "--to", "1@b.c,2@b.c,3@b.c,4@b.c,5@b.c,6@b.c,7@b.c,8@b.c") // trouble with mails costs no upload
			if err == nil || strings.Count(err.Error(), "@b.c gets no mail: "+c.want) != 8 || time.Since(began) > c.minutes*time.Minute {
				t.Error(err, time.Since(began))
			}
			s.published(t, out)
		}
		soon := time.Now().Add(2100 * time.Millisecond).Unix()
		s.fault = func(_ string, _ int, what string) *fault {
			if what == "xr" { // the time passes at the first address
				time.Sleep(time.Until(time.Unix(soon, 0)))
			}
			return nil
		}
		_, x := s.published(t, must(t, "upload", file, "--to", "a@b.c,d@e.f", "--send-at", strconv.FormatInt(soon, 10)))
		if x.recipients[0]["s"] != float64(soon) || x.recipients[1]["s"] != 0.0 {
			t.Error("a time that has passed was sent to the server:", x.recipients)
		}
	})
}

// uplink is a line that all requests share. A socket takes all of a request at once, so what
// has not arrived when stallConn loses its patience was sent in vain.
type uplink struct {
	rate   int           // bytes a second
	later  int           // the same after 3 seconds, or 0
	breaks time.Duration // how often it does, or 0
	far    time.Duration // the way there and back
	start  time.Time
	turn   chan struct{} // one packet at a time
	free   chan struct{} // connections
	mu     sync.Mutex
	most   int // requests at once, ever
}

func (l *uplink) RoundTrip(r *http.Request) (*http.Response, error) {
	l.free <- struct{}{}
	l.mu.Lock()
	l.most = max(l.most, len(l.free))
	l.mu.Unlock()
	defer func() { <-l.free }()
	began, left := time.Now(), int(r.ContentLength)
	due := began.Add(min(stallTimeout+stallTimeout*time.Duration(left)>>20, patience))
	time.Sleep(20*time.Millisecond + l.far)
	for ; left > 0; left -= 4096 {
		l.turn <- struct{}{}
		if l.later > 0 && time.Since(l.start) > 3*time.Second {
			l.rate = l.later
		}
		time.Sleep(4096 * time.Second / time.Duration(l.rate))
		<-l.turn
		now := time.Now()
		if now.After(due) || r.Context().Err() != nil || l.breaks > 0 && now.Sub(l.start)/l.breaks != began.Sub(l.start)/l.breaks {
			return nil, io.ErrUnexpectedEOF
		}
	}
	return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader("handle"))}, nil
}

// A slow line is not shared by so many files that none of them gets through, and a fast one
// is used well. These are the real times, on a clock that moves only while everybody sleeps.
func TestUplink(t *testing.T) {
	realTimes(t)
	notes, texts, photos, film := map[string]string{}, map[string]string{}, map[string]string{}, map[string]string{"d/film": sample(20 << 20)}
	for i := range 30 {
		name := fmt.Sprint("d/", i)
		notes[name], texts[name], photos[name] = sample(100), sample(64<<10), sample(400_000)
	}
	stdout, stderr = io.Discard, io.Discard
	for name, c := range map[string]struct {
		line        *uplink
		files       map[string]string
		least, most int // requests at once at the busiest time
	}{
		"slow":          {&uplink{rate: 4000}, photos, 1, 1},
		"slow, texts":   {&uplink{rate: 4000}, texts, 1, 1},
		"slow, a film":  {&uplink{rate: 8000}, film, 1, 1},
		"it breaks":     {&uplink{rate: 64000, breaks: 90 * time.Second}, photos, 1, 1},
		"it slows down": {&uplink{rate: 1e6, later: 8000}, photos, 1, connections},
		"fast":          {&uplink{rate: 50e6}, photos, 12, connections},
		"fast, texts":   {&uplink{rate: 50e6}, texts, 12, connections},
		"fast, a film":  {&uplink{rate: 50e6}, film, 4, 4},
		"far, notes":    {&uplink{rate: 50e6, far: 700 * time.Millisecond}, notes, connections, connections},
	} {
		dir, total := write(t, t.TempDir(), c.files), 0
		for _, data := range c.files {
			total += len(data)
		}
		t.Run(name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				line := c.line
				line.start, line.turn, line.free = time.Now(), make(chan struct{}, 1), make(chan struct{}, connections)
				httpClient.Transport = line
				api, top := &client{queue: make(chan *call)}, &item{ready: make(chan struct{})}
				defer close(api.queue)
				go func() {
					for k := range api.queue {
						k.answer = []byte(`{"p":"http://storage", "f":[{"h":"node"}]}`) // this answers everything
						close(k.done)
					}
				}()
				close(top.ready)
				items, err := collect(t.Context(), []string{filepath.Join(dir, "d")}, top)
				if err == nil {
					err = (&transfer{api: api, workers: 4, top: top}).fill(t.Context(), items)
				}
				ideal := time.Duration(total) * time.Second / time.Duration(line.rate) // none gets through before it slows down
				if took := time.Since(line.start); err != nil || took > ideal*5/4+2*line.far+time.Second || line.most < c.least || line.most > c.most {
					t.Errorf("%v after %v instead of %v, with %d requests at once", err, took, ideal, line.most)
				}
			})
		})
	}
}

// lossy is a line that loses a part when it returns an error.
type lossy func() error

func (l lossy) RoundTrip(*http.Request) (*http.Response, error) {
	if err := l(); err != nil {
		return nil, err
	}
	return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader("handle"))}, nil
}

// A part may get lost again and again, as long as its server takes those of other files.
func TestLossyLine(t *testing.T) {
	realTimes(t)
	stdout, stderr = io.Discard, io.Discard
	f, err := os.Open(filepath.Join(write(t, t.TempDir(), map[string]string{"f": "text"}), "f"))
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil {
		t.Fatal(err)
	}
	synctest.Test(t, func(t *testing.T) {
		up, tries, before := &transfer{workers: 1}, 0, gained.Load()
		server := up.storage("http://storage/ul/1")
		httpClient.Transport = lossy(func() error {
			time.Sleep(40 * time.Second)
			if tries++; tries > 20 {
				return nil
			}
			server.taken.Add(1)
			return io.ErrUnexpectedEOF
		})
		if _, _, err := up.store(t.Context(), f, st, "http://storage/ul/2"); err != nil || gained.Load() != before+st.Size() || server.failed.Load() > 0 {
			t.Error(err, tries, gained.Load()-before, server.failed.Load())
		}
	})
}

// On a very slow line, the parts that wait for their turn do not lose their patience, even if only
// other servers take something meanwhile.
func TestSlowParts(t *testing.T) {
	realTimes(t)
	stdout, stderr = io.Discard, io.Discard
	f, err := os.Open(filepath.Join(write(t, t.TempDir(), map[string]string{"f": sample(5 << 20)}), "f"))
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil {
		t.Fatal(err)
	}
	for servers, long := range map[int]time.Duration{1: 15 * time.Minute, 8: 4 * time.Minute} {
		synctest.Test(t, func(t *testing.T) {
			httpClient.Transport = lossy(func() error { time.Sleep(long); return nil })
			up := &transfer{workers: 4}
			err := each(t.Context(), servers, servers, one, func(ctx context.Context, i int) error {
				_, _, err := up.store(ctx, f, st, fmt.Sprintf("http://storage/%d/ul", i))
				return err
			})
			if err != nil {
				t.Errorf("%d servers: %v", servers, err)
			}
		})
	}
}

// The files of a dead storage server go to another one. If there is none, the upload ends after a
// while, however many parts wait in line behind each other.
func TestDeadStorage(t *testing.T) {
	files, link := map[string]string{"d/film": sample(5 << 20)}, regexp.MustCompile(`server\.good/ul/`)
	for i := range 30 {
		files[fmt.Sprint("d/", i)] = sample(400000)
	}
	dir := filepath.Join(write(t, t.TempDir(), files), "d")
	for _, c := range []struct {
		how  string
		good int // every so many links there is one to a server that works, or never if it is 0
		most time.Duration
	}{{"busy", 4, 7 * time.Minute}, {"mute", 4, 35 * time.Minute}, {"busy", 0, 17 * time.Minute}, {"mute", 0, 90 * time.Minute}} {
		virtual(t, func(t *testing.T, s *fake) {
			links, began := 0, time.Now()
			s.fault = func(string, int, string) *fault {
				return &fault{edit: func(b []byte) []byte {
					return link.ReplaceAllFunc(b, func(old []byte) []byte {
						if links++; c.good > 0 && links%c.good == 0 {
							return old
						}
						return []byte("server." + c.how + "/ul/")
					})
				}}
			}
			_, _, err := cli(t.Context(), "", "upload", dir)
			if (err == nil) != (c.good > 0) || time.Since(began) > c.most || err != nil && len(s.transfers) > 0 {
				t.Errorf("%s, %d: %v after %v and %d links, %d transfers", c.how, c.good, err, time.Since(began), links, len(s.transfers))
			}
		})
	}
}

// A storage server that fails time and again is avoided. If all do, the best one has to do.
func TestTarget(t *testing.T) {
	asked := 0
	api := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		asked++
		fmt.Fprintf(w, `[{"p":"http://%c/ul/1"}]`, "abc"[asked%3])
	}))
	defer api.Close()
	up := &transfer{api: newClient(t.Context(), api.URL, "", 1)}
	for _, c := range []struct {
		failed [3]int64
		want   string
		asked  int
	}{{[3]int64{0, 0, 0}, "http://b/ul/1", 1}, {[3]int64{0, 4, 3}, "http://c/ul/1", 2}, {[3]int64{9, 7, 8}, "http://b/ul/1", 30}} {
		for i, n := range c.failed {
			up.storage(fmt.Sprintf("http://%c/ul/0", "abc"[i])).failed.Store(n)
		}
		asked = 0
		if got, err := up.target(t.Context(), 1); err != nil || got != c.want || asked != c.asked {
			t.Errorf("%v: %s after %d questions, %v", c.failed, got, asked, err)
		}
	}
}

// Ctrl-C during the last step comes too late: everything is there.
func TestInterruptClose(t *testing.T) {
	s := start(t)
	file := filepath.Join(write(t, t.TempDir(), map[string]string{"f": "x"}), "f")
	ctx, stop := context.WithCancel(t.Context())
	defer stop()
	s.fault = func(_ string, _ int, what string) *fault {
		if what == "xc" && ctx.Err() == nil {
			stop()
			return &fault{}
		}
		return nil
	}
	out, errs, err := cli(ctx, "", "upload", file)
	if s.published(t, out); err != nil {
		t.Error(err, errs)
	}
}

// If the output goes to a full disk, the link has to turn up elsewhere: nobody could find it again.
func TestLostLink(t *testing.T) {
	s := start(t)
	file := filepath.Join(write(t, t.TempDir(), map[string]string{"f": "x"}), "f")
	stdout, stderr = writerFunc(func([]byte) (int, error) { return 0, errors.New("disk full") }), io.Discard
	err := run(t.Context(), []string{"upload", file})
	if err == nil {
		t.Fatal("no error")
	}
	link, _, _ := strings.Cut(err.Error(), " could not be printed: disk full")
	s.published(t, "Link: "+link[strings.Index(link, "https:"):]+"\n")
}

// When a step fails for good, the upload says why and deletes what it has made.
func TestUploadFails(t *testing.T) {
	limit(t, time.Minute, time.Second)
	s := start(t)
	file := filepath.Join(write(t, t.TempDir(), map[string]string{"f": sample(3000000)}), "f")
	for _, step := range []string{"up", "us", "xn", "u", "/ul/", "xp", "xm", "xr", "xc"} {
		began, before := time.Now(), s.counted("ul")
		s.fault = func(kind string, _ int, what string) *fault {
			switch {
			case !strings.HasPrefix(what+"/", step+"/") && !strings.HasPrefix(what, "/ul/"+step):
				return nil
			case step == "xp": // the others are refused, but this one never works
				return &fault{status: 500}
			case kind == "ul":
				return &fault{status: 403}
			}
			return &fault{status: 200, body: "-11"}
		}
		if step == "/ul/" {
			s.fault = func(kind string, _ int, _ string) *fault {
				if kind == "ul" {
					return &fault{status: 403}
				}
				return nil
			}
		}
		out, errs, err := cli(t.Context(), "", "upload", file, "--to", "a@b.c")
		want := map[string]string{"/ul/": "HTTP 403", "xp": "HTTP 500", "xr": "a@b.c gets no mail: access denied", "xc": "https://transfer.it/t/"}[step]
		if err == nil || !strings.Contains(err.Error(), want) || !strings.Contains(err.Error(), "denied") && want == "" || time.Since(began) > 5*time.Second {
			t.Errorf("%s: %v after %v\n%s%s", step, err, time.Since(began), out, errs)
		}
		if strings.Contains("up us xn xm u", step) && s.counted("ul") > before {
			t.Errorf("%s: the file was uploaded in vain", step)
		}
		if step == "xr" || step == "xc" {
			clear(s.transfers) // the files are safe there
		} else if strings.Contains(out, "Link:") || len(s.transfers) > 0 {
			t.Errorf("%s: %d transfers are left\n%s", step, len(s.transfers), out)
		}
	}
	for want, c := range map[string]struct {
		step  string
		fault fault
	}{
		"completion handle": {"ul", fault{status: 200}}, // it takes everything, but there never is a handle
		"where to upload":   {"u", fault{edit: func(b []byte) []byte { return bytes.ReplaceAll(b, []byte(`"p":`), []byte(`"q":`)) }}},
		"proof of work":     {"xp", fault{status: 402}},
		"where it put":      {"xn", fault{status: 200, body: "[[]]"}},
		"not accept it":     {"xp", fault{status: 200, body: `[{"f":[]}]`}},
	} {
		s.fault = func(kind string, _ int, what string) *fault {
			if kind == c.step || what == c.step {
				return &c.fault
			}
			return nil
		}
		if _, errs, err := cli(t.Context(), "", "upload", file); err == nil || !strings.Contains(err.Error(), want) || strings.Contains(errs, "Left out") || len(s.transfers) > 0 {
			t.Errorf("%s: %v, and %d transfers are left\n%s", want, err, len(s.transfers), errs)
		}
	}
}

// One odd answer to a request for an upload URL costs nothing, and none is taken for success.
func TestNonsense(t *testing.T) {
	s := start(t)
	file := filepath.Join(write(t, t.TempDir(), map[string]string{"f": "x"}), "f")
	for step, want := range map[string]string{"u": "<nil>", "xm": "unexpected answer", "xr": "a@b.c gets no mail: unexpected answer", "xc": "may not work yet: unexpected answer"} {
		once := false
		s.fault = func(_ string, _ int, what string) *fault {
			if what != step || once {
				return nil
			}
			once = true
			return &fault{status: 200, body: "[[]]"}
		}
		if out, _, err := cli(t.Context(), "", "upload", file, "--to", "a@b.c"); !strings.Contains(fmt.Sprint(err), want) {
			t.Errorf("%s: %v\n%s", step, err, out)
		}
	}
}

func TestCollect(t *testing.T) {
	dir := write(t, t.TempDir(), map[string]string{"a/f": "", "b/f": "", "a/sub/": "", "..data": "x", "busy/": ""})
	list := func(paths ...string) (string, error) {
		for i := range paths {
			paths[i] = filepath.Join(dir, paths[i])
		}
		items, err := collect(t.Context(), paths, &item{})
		var names []string
		for _, it := range items {
			names = append(names, it.rel)
		}
		return strings.Join(names, " "), err
	}
	for paths, want := range map[string]string{"a": "a a/f a/sub", "a/f a/sub": "f sub", "a/ b": "a a/f a/sub b b/f", "a/../..data": "..data"} {
		if got, err := list(strings.Fields(paths)...); got != want || err != nil {
			t.Errorf("%s: %q, %v", paths, got, err)
		}
	}
	for _, paths := range []string{"a/f b/f", "a a", "a/f a/f", "none"} {
		if got, err := list(strings.Fields(paths)...); err == nil {
			t.Errorf("%s: %q", paths, got)
		}
	}
	if _, err := collect(t.Context(), []string{os.DevNull}, &item{}); err == nil || strings.Contains(err.Error(), "whole file system") {
		t.Error(err)
	}
	ctx, stop := context.WithCancel(t.Context())
	stop()
	if _, err := collect(ctx, []string{dir, "none"}, &item{}); !errors.Is(err, context.Canceled) {
		t.Error("Ctrl-C did not end the search for files:", err)
	}
	busy, done := filepath.Join(dir, "busy"), make(chan struct{})
	go func() {
		defer close(done)
		for range 200 {
			os.MkdirAll(filepath.Join(busy, "sub", "deep"), 0o700)
			os.RemoveAll(filepath.Join(busy, "sub"))
		}
	}()
	var gone error
	for running := true; running; {
		if _, err := collect(t.Context(), []string{busy}, &item{}); errors.Is(err, fs.ErrNotExist) {
			gone = err
		}
		select {
		case <-done:
			running = false
		default:
		}
	}
	if gone != nil {
		t.Errorf("a folder that vanished stopped the upload: %v", gone)
	}
	if err := os.Symlink("f", filepath.Join(dir, "a", "link")); err == nil {
		if _, err := list("a"); err == nil {
			t.Error("a link was followed or left out in silence")
		}
		if _, err := list("a/link"); err == nil {
			t.Error("a link was followed")
		}
	}
}
