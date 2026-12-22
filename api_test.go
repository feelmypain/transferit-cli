package main

import (
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"
)

func TestFailure(t *testing.T) {
	for answer, want := range map[string]code{"-9": -9, " -15\n": -15, "-1": -1, "0": 0, "1": 0, "[-9]": 0, "": 0, "-9abc": 0, "-": 0,
		"-abcdefghijklmnopqrstuvwxyz0123456789": 0, `"-3"`: 0} {
		if err := failure([]byte(answer)); codeOf(err) != want || (err == nil) != (want == 0) {
			t.Errorf("%q: %v", answer, err)
		}
	}
	for _, code := range []code{-3, -4, -18} {
		if r, ok := failure([]byte(fmt.Sprint(int(code)))).(remoteError); !ok || !r.again {
			t.Errorf("%v is not tried again", code)
		}
	}
	if text := code(-9).Error() + code(-99).Error() + code(404).Error(); text != "not found (API error -9)refused (API error -99)Not Found (HTTP 404)" {
		t.Error(text)
	}
}

// Links, session ids and whole error pages have no place in error messages.
func TestErrorsKeepSecrets(t *testing.T) {
	status := 403
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Location", "/elsewhere?sid=SECRET")
		w.WriteHeader(status)
		fmt.Fprint(w, "<html>SECRET")
	}))
	url := s.URL + "/cs?sid=SECRET"
	for _, status = range []int{204, 302, 307, 403, 404, 416, 429, 500, 509} {
		resp, err := request(t.Context(), "GET", url, nil)
		if status == 204 {
			resp.Body.Close()
			continue
		}
		var r remoteError
		if !errors.As(err, &r) || r.again != (status == 429 || status == 500) || strings.Contains(err.Error(), "SECRET") || !strings.Contains(err.Error(), fmt.Sprint("HTTP ", status)) {
			t.Errorf("%d: %+v", status, err)
		}
	}
	s.Close()
	for _, url := range []string{url, "http://no-such-host.invalid/?sid=SECRET", "http://\x7f/?sid=SECRET"} {
		if _, err := request(t.Context(), "GET", url, nil); err == nil || strings.Contains(err.Error(), "SECRET") {
			t.Error(err)
		}
	}
	secure := httptest.NewUnstartedServer(nil) // nobody vouches for its certificate
	secure.Config.ErrorLog = log.New(io.Discard, "", 0)
	secure.StartTLS()
	defer secure.Close()
	_, err := request(t.Context(), "GET", secure.URL, nil)
	if r, ok := err.(remoteError); !ok || r.again || !strings.Contains(err.Error(), "certificate") {
		t.Error(err)
	}
}

func TestRetry(t *testing.T) {
	again, final, local := remoteError{errors.New("later"), true}, remoteError{errors.New("no"), false}, errors.New("disk")
	for _, c := range []struct {
		errs []error
		want error
	}{{[]error{nil}, nil}, {[]error{again, again, nil}, nil}, {[]error{again, final, nil}, final}, {[]error{local, nil}, local}} {
		n := 0
		err := retry(t.Context(), patience, &gained, func() (bool, error) { n++; return false, c.errs[n-1] })
		if err != c.want {
			t.Errorf("%v: %v", c.errs, err)
		}
	}
	ctx, stop := context.WithCancelCause(t.Context())
	stop(local)
	if err := retry(ctx, patience, &gained, func() (bool, error) { return false, again }); err != local {
		t.Error(err)
	}
}

// These are the real times, on a clock that moves only while everybody sleeps.
func TestPatience(t *testing.T) {
	realTimes(t)
	for name, c := range map[string]struct {
		tries    []time.Duration // how long it takes to fail, before it works
		progress bool
		gives    time.Duration // when it gives up, or 0
		quiet    bool          // no need to tell the user
	}{
		"three blips":            {make([]time.Duration, 3), false, 0, true},
		"three minutes":          {make([]time.Duration, 40), false, 0, false},
		"no end":                 {make([]time.Duration, 1000), false, 5 * time.Minute, false},
		"a dead connection":      {slices.Repeat([]time.Duration{2 * time.Minute}, 1000), false, 8 * time.Minute, false},
		"a slow line":            {slices.Repeat([]time.Duration{time.Hour}, 3), false, 0, false},
		"a line that often ends": {slices.Repeat([]time.Duration{time.Hour}, 1000), true, 0, true},
		"a computer that slept":  {append([]time.Duration{8 * time.Hour}, make([]time.Duration, 30)...), false, 0, false},
	} {
		synctest.Test(t, func(t *testing.T) {
			var errs strings.Builder
			stderr = &errs
			screen.complained.Store(0)
			began, n := time.Now(), 0
			err := retry(t.Context(), patience, &gained, func() (bool, error) {
				if n == len(c.tries) {
					return false, nil
				}
				time.Sleep(c.tries[n])
				n++
				return c.progress, remoteError{errors.New("line broken"), true}
			})
			if took := time.Since(began); (err == nil) != (c.gives == 0) || err != nil && (took < c.gives || took > c.gives+10*time.Second) || (errs.String() == "") != c.quiet {
				t.Errorf("%s: %v after %v, and the user saw %q", name, err, took, errs.String())
			}
		})
	}
}

// Another run with the same saved session leaves it free only between two of its requests. This
// has to be found out even if the line was down before.
func TestSharedSession(t *testing.T) {
	realTimes(t)
	stderr = io.Discard
	synctest.Test(t, func(t *testing.T) {
		began := time.Now()
		for n := range 40 {
			time.Sleep(time.Second)
			tries := 0
			err := retry(t.Context(), patience, &gained, func() (bool, error) {
				if tries++; tries < 8 {
					return false, remoteError{errors.New("line broken"), true}
				}
				if time.Since(began)%(2600*time.Millisecond) > 50*time.Millisecond {
					return false, codeBusy.failure()
				}
				return false, nil
			})
			if err != nil {
				t.Fatalf("request %d: %v", n, err)
			}
		}
	})
}

// deadline is a connection that only remembers how long it may take.
type deadline struct {
	net.Conn
	read, write time.Time
}

func (d *deadline) SetReadDeadline(at time.Time) error  { d.read = at; return nil }
func (d *deadline) SetWriteDeadline(at time.Time) error { d.write = at; return nil }
func (d *deadline) Read([]byte) (int, error)            { return 0, nil }
func (d *deadline) Write(p []byte) (int, error)         { return len(p), nil }

// The more was sent, the longer the answer may take, even if something else comes first.
func TestLateAnswer(t *testing.T) {
	limit(t, time.Minute, 4*time.Minute)
	d := &deadline{}
	c := &stallConn{Conn: d}
	c.Read(nil)
	for sent, want := range []float64{1, 2, 3, 4, 4} { // minutes, by the MiB sent
		if sent > 0 {
			c.Write(make([]byte, 1<<20))
			if got := time.Until(d.write).Minutes(); got > 1 || got < 0.9 {
				t.Errorf("sending may take %.1f minutes, not 1", got)
			}
		}
		for range 2 {
			if got := time.Until(d.read).Minutes(); got > want || got < want-0.1 {
				t.Errorf("after %d MiB: %.1f minutes, not %.0f", sent, got, want)
			}
			c.Read(nil)
		}
	}
}

// Many commands at once share requests, and each gets its own answer.
func TestBatches(t *testing.T) {
	s := start(t)
	s.rtt = 5 * time.Millisecond
	c := newClient(t.Context(), s.URL, "", 1)
	var running sync.WaitGroup
	users := make([]string, 1000)
	for i := range users {
		running.Go(func() {
			if err := c.do(t.Context(), map[string]any{"a": "up", "k": "x", "ts": fmt.Sprint(i)}, &users[i]); err != nil {
				t.Error(err)
			}
		})
	}
	running.Wait()
	for i, user := range users {
		if s.users[user][1] != fmt.Sprint(i) {
			t.Fatalf("answer %d went to someone else", i)
		}
	}
	if s.count["cs"] > 100 || s.most["cs"] > 1 {
		t.Errorf("%d requests, %d at once", s.count["cs"], s.most["cs"])
	}
	if err := c.do(t.Context(), map[string]any{"a": "us", "user": "nobody"}, nil); codeOf(err) != codeNotFound {
		t.Error(err)
	}
	var number int
	if err := c.do(t.Context(), map[string]any{"a": "up"}, &number); err == nil {
		t.Error("a string was a fine number")
	}
}

// Nobody reads a reply that is longer than any real one, so it cannot fill the memory.
func TestLongReply(t *testing.T) {
	s := start(t)
	defer func(limit int64) { maxReply = limit }(maxReply)
	maxReply = 1000
	s.fault = func(_ string, n int, _ string) *fault {
		if n == 1 {
			return &fault{edit: func(answer []byte) []byte { return append(bytes.Repeat([]byte(" "), 1000), answer...) }}
		}
		return nil
	}
	if _, err := guestSession(t.Context()); err != nil || s.count["cs"] != 3 {
		t.Errorf("%v after %d requests", err, s.count["cs"])
	}
}

func TestProofOfWork(t *testing.T) {
	s := start(t)
	s.challenge = "1:192:1700000000:" + base64.RawURLEncoding.EncodeToString(randomBytes(48))
	if _, err := guestSession(t.Context()); err != nil {
		t.Error(err)
	}
	for _, challenge := range []string{"", "1:2", "2:192:0:" + strings.Repeat("A", 64), "1:192:0:AAAA", "1:256:0:" + strings.Repeat("A", 64), "1:x:0:" + strings.Repeat("A", 64)} {
		if _, err := solve(t.Context(), challenge); err == nil {
			t.Errorf("%q was solved", challenge)
		}
	}
	tries := proofTries
	proofTries = 8
	_, err := solve(t.Context(), "1:0:0:"+strings.Repeat("A", 64))
	proofTries = tries
	if err == nil || !strings.Contains(err.Error(), "impossibly hard") {
		t.Error("the end of the search gave", err)
	}
	ctx, stop := context.WithTimeout(t.Context(), 50*time.Millisecond)
	defer stop()
	if _, err := solve(ctx, "1:0:0:"+strings.Repeat("A", 64)); !errors.Is(err, context.DeadlineExceeded) {
		t.Error("the hardest challenge gave", err)
	}
}
