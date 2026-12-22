package main

import (
	"bytes"
	"cmp"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/rand/v2"
	"net"
	"net/http"
	"net/url"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

const (
	connections    = 16 // more than this makes the storage servers refuse handshakes
	connectTimeout = 30 * time.Second
)

var (
	stallTimeout = 2 * time.Minute
	patience     = 5 * time.Minute // long enough to restart a router
	firstPause   = 250 * time.Millisecond
	proofTries   = 1 << 14        // an honest challenge needs far fewer
	maxReply     = int64(1 << 30) // a listing takes some 180 bytes per file
)

// remoteError is a failure on the other side: the network or a server. Local
// failures never have this type, so nothing waits for a full disk to recover.
type remoteError struct {
	error
	again bool // the same request may work if it is repeated
}

func (e remoteError) Unwrap() error { return e.error }

// remote wraps a network error. It drops the URL Go puts in the text, because our
// URLs hold session ids, password tokens and private links.
func remote(err error) error {
	if err == nil {
		return nil
	}
	var u *url.Error
	if errors.As(err, &u) {
		err = u.Err
	}
	if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
		err = errors.New("the connection was cut off")
	}
	var untrusted *tls.CertificateVerificationError
	return remoteError{err, !errors.As(err, &untrusted)}
}

// temporary reports whether time may cure err, even if someone has already waited in vain.
func temporary(err error) bool {
	for r := (remoteError{}); errors.As(err, &r); err = r.error {
		if r.again {
			return true
		}
	}
	return false
}

// refused reports whether a storage server turned a request down for good, which a
// fresh URL may cure.
func refused(err error) bool {
	var r remoteError
	return errors.As(err, &r) && !r.again && codeOf(err) != codeQuota
}

// code is an HTTP status, or an error number from the API, which is negative.
type code int

const (
	codeBusy       code = -3
	codeWrongMFA   code = -5
	codeNotFound   code = -9
	codePassword   code = -14
	codeBadSession code = -15
	codeNeedsMFA   code = -26
	codeQuota      code = 509
)

var codeText = map[code]string{
	-1: "internal server error", -2: "invalid request", codeBusy: "server busy", -4: "too many requests",
	codeWrongMFA: "request failed", -6: "too many attempts, try again later", -8: "expired",
	codeNotFound: "not found", -11: "access denied", -13: "registration not finished",
	codePassword: "wrong or missing password", codeBadSession: "session no longer valid", -16: "blocked",
	-17: "over quota", -18: "temporarily unavailable", codeNeedsMFA: "two-factor code needed",
	codeQuota: "the transfer quota of this network is used up, try again later",
}

func (c code) Error() string {
	if c > 0 {
		return fmt.Sprintf("%s (HTTP %d)", cmp.Or(codeText[c], http.StatusText(int(c)), "refused"), int(c))
	}
	return fmt.Sprintf("%s (API error %d)", cmp.Or(codeText[c], "refused"), int(c))
}

func (c code) failure() error {
	return remoteError{c, c == codeBusy || c == -4 || c == -18 || c == 408 || c == 429 || c >= 500 && c != codeQuota}
}

// codeOf returns the code in err, or 0.
func codeOf(err error) (c code) {
	errors.As(err, &c)
	return c
}

// failure reports whether an answer is an error number. A handle can start with "-"
// too, so the whole answer has to be a number.
func failure(answer []byte) error {
	n, err := strconv.Atoi(string(bytes.TrimSpace(answer)))
	if err != nil || n >= 0 {
		return nil
	}
	return code(n).failure()
}

// gained counts the bytes that this run has put in place, wherever that is.
var gained atomic.Int64

// retry repeats op until it succeeds or fails for good. It gives up when it has waited for
// progress longer than limit. What others achieve, which moved counts, is progress as well.
// One try counts for a third of patience at most: on a slow line it may take long, and the
// computer may sleep in the meantime.
func retry(ctx context.Context, limit time.Duration, moved *atomic.Int64, op func() (progress bool, err error)) error {
	pause, waited, last, before := firstPause, time.Duration(0), time.Now(), moved.Load()
	for ctx.Err() == nil {
		progress, err := op()
		var r remoteError
		if err == nil || !errors.As(err, &r) || !r.again {
			return err
		}
		waited += min(time.Since(last), patience/3)
		last = time.Now()
		if progress {
			pause, waited = firstPause, 0
		}
		if now := moved.Load(); now > before {
			before, waited = now, 0
		}
		if waited > limit {
			return remoteError{err, false}
		}
		if waited > 2*time.Second && ctx.Err() == nil {
			screen.trouble(err)
		}
		if codeOf(err) == codeBusy { // maybe with another run, which leaves the session free for moments only
			pause = firstPause
		}
		select {
		case <-time.After(pause/2 + rand.N(pause)):
		case <-ctx.Done():
		}
		pause = min(2*pause, patience/60)
	}
	return context.Cause(ctx)
}

// stallConn gives up on a connection that has moved nothing for stallTimeout,
// however long the whole request takes. Slow links are fine, dead ones are not.
type stallConn struct {
	net.Conn
	stall, most time.Duration // the limits when it began: it may outlive the run that needs it
	due         atomic.Int64  // the answer is not late before this time, in Unix nanoseconds
}

func watch(conn net.Conn) *stallConn {
	return &stallConn{Conn: conn, stall: stallTimeout, most: patience}
}

func (c *stallConn) Read(p []byte) (int, error) {
	c.SetReadDeadline(time.Unix(0, max(c.due.Load(), time.Now().Add(c.stall).UnixNano())))
	return c.Conn.Read(p)
}

// Write allows more time for the answer the more it sends, up to a limit, because on a
// slow line most of that may still wait in some buffer on the way.
func (c *stallConn) Write(p []byte) (int, error) {
	now := time.Now()
	late := now.Add(c.stall)
	due := max(c.due.Load(), late.UnixNano()) + int64(len(p))*int64(c.stall)>>20
	c.due.Store(min(due, now.Add(c.most).UnixNano()))
	c.SetReadDeadline(time.Unix(0, c.due.Load()))
	c.SetWriteDeadline(late)
	return c.Conn.Write(p)
}

var httpClient = &http.Client{
	Transport: &http.Transport{
		Proxy: http.ProxyFromEnvironment,
		DialContext: func(ctx context.Context, network, address string) (net.Conn, error) {
			conn, err := (&net.Dialer{Timeout: connectTimeout}).DialContext(ctx, network, address)
			if err != nil {
				return nil, err
			}
			return watch(conn), nil
		},
		TLSHandshakeTimeout: connectTimeout,
		MaxConnsPerHost:     connections,
		MaxIdleConnsPerHost: connections,
	},
	// Every URL here comes straight from the API, so a redirect is a fault.
	CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
}

// challenge is a demand for proof of work, which the API makes before some logins.
type challenge string

func (challenge) Error() string { return "the server wants a proof of work" }

// request sends one HTTP request. Any status but success is an error.
func request(ctx context.Context, method, url string, body []byte, header ...string) (*http.Response, error) {
	req, err := http.NewRequestWithContext(ctx, method, url, bytes.NewReader(body))
	if err != nil {
		return nil, remote(err)
	}
	req.Header.Set("User-Agent", "Mozilla/5.0")
	for i := 0; i < len(header); i += 2 {
		req.Header.Set(header[i], header[i+1])
	}
	resp, err := httpClient.Do(req)
	if err != nil {
		return nil, remote(err)
	}
	if resp.StatusCode/100 == 2 {
		return resp, nil
	}
	resp.Body.Close()
	if resp.StatusCode == http.StatusPaymentRequired { // paid in work, not money
		return nil, remoteError{challenge(resp.Header.Get("X-Hashcash")), true}
	}
	return nil, code(resp.StatusCode).failure()
}

// post sends data and returns the whole answer, unless that is an error number.
func post(ctx context.Context, url string, data []byte, header ...string) ([]byte, error) {
	resp, err := request(ctx, "POST", url, data, header...)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	answer, err := io.ReadAll(io.LimitReader(resp.Body, maxReply))
	if err != nil {
		return nil, remote(err)
	}
	return answer, failure(answer)
}

// client sends commands to one API host. Commands that arrive while a request is
// under way travel together in the next one, so thousands of small steps need only
// a few round trips.
type client struct {
	host, query string // query starts with "&"
	batch       int    // most commands in one request
	queue       chan *call
}

type call struct {
	command any
	answer  json.RawMessage
	err     error
	done    chan struct{} // closes when answer or err is there
}

// background lets a run wait until nothing of what it has started goes on. It is a pointer
// because testing/synctest does not know other global ones.
var background = new(sync.WaitGroup)

// newClient starts a client that works until ctx is done. A session takes one request at a
// time, so only a client without one may use several lanes.
func newClient(ctx context.Context, host, query string, width int) *client {
	c := &client{host, query, filesAtOnce / width, make(chan *call)}
	for range width {
		background.Go(func() { c.lane(ctx) })
	}
	return c
}

// do runs one command and stores what the server says in answer. If that is nil, the server
// has to say a number.
func (c *client) do(ctx context.Context, command, answer any) error {
	return retry(ctx, patience, &gained, func() (bool, error) { return false, c.once(ctx, command, answer) })
}

// once is do without waiting for a server that is too busy to answer this command.
func (c *client) once(ctx context.Context, command, answer any) error {
	if answer == nil {
		answer = new(int)
	}
	k := &call{command: command, done: make(chan struct{})}
	for queue := c.queue; ; queue = nil { // once queued, only the result matters
		select {
		case queue <- k:
		case <-k.done:
			if k.err == nil && json.Unmarshal(k.answer, answer) != nil {
				k.err = remoteError{errors.New("unexpected answer from the API"), false}
			}
			return k.err
		case <-ctx.Done():
			return context.Cause(ctx)
		}
	}
}

func (c *client) lane(ctx context.Context) {
	for {
		var calls []*call
		select {
		case k := <-c.queue:
			calls = append(calls, k)
		case <-ctx.Done():
			return
		}
		time.Sleep(time.Millisecond) // let others join
		for waiting := true; waiting && len(calls) < c.batch; {
			select {
			case k := <-c.queue:
				calls = append(calls, k)
			default:
				waiting = false
			}
		}
		c.send(ctx, calls)
	}
}

// send delivers calls and answers each of them. A lost reply is fetched again under the
// same id, which the server recognizes, so nothing happens twice. Ids are random because
// two runs may share a saved session.
func (c *client) send(ctx context.Context, calls []*call) {
	commands := make([]any, len(calls))
	for i, k := range calls {
		commands[i] = k.command
	}
	body, _ := json.Marshal(commands)
	url := fmt.Sprintf("%s/cs?id=%d%s", c.host, rand.Int64N(1<<53), c.query)
	var answers []json.RawMessage
	var proof []string
	err := retry(ctx, patience, &gained, func() (bool, error) {
		reply, err := post(ctx, url, body, proof...)
		var work challenge
		if errors.As(err, &work) {
			solved, unsolved := solve(ctx, string(work))
			proof = []string{"X-Hashcash", solved}
			return false, cmp.Or(unsolved, err)
		}
		if err == nil && (json.Unmarshal(reply, &answers) != nil || len(answers) != len(calls)) {
			err = remoteError{errors.New("unexpected reply from the API"), true}
		}
		return false, err
	})
	for i, k := range calls {
		if k.err = err; err == nil {
			k.answer, k.err = answers[i], failure(answers[i])
		}
		close(k.done)
	}
}

type solution []byte

func (solution) Error() string { return "solved" }

// solve does the work a "1:easiness:time:token" challenge asks for: it finds four
// bytes that, followed by the token 262144 times, hash to a small enough number.
func solve(ctx context.Context, challenge string) (string, error) {
	field := append(strings.Split(challenge, ":"), "", "", "")
	easiness, err := strconv.ParseUint(field[1], 10, 8)
	token, badToken := decode64(field[3])
	if field[0] != "1" || err != nil || badToken != nil || len(token) < 48 {
		return "", remoteError{fmt.Errorf("the server asked for an unknown kind of proof of work: %q", challenge), false}
	}
	limit := uint32((easiness&63)*2+1) << ((easiness>>6)*7 + 3)
	block := bytes.Repeat(token[:48], 4096)
	err = each(ctx, proofTries, runtime.NumCPU(), one, func(_ context.Context, i int) error {
		prefix := binary.LittleEndian.AppendUint32(nil, uint32(i))
		h := sha256.New()
		h.Write(prefix)
		for range 262144 / 4096 {
			h.Write(block)
		}
		if binary.BigEndian.Uint32(h.Sum(nil)) <= limit {
			return solution(prefix)
		}
		return nil
	})
	var found solution
	if errors.As(err, &found) {
		return "1:" + field[3] + ":" + encode64(found), nil
	}
	if err == nil {
		err = remoteError{errors.New("the server asked for an impossibly hard proof of work"), false}
	}
	return "", err
}
