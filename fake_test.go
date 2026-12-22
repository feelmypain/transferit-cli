package main

import (
	"archive/zip"
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/pbkdf2"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"hash/crc32"
	"io"
	"maps"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"path"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"
)

// fake stands in for both API hosts and for the storage servers. It behaves the
// way the real ones were seen to behave, and it has its own cryptography, written
// from API.md, so a mistake in the program cannot hide behind the same mistake here.
type fake struct {
	*httptest.Server
	rtt  time.Duration            // added to every request
	slow time.Duration            // added to every 64 KiB on the way
	cost map[string]time.Duration // added per command

	// fault may spoil a request. kind is "cs", "ul" or "dl", n counts requests of
	// that kind from 1, and what holds the command names or the URL path.
	fault func(kind string, n int, what string) *fault
	// meddle sees every download first and may answer it.
	meddle func(w http.ResponseWriter, r *http.Request) bool

	mu        sync.Mutex
	count     map[string]int
	busy      map[string]int // requests under way
	most      map[string]int // the most there ever were
	sent      int            // bytes of files
	commands  []string       // every command that took effect
	problems  []string       // things no correct client does
	users     map[string][2]string
	accounts  map[string]*fakeAccount
	sessions  map[string]*fakeSession
	transfers map[string]*fakeTransfer
	uploads   map[string]*fakeUpload
	links     map[string]*fakeNode
	challenge string            // when set, login commands need proof of work first
	refuse    map[string]int    // what the server says to mails for these addresses
	servers   map[string]string // the storage server of a file, see virtual
}

type fault struct {
	act    bool // the request takes effect before it goes wrong
	status int  // HTTP status to send; 0 hangs up without a word
	body   string
	cut    int           // send only this many bytes of the real answer, then hang up
	stall  time.Duration // wait before sending anything
	hush   time.Duration // after a cut, wait before hanging up
	edit   func(body []byte) []byte
}

type fakeSession struct {
	busy    string               // id of the request under way
	answers map[string][2]string // request id: body and answer
}

type fakeAccount struct {
	version int
	secret  []byte // see refPasswordKey
	mfa     string
	master  []byte
	key     *rsa.PrivateKey
	sid     []byte // 43 bytes
}

type fakeTransfer struct {
	sid, title, password string
	closed               bool
	options              map[string]any
	recipients           []map[string]any
	nodes                []*fakeNode // nodes[0] is the root folder
	zip                  *fakeNode   // holds all of them, if it was made
}

type fakeNode struct {
	H string `json:"h"`
	P string `json:"p"`
	T int    `json:"t"`
	A string `json:"a"`
	K string `json:"k"`
	S int64  `json:"s,omitempty"`

	name string
	data []byte
}

type fakeUpload struct {
	size   int64
	pieces map[int64][]byte
	handle string
}

// start runs a fake for one test and points the program at it.
func start(t *testing.T, line ...net.Listener) *fake {
	s := &fake{
		count: map[string]int{}, busy: map[string]int{}, most: map[string]int{}, users: map[string][2]string{}, accounts: map[string]*fakeAccount{},
		sessions: map[string]*fakeSession{}, transfers: map[string]*fakeTransfer{},
		uploads: map[string]*fakeUpload{}, links: map[string]*fakeNode{},
	}
	s.Server = httptest.NewUnstartedServer(http.HandlerFunc(s.serve))
	if line != nil {
		s.Listener.Close()
		s.Listener = line[0]
	}
	s.Start()
	megaAPI, transferAPI = s.URL, s.URL
	t.Cleanup(func() {
		s.CloseClientConnections() // some requests may be stuck
		s.Close()
		httpClient.CloseIdleConnections()
		if len(s.problems) > 0 {
			t.Errorf("no correct client does this: %q", s.problems)
		}
	})
	return s
}

// memory is a network without sockets, because a virtual clock stands still while anybody
// waits for one.
type memory struct {
	conns chan net.Conn
	close func()
}

func (m memory) Accept() (net.Conn, error) {
	if c, ok := <-m.conns; ok {
		return c, nil
	}
	return nil, net.ErrClosed
}
func (m memory) Close() error    { m.close(); return nil }
func (m memory) Addr() net.Addr  { return m }
func (m memory) Network() string { return "memory" }
func (m memory) String() string  { return "server.good" }

func (m memory) dial(_ context.Context, _, server string) (net.Conn, error) {
	switch path.Ext(strings.TrimSuffix(server, ":80")) {
	case ".refused":
		return nil, errors.New("connection refused")
	case ".unreachable":
		time.Sleep(connectTimeout)
		return nil, errors.New("i/o timeout")
	}
	near, far := net.Pipe()
	m.conns <- far
	return watch(near), nil
}

// virtual runs a test with the real time limits, on a clock that moves only while everybody
// waits. What is wrong with a storage server is the end of its name: .down (the API knows),
// .busy, .refused, .unreachable or .mute.
func virtual(t *testing.T, test func(t *testing.T, s *fake)) {
	realTimes(t)
	synctest.Test(t, func(t *testing.T) {
		conns := make(chan net.Conn)
		line := memory{conns, sync.OnceFunc(func() { close(conns) })}
		s := start(t, line)
		httpClient.Transport = &http.Transport{DialContext: line.dial, MaxConnsPerHost: connections, MaxIdleConnsPerHost: connections}
		test(t, s)
		time.Sleep(24 * time.Hour) // until all that hangs is over
		httpClient.CloseIdleConnections()
	})
}

var limits = [...]time.Duration{firstPause, patience, stallTimeout} // before TestMain changes them

// realTimes gives a test the time limits of the real program. It has to bring its own clock.
func realTimes(t *testing.T) {
	pause, wait, stall, line := firstPause, patience, stallTimeout, httpClient.Transport
	t.Cleanup(func() { firstPause, patience, stallTimeout, httpClient.Transport = pause, wait, stall, line })
	firstPause, patience, stallTimeout = limits[0], limits[1], limits[2]
}

// limit changes the time limits of the program for one test.
func limit(t *testing.T, stall, wait time.Duration) {
	stallWas, waitWas := stallTimeout, patience
	t.Cleanup(func() { stallTimeout, patience = stallWas, waitWas })
	stallTimeout, patience = stall, wait
}

// counted returns how many requests of one kind came so far. After a run that failed, some
// may still be under way.
func (s *fake) counted(kind string) int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.count[kind]
}

func (s *fake) problem(format string, args ...any) {
	s.problems = append(s.problems, fmt.Sprintf(format, args...))
}

// serve routes a request, applying whatever fault the test asked for.
func (s *fake) serve(w http.ResponseWriter, r *http.Request) {
	kind := strings.Split(r.URL.Path, "/")[1]
	var body []byte
	for piece := make([]byte, 64<<10); ; time.Sleep(s.slow) {
		n, err := r.Body.Read(piece)
		body = append(body, piece[:n]...)
		if err == io.EOF {
			break
		} else if err != nil {
			return
		}
	}
	what := r.URL.Path
	if agent := r.UserAgent(); agent != "Mozilla/5.0" { // nobody knows what the real ones think of others
		s.mu.Lock()
		s.problem("came as %q", agent)
		s.mu.Unlock()
	}
	var cmds []map[string]any
	if kind == "cs" && r.Method == "POST" {
		if json.Unmarshal(body, &cmds) != nil {
			http.Error(w, "bad JSON", 400)
			return
		}
		var names []string
		for _, c := range cmds {
			names = append(names, fmt.Sprint(c["a"]))
		}
		what = strings.Join(names, ",")
	}
	s.mu.Lock()
	s.count[kind]++
	s.busy[kind]++
	s.most[kind] = max(s.most[kind], s.busy[kind])
	defer func() {
		s.mu.Lock()
		s.busy[kind]--
		s.mu.Unlock()
	}()
	var f *fault
	switch server := path.Ext(r.Host); {
	case server == ".busy":
		f = &fault{status: 503}
	case server == ".mute":
		f = &fault{stall: time.Hour}
	case s.fault != nil:
		f = s.fault(kind, s.count[kind], what)
	}
	s.mu.Unlock()
	time.Sleep(s.rtt)

	out := httptest.NewRecorder()
	if f == nil || f.act || f.cut > 0 || f.edit != nil {
		switch {
		case kind == "ul":
			s.storeChunk(out, r.URL.Path, body)
		case kind == "dl":
			s.sendFile(out, r)
		default:
			s.api(out, r, body, cmds)
		}
	}
	if f != nil {
		select {
		case <-time.After(f.stall + 1): // two timers of a virtual clock that are due at once can crash the race detector
		case <-r.Context().Done():
			return
		}
		if f.edit != nil {
			out.Body = bytes.NewBuffer(f.edit(out.Body.Bytes()))
			out.Header().Del("Content-Length")
		} else if f.status == 0 {
			conn, _, _ := w.(http.Hijacker).Hijack()
			if f.cut > 0 {
				fmt.Fprintf(conn, "HTTP/1.1 %d OK\r\nContent-Length: %d\r\n", out.Code, out.Body.Len())
				out.Header().Write(conn)
				fmt.Fprintf(conn, "\r\n%s", out.Body.Bytes()[:min(f.cut, out.Body.Len())])
				time.Sleep(f.hush)
			}
			conn.Close()
			return
		} else {
			w.WriteHeader(f.status)
			io.WriteString(w, f.body)
			return
		}
	}
	for k, v := range out.Header() {
		w.Header()[k] = v
	}
	w.WriteHeader(out.Code)
	for out.Body.Len() > 0 {
		w.Write(out.Body.Next(64 << 10))
		time.Sleep(s.slow)
	}
}

// api answers one /cs request, which carries any number of commands.
func (s *fake) api(w http.ResponseWriter, r *http.Request, body []byte, cmds []map[string]any) {
	q := r.URL.Query()
	id, sid := q.Get("id"), q.Get("sid")
	if _, err := strconv.ParseUint(id, 10, 53); err != nil {
		s.mu.Lock()
		s.problem("request id %q is not a safe integer", id)
		s.mu.Unlock()
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.challenge != "" && strings.HasPrefix(fmt.Sprint(cmds[0]["a"]), "us") && !s.solved(r.Header.Get("X-Hashcash")) {
		w.Header().Set("X-Hashcash", s.challenge)
		w.WriteHeader(http.StatusPaymentRequired)
		return
	}
	var session *fakeSession
	if q.Has("sid") {
		if session = s.sessions[sid]; session == nil {
			io.WriteString(w, "-15")
			return
		}
		if session.busy != "" { // the real server refuses overlapping requests in one session
			if session.busy != id && cmds[0]["a"] != "xd" { // cleaning up cannot wait for a request that may be stuck
				s.problem("two requests at once in one session")
			}
			io.WriteString(w, "-3")
			return
		}
		if old, ok := session.answers[id]; ok { // a repeated id is a retry, not a new order
			if old[0] != string(body) {
				s.problem("request id %s used for two different requests", id)
			}
			io.WriteString(w, old[1])
			return
		}
		session.busy = id
		defer func() { session.busy = "" }()
	}
	var transfer *fakeTransfer
	if x := q.Get("x"); x != "" {
		if transfer = s.transfers[x]; transfer == nil || !transfer.closed {
			io.WriteString(w, "-9")
			return
		}
		if transfer.password != q.Get("pw") {
			io.WriteString(w, "-14")
			return
		}
	}
	answers := make([]any, len(cmds))
	for i, c := range cmds {
		name := fmt.Sprint(c["a"])
		if d := s.cost[name]; d > 0 {
			s.mu.Unlock()
			time.Sleep(d)
			s.mu.Lock()
		}
		if strings.Contains(" xn xp u xm xr xc xd ", " "+name+" ") && session == nil {
			answers[i] = -15
			continue
		}
		answers[i] = s.command(name, c, sid, transfer)
		if code, failed := answers[i].(int); !failed || code == 0 {
			s.commands = append(s.commands, name)
		}
	}
	answer, _ := json.Marshal(answers)
	if session != nil {
		session.answers[id] = [2]string{string(body), string(answer)}
	}
	w.Write(answer)
}

func (s *fake) command(name string, c map[string]any, sid string, x *fakeTransfer) any {
	str := func(k string) string { v, _ := c[k].(string); return v }
	own := s.transfers[str("xh")]
	switch name {
	case "up":
		user := token(8)
		s.users[user] = [2]string{str("k"), str("ts")}
		return user
	case "us0":
		if a := s.accounts[str("user")]; a != nil {
			return map[string]any{"v": a.version, "s": enc64([]byte("salt-salt-salt-1"))}
		}
		return map[string]any{"v": 1}
	case "us":
		if a := s.accounts[str("user")]; a != nil {
			return s.login(a, str("uh"), str("mfa"))
		}
		user, ok := s.users[str("user")]
		if !ok {
			return -9
		}
		ts := dec64(user[1])
		tsid := enc64(slices.Concat(ts[:16], []byte("fake-server"), ts[16:32]))
		s.sessions[tsid] = &fakeSession{answers: map[string][2]string{}}
		return map[string]any{"tsid": tsid, "k": user[0]}
	case "xn":
		t := &fakeTransfer{sid: sid, options: map[string]any{}, nodes: []*fakeNode{{H: token(6), T: 1, A: str("at"), K: str("k")}}}
		xh := token(9)
		s.transfers[xh] = t
		return []string{xh, t.nodes[0].H}
	case "u":
		up := &fakeUpload{size: int64(c["s"].(float64)), pieces: map[int64][]byte{}}
		id := token(12)
		s.uploads[id] = up
		return map[string]any{"p": s.URL + "/ul/" + id}
	case "xp":
		return s.publish(str("t"), c["n"].([]any)[0].(map[string]any))
	case "xi":
		if own == nil || !own.closed {
			return -9
		}
		info := map[string]any{"t": enc64([]byte(own.title))}
		if own.password != "" {
			info["pw"] = 1
		}
		if own.zip != nil {
			info["z"] = own.zip.H
		}
		return info
	case "f":
		return map[string]any{"f": x.nodes}
	case "g":
		for _, n := range append(slices.Clone(x.nodes), x.zip) {
			if n != nil && n.H == str("n") {
				link, server := token(12), s.URL
				s.links[link] = n
				if other := s.servers[n.name]; strings.HasSuffix(other, ".down") {
					return -18
				} else if other != "" {
					server = "http://" + other
				}
				return map[string]any{"s": n.S, "g": server + "/dl/" + link}
			}
		}
		return -9
	}
	if own == nil || own.sid != sid {
		return -9
	}
	if own.closed && name != "xd" {
		s.problem("%s after the transfer was closed", name)
		return -11
	}
	if max(len(str("se")), len(str("e"))) > 254 || len(dec64(str("m"))) > 16<<10 {
		return -3 // and nothing else, ever
	}
	switch name {
	case "xm":
		if len(dec64(str("t"))) > 254 {
			return -2
		}
		own.title, own.password, own.options = string(dec64(str("t"))), str("pw"), c
	case "xr":
		if code := s.refuse[str("e")]; code != 0 {
			return code
		}
		own.recipients = append(own.recipients, c)
	case "xc":
		own.closed = true
	case "xd":
		delete(s.transfers, str("xh"))
	default:
		return -2
	}
	return 0
}

// publish adds a file or folder to a transfer, checking a file the way a careful
// downloader would.
func (s *fake) publish(parent string, n map[string]any) any {
	for _, t := range s.transfers {
		if !slices.ContainsFunc(t.nodes, func(p *fakeNode) bool { return p.H == parent && p.T == 1 }) {
			continue
		}
		node := &fakeNode{H: token(6), P: parent, T: int(n["t"].(float64)), A: n["a"].(string), K: n["k"].(string)}
		node.name = refName(node.A, dec64(node.K))
		if node.T == 0 {
			var up *fakeUpload
			for _, u := range s.uploads {
				if u.handle != "" && u.handle == n["h"] {
					up = u
				}
			}
			if up == nil {
				return -9
			}
			node.S = up.size
			for off := int64(0); off < up.size; off += int64(len(up.pieces[off])) {
				node.data = append(node.data, up.pieces[off]...)
			}
			s.mu.Unlock() // this takes a while
			key, nonce, mac := refSplit(dec64(node.K))
			refCrypt(key, nonce, node.data)
			got := refMAC(key, nonce, node.data)
			s.mu.Lock()
			if !bytes.Equal(got, mac) {
				s.problem("%s was published with the wrong MAC", node.name)
			}
		}
		t.nodes = append(t.nodes, node)
		return map[string]any{"f": []map[string]any{{"h": node.H}}}
	}
	return -9
}

// storeChunk takes one POST of encrypted data. Whichever request completes the
// file gets the handle, and so does any later repeat.
func (s *fake) storeChunk(w http.ResponseWriter, urlPath string, data []byte) {
	s.mu.Lock()
	defer s.mu.Unlock()
	dir, last := path.Split(urlPath)
	up := s.uploads[path.Base(dir)]
	off, err := strconv.ParseInt(last, 10, 64)
	if up == nil || err != nil {
		w.WriteHeader(http.StatusNotFound)
		return
	}
	starts := refChunks(up.size)
	if end := off + int64(len(data)); !slices.Contains(starts, off) || end != up.size && !slices.Contains(starts, end) {
		s.problem("chunk %d+%d does not follow the chunk boundaries", off, len(data))
	}
	up.pieces[off] = slices.Clone(data)
	got := int64(0)
	for _, p := range up.pieces {
		got += int64(len(p))
	}
	if got == up.size {
		if up.handle == "" {
			up.handle = "-" + token(27)[1:] // a real handle may start like a negative number
		}
		io.WriteString(w, up.handle)
	}
}

func (s *fake) sendFile(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	defer s.mu.Unlock()
	n := s.links[path.Base(r.URL.Path)]
	var from, to int64
	if n == nil {
		w.WriteHeader(http.StatusNotFound)
		return
	} else if _, err := fmt.Sscanf(r.Header.Get("Range"), "bytes=%d-%d", &from, &to); err == nil && from >= n.S {
		s.problem("asked for byte %d of a file of %d", from, n.S) // the real server never answers this
	}
	if s.meddle == nil || !s.meddle(w, r) {
		http.ServeContent(w, r, "", time.Time{}, bytes.NewReader(n.data))
	}
	s.sent += w.(*httptest.ResponseRecorder).Body.Len()
}

// login answers "us" for an account the way MEGA does: everything in the answer
// is encrypted for the holder of the password.
func (s *fake) login(a *fakeAccount, hash, mfa string) any {
	if hash != enc64(a.secret[16:]) {
		return -9
	}
	if a.mfa != "" && mfa != a.mfa {
		if mfa == "" {
			return -26
		}
		return -5
	}
	p, q := a.key.Primes[0], a.key.Primes[1]
	private := slices.Concat(mpi(p), mpi(q), mpi(a.key.D), mpi(new(big.Int).ModInverse(p, q)))
	private = append(private, make([]byte, -len(private)&15)...)
	plain := make([]byte, a.key.Size())
	rand.Read(plain[2:])
	copy(plain[2:], a.sid)
	c := new(big.Int).Exp(new(big.Int).SetBytes(plain), big.NewInt(int64(a.key.E)), a.key.N)
	if s.sessions[enc64(a.sid)] == nil {
		s.sessions[enc64(a.sid)] = &fakeSession{answers: map[string][2]string{}}
	}
	return map[string]any{
		"k": enc64(refECB(a.secret[:16], a.master)), "csid": enc64(mpi(c)), "privk": enc64(refECB(a.master, private)),
	}
}

// solved checks a proof of work: "1:token:prefix".
func (s *fake) solved(answer string) bool {
	given, asked := strings.Split(answer, ":"), strings.Split(s.challenge, ":")
	if len(given) != 3 || given[1] != asked[3] {
		return false
	}
	sum := sha256.Sum256(slices.Concat(dec64(given[2]), bytes.Repeat(dec64(asked[3])[:48], 262144)))
	easy, _ := strconv.Atoi(asked[1])
	return binary.BigEndian.Uint32(sum[:]) <= uint32((easy&63)*2+1)<<((easy>>6)*7+3)
}

// add publishes a finished transfer. A path ending in "/" is a folder; the folders
// a file needs are made on the way.
func (s *fake) add(title, password string, files map[string]string) string {
	s.mu.Lock()
	defer s.mu.Unlock()
	root := s.node("", 1, title, nil)
	xh := token(9)
	t := &fakeTransfer{title: title, closed: true, nodes: []*fakeNode{root}}
	if password != "" {
		raw := dec64(xh)
		salt := bytes.Repeat(raw[len(raw)-6:], 3)
		key, _ := pbkdf2.Key(sha256.New, password, salt, 100000, 32)
		t.password = enc64(key)
	}
	folders := map[string]string{".": root.H}
	var folder func(p string) string
	folder = func(p string) string {
		if folders[p] == "" {
			n := s.node(folder(path.Dir(p)), 1, path.Base(p), nil)
			t.nodes = append(t.nodes, n)
			folders[p] = n.H
		}
		return folders[p]
	}
	names := []string{}
	for name := range files {
		names = append(names, name)
	}
	slices.Sort(names)
	for _, name := range names {
		if strings.HasSuffix(name, "/") {
			folder(path.Clean(name))
		} else {
			t.nodes = append(t.nodes, s.node(folder(path.Dir(name)), 0, path.Base(name), []byte(files[name])))
		}
	}
	s.transfers[xh] = t
	return xh
}

// node makes a node with an encrypted name and, for a file, a key with its MAC.
func (s *fake) node(parent string, kind int, name string, data []byte) *fakeNode {
	key, nonce := make([]byte, 16), make([]byte, 8)
	rand.Read(key)
	rand.Read(nonce)
	packed := key
	if kind == 0 {
		tail := slices.Concat(nonce, refMAC(key, nonce, data))
		packed = make([]byte, 32)
		for i := range key {
			packed[i] = key[i] ^ tail[i]
		}
		copy(packed[16:], tail)
	}
	attr, _ := json.Marshal(map[string]string{"n": name})
	attr = slices.Concat([]byte("MEGA"), attr)
	attr = append(attr, make([]byte, -len(attr)&15)...)
	block, _ := aes.NewCipher(key)
	cipher.NewCBCEncrypter(block, make([]byte, 16)).CryptBlocks(attr, attr)
	return &fakeNode{H: token(6), P: parent, T: kind, A: enc64(attr), K: enc64(packed), S: int64(len(data)), name: name, data: data}
}

// pack makes the zip file that the server offers some minutes after an upload.
func (t *fakeTransfer) pack() {
	var b bytes.Buffer
	z := zip.NewWriter(&b)
	files := t.tree()
	for _, name := range slices.Sorted(maps.Keys(files)) {
		h := &zip.FileHeader{Name: t.title + "/" + name, CRC32: crc32.ChecksumIEEE([]byte(files[name])),
			CompressedSize64: uint64(len(files[name])), UncompressedSize64: uint64(len(files[name]))}
		if len(files[name])%2 == 1 { // some programs add things here
			h.Extra = append([]byte{0x99, 0x99, 44, 1}, make([]byte, 300)...)
		}
		w, _ := z.CreateRaw(h)
		io.WriteString(w, files[name])
	}
	z.Close()
	t.zip = &fakeNode{H: token(6), S: int64(b.Len()), data: b.Bytes()}
}

// tree lists a transfer as path: content, with a trailing slash for folders.
func (t *fakeTransfer) tree() map[string]string {
	out, paths := map[string]string{}, map[string]string{t.nodes[0].H: ""}
	for _, n := range t.nodes[1:] {
		p := paths[n.P] + n.name
		if n.T == 1 {
			paths[n.H] = p + "/"
			p += "/"
		}
		out[p] = string(n.data)
	}
	return out
}

// Reference cryptography, whole files at a time.

func refChunks(size int64) []int64 {
	starts := []int64{0}
	for off, step := int64(0), int64(128<<10); off+step < size; step = min(step+128<<10, 1<<20) {
		off += step
		starts = append(starts, off)
	}
	return starts
}

func refMAC(key, nonce, data []byte) []byte {
	block, _ := aes.NewCipher(key)
	meta := make([]byte, 16)
	for i, ends := 0, append(refChunks(int64(len(data)))[1:], int64(len(data))); i < len(ends) && len(data) > 0; i++ {
		from := int64(0)
		if i > 0 {
			from = ends[i-1]
		}
		chunk := slices.Clone(data[from:ends[i]])
		chunk = append(chunk, make([]byte, -len(chunk)&15)...)
		cipher.NewCBCEncrypter(block, slices.Concat(nonce, nonce)).CryptBlocks(chunk, chunk)
		cipher.NewCBCEncrypter(block, meta).CryptBlocks(meta, chunk[len(chunk)-16:])
	}
	out := make([]byte, 8)
	for i := range 4 {
		out[i], out[4+i] = meta[i]^meta[4+i], meta[8+i]^meta[12+i]
	}
	return out
}

func refCrypt(key, nonce, data []byte) {
	block, _ := aes.NewCipher(key)
	cipher.NewCTR(block, append(slices.Clone(nonce), make([]byte, 8)...)).XORKeyStream(data, data)
}

func refSplit(k []byte) (key, nonce, mac []byte) {
	key = make([]byte, 16)
	for i := range key {
		key[i] = k[i] ^ k[16+i]
	}
	return key, k[16:24], k[24:32]
}

func refName(attr string, key []byte) string {
	if len(key) == 32 {
		key, _, _ = refSplit(key)
	}
	block, _ := aes.NewCipher(key)
	data := dec64(attr)
	cipher.NewCBCDecrypter(block, make([]byte, 16)).CryptBlocks(data, data)
	var a struct{ N string }
	if json.Unmarshal(bytes.TrimRight(bytes.TrimPrefix(data, []byte("MEGA")), "\x00"), &a) != nil {
		return "?"
	}
	return a.N
}

func refPasswordKey(password string) []byte {
	key, _ := pbkdf2.Key(sha512.New, password, []byte("salt-salt-salt-1"), 100000, 32)
	return key
}

func refECB(key, data []byte) []byte {
	block, _ := aes.NewCipher(key)
	out := make([]byte, len(data))
	for i := 0; i < len(data); i += 16 {
		block.Encrypt(out[i:], data[i:])
	}
	return out
}

func mpi(n *big.Int) []byte {
	return append(binary.BigEndian.AppendUint16(nil, uint16(n.BitLen())), n.Bytes()...)
}

func enc64(b []byte) string { return base64.RawURLEncoding.EncodeToString(b) }

func dec64(s string) []byte {
	b, _ := base64.RawURLEncoding.DecodeString(s)
	return b
}

func token(n int) string {
	b := make([]byte, n)
	rand.Read(b)
	return enc64(b)
}
