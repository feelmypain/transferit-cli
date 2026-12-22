package main

import (
	"bytes"
	"cmp"
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"math/rand/v2"
	"net/http"
	"net/http/httptrace"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

func runDownload(ctx context.Context, args []string) error {
	flags := flag.NewFlagSet("download", flag.ContinueOnError)
	password := flags.String("password", "", "")
	out := flags.String("out", ".", "")
	args, err := parse(flags, args)
	if err != nil {
		return err
	}
	if len(args) != 1 {
		return errors.New("download takes exactly one transfer.it link")
	}
	plain, _ := url.PathUnescape(args[0]) // empty if a % in it means something else
	link := linkPattern.FindStringSubmatch(cmp.Or(plain, args[0]))
	if link == nil {
		return fmt.Errorf("not a transfer.it link: %q", args[0])
	}
	api, nodes, err := list(ctx, link[1], *password)
	if err != nil {
		return err
	}
	folders, files := plan(nodes)
	var info struct{ T, Z string }
	dir, err := filepath.Abs(*out)
	switch {
	case err != nil:
		return err
	case len(folders)+len(files) == 0:
		return errors.New("the transfer is empty")
	case len(folders) > 0 || len(files) > 1: // they get a folder of their own
		if err := api.do(ctx, map[string]any{"a": "xi", "xh": link[1]}, &info); err != nil {
			return err
		}
		title, err := decode64(info.T)
		if err != nil {
			title = []byte(info.T) // some other program stored it as it is
		}
		dir = filepath.Join(dir, safeName(cmp.Or(string(title), link[1]), maxName))
		if st, err := os.Lstat(dir); err == nil && !st.IsDir() { // a link could lead anywhere
			return fmt.Errorf("%s is in the way and is not a folder", dir)
		}
	}
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		return err
	}
	defer root.Close()
	d := &download{api: api, root: root}
	return d.run(ctx, folders, files, info.Z)
}

// node is a file or folder in a transfer.
type node struct {
	Handle string `json:"h"`
	Parent string `json:"p"`
	Kind   int    `json:"t"` // 0 is a file
	Attrs  string `json:"a"`
	Key    string `json:"k"`
	Size   int64  `json:"s"`

	path   string       // where it goes, with forward slashes
	at     int64        // where it begins in the zip file of the transfer
	server string       // who has the contents, as far as anybody has asked
	asked  time.Time    // when it had its turn to ask for them last
	before int          // files of the same server that have their turn earlier in this round
	macs   [][]byte     // of the parts that an earlier turn has left in the .part file
	wrong  time.Time    // when the file that is here was changed last, if it has other contents
	again  bool         // it has been downloaded a second time, because it was damaged
	shown  atomic.Int64 // bytes of it that the progress line counts
	err    error        // why it is not here yet
	done   bool         // it is here, or there is no hope for it
}

// list fetches the contents of a transfer. Only if that takes a password, it uses the one
// given or asks for it.
func list(ctx context.Context, xh, password string) (*client, []node, error) {
	query := "&x=" + xh
	for tried := false; ; tried = true {
		api := newClient(ctx, transferAPI, query, 4)
		var answer struct{ F []node }
		err := api.do(ctx, map[string]any{"a": "f", "c": 1, "r": 1}, &answer)
		switch {
		case codeOf(err) == codeNotFound:
			return nil, nil, errors.New("there is no such transfer: the link is wrong or expired, or the upload is not finished")
		case codeOf(err) != codePassword:
			return api, answer.F, err
		case tried:
			return nil, nil, errors.New("invalid transfer password")
		case strings.TrimSpace(password) == "":
			if password, err = prompt(ctx, "Password: ", true); err != nil {
				return nil, nil, fmt.Errorf("this transfer needs a password: %w", err)
			}
		}
		token, err := passwordToken(xh, password)
		if err != nil {
			return nil, nil, err
		}
		query += "&pw=" + token
	}
}

const maxPath = 1 << 12 // no real path is that long, but a hostile listing could go on

// plan gives every node a local path. It returns the folders, parents first, and the
// files. A file whose folder is missing from the listing goes to the top.
func plan(nodes []node) (folders, files []*node) {
	inside := map[string][]*node{} // folders, by the handle of their parent
	for i := range nodes {
		n := &nodes[i]
		n.path = cmp.Or(openName(n.Attrs, n.Key), n.Handle)
		if n.Kind == 0 {
			files = append(files, n)
		} else {
			inside[n.Parent] = append(inside[n.Parent], n)
		}
	}
	local := newNames()
	place := map[string]string{} // the path of each folder, by its handle
	var enter func(parent string)
	enter = func(parent string) {
		for _, n := range inside[parent] {
			if _, seen := place[n.Handle]; !seen && len(place[parent]) < maxPath {
				n.path = path.Join(place[parent], safeName(n.path, maxName))
				place[n.Handle] = n.path
				local.taken[local.key(n.path)] = true
				folders = append(folders, n)
				enter(n.Handle)
			}
		}
	}
	for _, n := range inside[""] { // the transfer itself
		enter(n.Handle)
	}
	for _, n := range files {
		wanted := path.Join(place[n.Parent], safeName(n.path, maxName-len(".part")))
		if n.path = local.claim(wanted); n.path != wanted {
			screen.say("Renaming %s to %s to avoid a local name collision", wanted, path.Base(n.path))
		}
	}
	return folders, files
}

type download struct {
	api     *client
	root    *os.Root                // nothing gets written outside, whatever the names say
	stop    context.CancelCauseFunc // for failures that the next file would meet too
	failed  atomic.Int64
	arrived atomic.Int64 // when something came last, or was found here, in Unix nanoseconds
	mute    sync.Map     // why the servers that have failed get no more requests in this round
}

// quiet returns for how long nothing has arrived.
func (d *download) quiet() time.Duration { return time.Since(time.Unix(0, d.arrived.Load())) }

// run downloads everything. A file that fails does not keep the others from arriving.
func (d *download) run(ctx context.Context, folders, files []*node, zip string) error {
	ctx, d.stop = context.WithCancelCause(ctx)
	defer d.stop(nil)
	total, items := int64(0), len(folders)+len(files)
	for _, n := range folders {
		if ctx.Err() == nil {
			d.report(ctx, n, d.root.MkdirAll(n.path, 0o755))
		}
	}
	for _, n := range files {
		total += n.Size
	}
	screen.begin(total)
	d.arrived.Store(time.Now().UnixNano())
	files = d.unzip(ctx, zip, files)
	share := func(i int) int {
		switch {
		case files[i].server == ".": // it probably takes no more than a question to the API
			return filesAtOnce / connections / 4
		case d.quiet() > patience/30: // big files that hang must not hold up the others, and too many requests help nobody
			return filesAtOnce / connections
		}
		return weight(files[i].Size)
	}
	// A file that has to wait lets the others go first. Whatever is left then gets another turn,
	// until nothing has arrived for some time.
	err := retry(ctx, patience, &gained, func() (bool, error) {
		began, before := time.Now(), gained.Load()
		err := each(ctx, len(files), filesAtOnce, share, func(ctx context.Context, i int) error {
			n := files[i]
			if why, mute := d.mute.Load(n.server); mute {
				n.err = why.(error)
			} else if min(time.Since(began), d.quiet()) > patience/3 { // it will be among the first in the next round
				n.err = cmp.Or(n.err, error(remoteError{errSilent, true}))
			} else if n.err = d.file(ctx, n, nil); !temporary(n.err) {
				n.done = true
				d.report(ctx, n, n.err)
			}
			return nil
		})
		files = slices.DeleteFunc(files, func(n *node) bool { return n.done })
		if err != nil || len(files) == 0 {
			return false, err
		}
		d.mute.Clear()
		queue(files)
		return gained.Load() > before, remoteError{files[0].err, true}
	})
	if err != nil && ctx.Err() != nil {
		return fmt.Errorf("%w; run the same command again to continue", err)
	}
	for _, n := range files {
		d.report(ctx, n, n.err)
	}
	if failed := d.failed.Load(); failed > 0 {
		return fmt.Errorf("%d of %d items failed; run the same command again to retry them", failed, items)
	}
	return nil
}

// queue puts files in order for the next round. Whoever had a turn longest ago comes first,
// and chance decides if nobody had one, because files that hang may be neighbours. But the
// servers take turns as well: one file is enough to find out that a server is dead.
func queue(files []*node) {
	rand.Shuffle(len(files), func(i, j int) { files[i], files[j] = files[j], files[i] })
	slices.SortStableFunc(files, func(a, b *node) int { return a.asked.Compare(b.asked) })
	count := map[string]int{}
	for _, n := range files {
		if n.before = count[n.server]; len(n.server) > 1 { // it is known
			count[n.server]++
		}
	}
	slices.SortStableFunc(files, func(a, b *node) int { return a.before - b.before })
}

func (d *download) report(ctx context.Context, n *node, err error) {
	if err != nil && ctx.Err() == nil {
		d.failed.Add(1)
		screen.warn("Failed: %s: %v", n.path, reason(err))
	}
}

var (
	errCorrupt = errors.New("the contents do not match the checksum")
	errSilent  = errors.New("the server does not answer")
)

// file downloads one file, unless data has its contents already. How far it got is the
// size of the .part file and nothing else, so an interrupted download can go on any time.
func (d *download) file(ctx context.Context, n *node, data []byte) error {
	packed, _ := decode64(n.Key)
	key, err := unpack(packed)
	if err != nil || n.Size < 0 || n.Size > 1<<43 {
		return errors.New("its entry in the listing is damaged")
	}
	c := &contents{download: d, node: n, data: data, key: key, packed: packed, cuts: split(n.Size)}
	c.macs = make([][]byte, len(c.cuts)-1)
	shown, note := filepath.Join(d.root.Name(), n.path), ""

	if f, err := d.openFile(n.path, os.O_RDONLY); err == nil {
		err = errCorrupt
		if st, statErr := f.Stat(); statErr == nil && st.Size() == n.Size && !st.ModTime().Equal(n.wrong) {
			n.wrong = st.ModTime() // if it is right, nobody will ask
			c.show(0)
			if err = c.complete(ctx, f); err != nil {
				clear(c.macs)
				c.show(0)
			}
		}
		f.Close()
		if err == nil {
			screen.say("Already complete: %s (%d bytes, verified)", shown, n.Size)
			return nil
		}
		note = ", replacing a file with other contents"
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}

	f, err := d.openFile(n.path+".part", os.O_RDWR|os.O_CREATE)
	if err != nil {
		return err
	}
	defer f.Close()
	taken := inUse(f)
	if now, err := d.root.Lstat(n.path + ".part"); taken || err != nil || now.Size() != size(f) {
		return errors.New("another run is downloading it") // or has just finished, and a third one has begun
	}
	if n.macs != nil && n.shown.Load() == size(f) {
		c.macs = n.macs
	} else { // it is new here, or someone has changed it since
		c.show(0)
	}
	if err = c.fetch(ctx, f); errors.Is(err, errCorrupt) && !n.again { // maybe an earlier run left bad data
		n.again = data == nil
		if err = f.Truncate(0); err == nil {
			err = c.fetch(ctx, f)
		}
	}
	if err != nil {
		if size(f) == 0 {
			d.root.Remove(n.path + ".part") // while nobody else can use it
		}
		n.macs = c.macs
		return err
	}
	// The file is locked until it is closed, so it gets its final name first. Some network
	// drives tell only then that they could not write something.
	if err = cmp.Or(d.root.Rename(n.path+".part", n.path), f.Close()); err == nil {
		screen.say("Downloaded: %s (%d bytes%s)", shown, n.Size, note)
	}
	return err
}

// size returns the length of f, or -1 if the drive is gone.
func size(f *os.File) int64 {
	if end, err := f.Seek(0, io.SeekEnd); err == nil {
		return end
	}
	return -1
}

// inUse locks a file and reports whether another run of this program was faster.
var inUse = func(*os.File) bool { return false }

// openFile opens a file but nothing else: a link or a device could lead anywhere.
func (d *download) openFile(name string, mode int) (*os.File, error) {
	if st, err := d.root.Lstat(name); err == nil && !st.Mode().IsRegular() {
		return nil, fmt.Errorf("%s is in the way and is not a regular file", path.Base(name))
	}
	return d.root.OpenFile(name, mode, 0o644)
}

// contents is what one file should contain and how to get it.
type contents struct {
	*download
	*node
	data   []byte // if it is here already, else nil
	key    fileKey
	packed []byte   // the node key, which includes the checksum
	cuts   []int64  // part i lies between cuts[i] and cuts[i+1]
	macs   [][]byte // of the parts that are known to be on disk
}

// show makes the progress line count so many bytes of this file.
func (c *contents) show(n int64) { screen.add(n-c.shown.Swap(n), 0) }

// count adds n bytes to that, which are new here.
func (c *contents) count(n int64) {
	c.shown.Add(n)
	gained.Add(n)
	screen.add(n, 0)
}

// fetch completes f. It goes on as long as every try brings something.
func (c *contents) fetch(ctx context.Context, f *os.File) error {
	return c.retry(ctx, patience/300, func() (bool, error) {
		before := size(f)
		err := c.complete(ctx, f)
		if temporary(err) && c.server == "." { // the API has no link right now, and to insist would only keep it busy
			err = remoteError{err, false}
		}
		return size(f) > before, err
	})
}

// retry is the function of that name for contents. If it gives up, nobody else asks the same
// server in this round.
func (c *contents) retry(ctx context.Context, limit time.Duration, op func() (progress bool, err error)) error {
	err := retry(ctx, limit, new(atomic.Int64), op)
	if temporary(err) {
		c.mute.LoadOrStore(c.server, err)
	}
	return err
}

// complete downloads what f lacks and checks all of it. The contents are written from
// front to back, so the size of f says how much is there.
func (c *contents) complete(ctx context.Context, f *os.File) error {
	st, err := f.Stat()
	if err != nil {
		return err
	}
	had, whole := st.Size(), 0
	if had > c.Size {
		return errCorrupt
	}
	for whole < len(c.macs) && c.cuts[whole+1] <= had {
		whole++
	}
	err = each(ctx, whole, runtime.NumCPU(), one, func(_ context.Context, i int) error {
		if c.macs[i] != nil {
			return nil
		}
		part := make([]byte, c.cuts[i+1]-c.cuts[i])
		if _, err := f.ReadAt(part, c.cuts[i]); err != nil {
			return err
		}
		c.macs[i] = c.key.macs(part, c.cuts[i])
		c.arrived.Store(time.Now().UnixNano())
		c.count(int64(len(part)))
		return nil
	})
	if err == nil && whole < len(c.macs) {
		c.show(had)
		err = c.receive(ctx, f, whole, had)
	}
	// Old versions of this program gave empty files a wrong checksum.
	if err == nil && c.Size > 0 && !bytes.Equal(c.key.pack(bytes.Join(c.macs, nil)), c.packed) {
		err = errCorrupt
	}
	return err
}

// receive downloads part i of f, of which some may be there, and all after it. They come
// as one stream: several at once are slower, or no faster, unless the line is very long.
func (c *contents) receive(ctx context.Context, f *os.File, i int, had int64) error {
	body, stop, err := c.open(ctx, had, c.Size)
	if err != nil {
		return err
	}
	defer stop(nil)
	body = io.TeeReader(body, counter(c.count))
	buf := make([]byte, min(c.Size, partSize))
	for ; i < len(c.macs); i++ {
		part := buf[:c.cuts[i+1]-c.cuts[i]]
		old := max(had-c.cuts[i], 0)
		if _, err := f.ReadAt(part[:old], c.cuts[i]); err != nil {
			return err
		}
		n, failed := io.ReadFull(body, part[old:])
		if _, err := f.WriteAt(part[old:][:n], c.cuts[i]+old); err != nil {
			if c.cuts[i]+old == 0 { // a full disk is full for every file, but one may just be too big
				c.stop(err)
			}
			return err
		}
		if failed != nil { // the next try needs less
			return remote(failed)
		}
		c.macs[i] = c.key.macs(part, c.cuts[i])
	}
	return nil
}

type link struct {
	G string // the URL
	S int64  // the size of the file
}

func (c *contents) link(ctx context.Context) (l link, err error) {
	err = c.api.once(ctx, map[string]any{"a": "g", "n": c.Handle, "pt": 1, "g": 1, "ssl": 1}, &l)
	c.server = path.Dir(l.G) // "." if there is none
	if refused(err) && temporary(err) && c.quiet() > patience {
		c.stop(err) // someone has waited in vain, and without the API there is nothing to be had
	}
	if err == nil && l.G == "" {
		err = errors.New("the server gave no download link")
	}
	return l, err
}

// open asks for the contents between two offsets. If the server refuses, the link may be
// worn out. If the answer makes no sense, someone in between may not know ranges: then a
// file is read from the beginning, but the zip file, which has no key, is not worth that.
// The caller has to call stop at last, which closes the connection.
func (c *contents) open(ctx context.Context, from, to int64) (io.Reader, context.CancelCauseFunc, error) {
	if c.data != nil {
		return bytes.NewReader(c.data[from:to]), func(error) {}, nil
	}
	wanted := []string{"Range", fmt.Sprintf("bytes=%d-%d", from, to-1)}
	for tries := 3; ; tries-- {
		link, err := c.link(ctx)
		if why, mute := c.mute.Load(c.server); mute && err == nil {
			return nil, nil, remoteError{why.(error), false}
		}
		if err != nil {
			c.asked = time.Now()
			return nil, nil, err
		}
		if tries == 1 {
			wanted = nil
		}
		resp, stop, err := c.ask(ctx, link.G, wanted)
		page := err == nil && strings.HasPrefix(resp.Header.Get("Content-Type"), "text/html") // to sign in to a network, maybe
		switch {
		case refused(err) && tries > 1:
			continue
		case err != nil:
			if codeOf(err) == codeQuota {
				c.stop(err)
			}
			return nil, nil, err
		case resp.StatusCode == 206 && strings.HasPrefix(resp.Header.Get("Content-Range"), fmt.Sprintf("bytes %d-", from)):
			return c.arriving(resp.Body), stop, nil
		case resp.StatusCode == 200 && c.Key != "" && (resp.ContentLength == c.Size || resp.ContentLength < 0 && !page):
			body := c.arriving(resp.Body)
			if _, err = io.CopyN(io.Discard, body, from); err == nil {
				return body, stop, nil
			}
			err = remote(err)
		default:
			err = remoteError{errors.New("got something else instead of the file"), c.Key != ""}
		}
		stop(nil)
		if tries == 1 {
			return nil, nil, err
		}
	}
}

// ask sends a request and watches it until someone calls stop. It does that itself if the
// server takes too long to answer. While the request waits for a connection, and once the
// answer has begun, the line may just be slow, so then only silence on all connections counts.
// The longer that is, the more time there is, up to stallTimeout.
func (c *contents) ask(ctx context.Context, url string, header []string) (*http.Response, context.CancelCauseFunc, error) {
	ctx, stop := context.WithCancelCause(ctx)
	// A connection that fails says why, so that gets a little more time than it takes.
	limit := min(max(connectTimeout+time.Second, c.quiet()/2), stallTimeout)
	var asked atomic.Int64 // when the server got the request that it has not answered yet, or 0
	background.Go(func() {
		for left := limit; left > 0; left = limit - time.Since(time.Unix(0, cmp.Or(asked.Load(), c.arrived.Load()))) {
			select {
			case <-time.After(left):
			case <-ctx.Done():
				return
			}
		}
		httpClient.CloseIdleConnections() // after a change of network they are just as dead
		stop(errSilent)
	})
	trace := &httptrace.ClientTrace{GotConn: func(httptrace.GotConnInfo) { asked.Store(time.Now().UnixNano()) }}
	resp, err := request(httptrace.WithClientTrace(ctx, trace), "GET", url, nil, header...)
	if began := asked.Swap(0); !errors.Is(err, errSilent) || began > 0 && time.Since(time.Unix(0, began)) >= limit {
		c.asked = time.Now() // else it is still its turn, even if it got a connection at last
	}
	if err != nil {
		stop(nil)
	}
	return resp, stop, err
}

// arriving takes note of all that someone reads from body.
func (d *download) arriving(body io.Reader) io.Reader {
	return io.TeeReader(body, counter(func(n int64) {
		d.arrived.Store(time.Now().UnixNano())
		screen.add(0, n)
	}))
}

// counter is told how many bytes pass through an io.TeeReader.
type counter func(n int64)

func (c counter) Write(p []byte) (int, error) { c(int64(len(p))); return len(p), nil }
