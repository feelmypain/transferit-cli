package main

import (
	"bytes"
	"cmp"
	"context"
	"errors"
	"flag"
	"fmt"
	"io/fs"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unicode"
)

func runUpload(ctx context.Context, args []string) error {
	o, err := uploadOptions(args)
	if err != nil {
		return err
	}
	top := &item{ready: make(chan struct{})}
	items, err := collect(ctx, o.paths, top)
	if err != nil {
		return err
	}
	if o.title == "" && len(o.paths) == 1 {
		o.title = strings.ToValidUTF8(items[0].rel[:min(len(items[0].rel), maxShort)], "")
	}
	if o.title == "" {
		o.title = "Transfer.it " + time.Now().UTC().Format(time.DateTime)
	}
	t, err := o.begin(ctx, top)
	if err != nil {
		return err
	}
	if err = o.apply(ctx, t); err == nil {
		err = t.fill(ctx, items)
	}
	var queued, problems []string
	if err == nil {
		queued, problems = t.mail(ctx, o.to, o.at)
		err = context.Cause(ctx)
	}
	if err != nil {
		if left := t.finish("xd", 10*time.Second); left != nil {
			screen.warn("The unfinished transfer could not be deleted: %v", left)
		}
		return err
	}
	link := "https://transfer.it/t/" + t.xh
	if err := t.finish("xc", 2*patience); err != nil {
		problems = append(problems, fmt.Sprintf("%s may not work yet: %v", link, err))
	} else {
		if err := screen.say("Link: %s", link); err != nil { // the disk may be full
			problems = append(problems, fmt.Sprintf("its link %s could not be printed: %v", link, err))
		}
		if len(queued) > 0 {
			screen.say("Recipients queued: %s", strings.Join(queued, ", "))
		}
	}
	if len(problems) > 0 {
		return errors.New("the upload has finished, but " + strings.Join(problems, "; "))
	}
	return nil
}

// The server takes no more bytes than these. It calls a longer title invalid, and says for
// ever that it is busy if anything else is longer.
const (
	maxShort   = 254 // in a title or an address
	maxMessage = 16 << 10
)

// options is what the user wants from an upload.
type options struct {
	paths                          []string
	title, message, from, password string
	expire                         int      // days, or 0 to leave it to the server
	to                             []string // who gets the link by mail
	at                             int64    // when, in Unix seconds, or 0 for at once
	account                        bool     // instead of a guest session
	who                            login
	workers                        int // parts of a file to send at once
}

func uploadOptions(args []string) (o options, err error) {
	flags := flag.NewFlagSet("upload", flag.ContinueOnError)
	flags.StringVar(&o.title, "title", "", "")
	flags.StringVar(&o.message, "message", "", "")
	flags.StringVar(&o.from, "from", "", "")
	flags.Func("password", "", func(text string) error {
		if o.password = strings.TrimSpace(text); o.password == "" {
			return errors.New("it is empty") // an unset variable in a script must not open a link to all
		}
		return nil
	})
	flags.IntVar(&o.expire, "expire", 90, "")
	flags.Func("to", "", o.mailTo)
	flags.Func("send-at", "", o.sendAt)
	flags.BoolVar(&o.account, "account", false, "")
	flags.StringVar(&o.who.email, "account-email", "", "")
	flags.StringVar(&o.who.password, "account-password", "", "")
	flags.StringVar(&o.who.mfa, "account-mfa", "", "")
	flags.BoolVar(&o.who.keep, "save-account-password", false, "")
	flags.IntVar(&o.workers, "upload-workers", 4, "")
	if o.paths, err = parse(flags, args); err != nil {
		return o, err
	}
	o.title, o.message, o.from = strings.TrimSpace(o.title), strings.TrimSpace(o.message), strings.TrimSpace(o.from)
	flags.Visit(func(f *flag.Flag) {
		o.account = o.account || strings.Contains(f.Name, "account-") // even if it is empty
	})
	longest := 90 // days that the link of a guest lives
	if o.account {
		longest = 3650 // only the server knows
	}
	switch {
	case len(o.paths) == 0:
		err = errors.New("upload requires at least one file")
	case max(len(o.title), len(o.from)) > maxShort || len(o.message) > maxMessage:
		err = fmt.Errorf("--title and --from can have %d bytes at most, --message %d", maxShort, maxMessage)
	case !slices.Contains([]int{0, 7, 30, 90}, o.expire):
		err = errors.New("--expire must be one of 0, 7, 30, or 90")
	case o.workers < 1 || o.workers > connections:
		err = fmt.Errorf("--upload-workers must be between 1 and %d", connections)
	case o.at != 0 && len(o.to) == 0:
		err = errors.New("--send-at requires at least one --to recipient")
	case o.at > time.Now().AddDate(0, 0, cmp.Or(o.expire, longest)).Unix():
		err = fmt.Errorf("--send-at is %s, when the link will have expired", time.Unix(o.at, 0).Format(time.DateOnly))
	}
	return o, err
}

// begin creates the transfer. If the server no longer knows the saved session of an
// account, it logs in again.
func (o *options) begin(ctx context.Context, top *item) (*transfer, error) {
	for fresh := false; ; fresh = true {
		var sid string
		var err error
		if o.account {
			sid, err = o.who.session(ctx, fresh)
		} else {
			sid, err = guestSession(ctx)
		}
		if err != nil {
			return nil, err
		}
		t := &transfer{api: newClient(ctx, transferAPI, "&sid="+url.QueryEscape(sid), 1), workers: o.workers, top: top}
		if err = t.create(ctx, o.title); codeOf(err) != codeBadSession || !o.account || fresh {
			return t, err
		}
		screen.say("Saved account session was rejected; refreshing MEGA login...")
	}
}

// apply sends the settings of a transfer. The server would take them after the files, too,
// but if it refuses one, that should not cost an upload.
func (o *options) apply(ctx context.Context, t *transfer) (err error) {
	command := map[string]any{"a": "xm", "xh": t.xh, "t": encode64([]byte(o.title))}
	if o.message != "" {
		command["m"] = encode64([]byte(o.message))
	}
	if o.from != "" {
		command["se"] = o.from
	}
	if o.expire > 0 {
		command["e"] = o.expire * 86400
	}
	if o.password != "" {
		if command["pw"], err = passwordToken(t.xh, o.password); err != nil {
			return err
		}
	}
	return t.api.do(ctx, command, nil)
}

var addressPattern = regexp.MustCompile(`^[^@]+@[^@]+$`)

// mailTo reads the value of --to, a list of e-mail addresses. The server checks them too,
// but only when everything is uploaded.
func (o *options) mailTo(list string) error {
	addresses := strings.FieldsFunc(list, func(r rune) bool { return r == ',' || r == ';' || unicode.IsSpace(r) })
	for _, address := range addresses {
		if !addressPattern.MatchString(address) || len(address) > maxShort {
			return fmt.Errorf("%q is not an e-mail address", address)
		}
		if !slices.Contains(o.to, address) {
			o.to = append(o.to, address)
		}
	}
	if len(addresses) == 0 {
		return errors.New("there is no address in it")
	}
	return nil
}

// sendAt reads the value of --send-at.
func (o *options) sendAt(text string) (err error) {
	text = strings.TrimSpace(text)
	if o.at, err = strconv.ParseInt(text, 10, 64); err != nil {
		when, err := time.Parse(time.RFC3339, text)
		if err != nil {
			return errors.New("it must be Unix seconds or RFC3339, such as 2030-01-31T09:00:00Z")
		}
		o.at = when.Unix()
	}
	if o.at <= time.Now().Unix() {
		return errors.New("it must be in the future")
	}
	return nil
}

// item is a file or folder to upload.
type item struct {
	source, rel string // its path here, and in the transfer
	parent      *item
	dir         bool
	size        int64
	node        string        // its handle, once it is there
	ready       chan struct{} // closes then
}

// collect lists what to upload, every folder before its contents.
func collect(ctx context.Context, paths []string, top *item) (items []*item, err error) {
	seen := map[string]*item{".": top}
	for _, p := range paths {
		if p == "" {
			return nil, errors.New("one of the paths to upload is empty")
		}
		source, err := exactPath(p)
		if err != nil {
			return nil, err
		}
		if filepath.Dir(source) == source {
			return nil, fmt.Errorf("cannot upload a whole file system: %s", p)
		}
		err = filepath.WalkDir(source, func(name string, d fs.DirEntry, err error) error {
			var info fs.FileInfo
			if err == nil {
				info, err = d.Info()
			}
			shown := filepath.Join(p, name[len(source):])
			rel, _ := filepath.Rel(filepath.Dir(source), name)
			rel = filepath.ToSlash(rel)
			switch {
			case ctx.Err() != nil:
				return context.Cause(ctx)
			case errors.Is(err, fs.ErrNotExist) && name != source: // deleted since its folder was read
				return nil
			case err != nil:
				return fmt.Errorf("%s: %w", shown, reason(err))
			case seen[rel] != nil:
				return fmt.Errorf("duplicate upload path %q", rel)
			case !d.IsDir() && !info.Mode().IsRegular():
				return fmt.Errorf("special file is not supported: %s", shown)
			}
			it := &item{source: name, rel: rel, parent: seen[path.Dir(rel)], dir: d.IsDir(), ready: make(chan struct{})}
			if !it.dir {
				it.size = info.Size()
			}
			seen[rel] = it
			items = append(items, it)
			return nil
		})
		if err != nil {
			return nil, err
		}
	}
	return items, nil
}

// exactPath returns the absolute form of p. Windows drops a dot or space at the end of a
// name, so that "name." would lead to "name", unless the path begins with a certain prefix.
func exactPath(p string) (string, error) {
	p = filepath.Clean(p)
	if !filepath.IsAbs(p) {
		dir, err := filepath.Abs(filepath.Dir(p))
		if err != nil {
			return "", err
		}
		p = filepath.Join(dir, filepath.Base(p))
	}
	if len(filepath.VolumeName(p)) == 2 {
		return `\\?\` + p, nil
	}
	if share, ok := strings.CutPrefix(p, `\\`); ok && share[0] != '?' && share[0] != '.' {
		return `\\?\UNC\` + share, nil
	}
	return p, nil
}

// transfer is an upload on its way. Nobody can open its link until it is closed, so
// until then it can be thrown away.
type transfer struct {
	api     *client
	workers int // parts of a file to send at once
	top     *item
	xh      string
	left    atomic.Int64 // files left out
	busy    atomic.Int64 // bytes under way to the storage servers
	window  atomic.Int64 // how many there should be at most, see deliver
	servers sync.Map     // of *storage
}

// storage is what an upload knows about one of the storage servers.
type storage struct {
	taken  atomic.Int64 // bytes
	failed atomic.Int64 // requests in a row
}

// storage returns what is known about the server of an upload URL.
func (t *transfer) storage(url string) *storage {
	s, _ := t.servers.LoadOrStore(path.Dir(url), new(storage))
	return s.(*storage)
}

func (t *transfer) create(ctx context.Context, title string) error {
	key := randomBytes(16)
	attributes := map[string]any{"t": time.Now().Unix(), "n": title}
	var answer []string
	err := t.api.do(ctx, map[string]any{"a": "xn", "at": sealAttributes(attributes, key), "k": encode64(key)}, &answer)
	if err == nil && len(answer) != 2 {
		err = errors.New("the server did not say where it put the transfer")
	}
	if err == nil {
		t.xh, t.top.node = answer[0], answer[1]
		close(t.top.ready)
	}
	return err
}

// finish closes the transfer or deletes it. It takes neither the context of the upload,
// because Ctrl-C must not stop this step, nor its client, which may be stuck.
func (t *transfer) finish(command string, limit time.Duration) error {
	ctx, stop := context.WithTimeout(context.Background(), limit)
	defer stop()
	return newClient(ctx, t.api.host, t.api.query, 1).do(ctx, map[string]any{"a": command, "xh": t.xh}, nil)
}

// mail has the link mailed to some addresses, once the transfer is closed. If that does
// not work, it is no reason to throw the upload away.
func (t *transfer) mail(ctx context.Context, to []string, at int64) (queued, problems []string) {
	if left := t.left.Load(); left > 0 {
		text := fmt.Sprintf("%d file(s) were left out", left)
		if to != nil { // a mail cannot be taken back
			text, to = text+", so nobody was mailed", nil
		}
		problems = append(problems, text)
	}
	var err error
	began := time.Now()
	for _, address := range to {
		if at != 0 && at <= time.Now().Unix() {
			screen.say("The time given with --send-at has passed, so the mails go out now.")
			at = 0
		}
		send := t.api.do
		if temporary(err) {
			send = t.api.once // the address before has waited long enough for all
		}
		if err == nil || codeOf(err) < 0 && (!temporary(err) || time.Since(began) < 2*patience) { // else it would only happen again
			err = send(ctx, map[string]any{"a": "xr", "xh": t.xh, "e": address, "s": at}, nil)
		}
		if err == nil {
			queued = append(queued, address)
		} else {
			problems = append(problems, fmt.Sprintf("%s gets no mail: %v", address, err))
		}
	}
	return queued, problems
}

// fill uploads all items. A file that cannot be read is left out, because a log in use
// must not cost the user everything else.
func (t *transfer) fill(ctx context.Context, items []*item) error {
	total, files := int64(0), int64(0)
	for _, it := range items {
		total += it.size
		if !it.dir {
			files++
		}
	}
	screen.begin(total)
	room := filesAtOnce
	if t.workers == 1 {
		room = 1 // strictly one after another
	}
	err := each(ctx, len(items), room, func(i int) int { return weight(items[i].size) }, func(ctx context.Context, i int) error {
		it := items[i]
		err := t.put(ctx, it)
		if err == nil {
			return nil
		}
		err = fmt.Errorf("%s: %w", it.rel, reason(err))
		if r := (remoteError{}); errors.As(err, &r) || ctx.Err() != nil {
			return err
		}
		t.left.Add(1)
		screen.warn("Left out: %v", err)
		return nil
	})
	if err == nil && files > 0 && t.left.Load() == files {
		err = errors.New("no file could be uploaded")
	}
	return err
}

// put uploads one file or folder and adds it to its folder.
func (t *transfer) put(ctx context.Context, it *item) error {
	kind, handle, key := 1, "xxxxxxxx", randomBytes(16)
	if !it.dir {
		var err error
		if handle, key, err = t.send(ctx, it); err != nil {
			return err
		}
		kind = 0
	}
	select {
	case <-it.parent.ready:
	case <-ctx.Done():
		return context.Cause(ctx)
	}
	node := map[string]any{"t": kind, "h": handle, "k": encode64(key),
		"a": sealAttributes(map[string]any{"n": path.Base(it.rel)}, key)}
	var answer struct{ F []struct{ H string } }
	err := t.api.do(ctx, map[string]any{"a": "xp", "v": 3, "t": it.parent.node, "n": []any{node}}, &answer)
	if err == nil && (len(answer.F) != 1 || answer.F[0].H == "") {
		err = remoteError{errors.New("the server did not accept it"), false}
	}
	if err != nil {
		return err
	}
	it.node = answer.F[0].H
	close(it.ready)
	if !it.dir {
		screen.say("Uploaded: %s (%d bytes, node %s)", it.rel, it.size, it.node)
	}
	return nil
}

// target asks where to upload a file of that size. If it is told a server that fails time and
// again, it asks some more and takes the best one.
func (t *transfer) target(ctx context.Context, size int64) (best string, err error) {
	for tries := 30; tries > 0 && (best == "" || t.storage(best).failed.Load() > 3); tries-- {
		var answer struct{ P string }
		err = t.api.do(ctx, map[string]any{"a": "u", "s": size, "ssl": 2}, &answer)
		if err == nil && answer.P == "" {
			err = remoteError{errors.New("the server did not say where to upload"), false}
		}
		if err != nil {
			return "", err
		}
		if best == "" || t.storage(answer.P).failed.Load() < t.storage(best).failed.Load() {
			best = answer.P
		}
	}
	return best, nil
}

// deliver sends data to a storage server once it is its turn. Only as much should be under way
// at once as the line carries in 5 seconds, as far as past requests can tell. With more on a
// slow line, each would take so long that it counts as lost, and a line that breaks now and
// then would let none of them through. While others get something through, it is worth waiting.
func (t *transfer) deliver(ctx context.Context, server *storage, url string, data []byte) ([]byte, error) {
	n, began, before := int64(len(data)), time.Now(), gained.Load()
	for ; ; time.Sleep(20 * time.Millisecond) {
		busy := t.busy.Load()
		if (busy == 0 || busy+n <= t.window.Load()+64<<10) && t.busy.CompareAndSwap(busy, busy+n) {
			break
		}
		if now := gained.Load(); now > before {
			began, before = time.Now(), now
		} else if time.Since(began) > patience {
			return nil, remoteError{errSilent, true}
		}
	}
	defer t.busy.Add(-n)
	began = time.Now()
	reply, err := post(ctx, url, data)
	if temporary(err) {
		server.failed.Add(1)
	} else {
		server.failed.Store(0)
	}
	took := time.Since(began)
	carried := n * 5000 / (1 + took.Milliseconds())
	if took > 20*time.Second || err == nil && carried > t.window.Load() {
		t.window.Store(carried)
	}
	return reply, err
}

var errChanged = errors.New("the file changed while it was being uploaded")

// send uploads the contents of a file and returns what is needed to publish it. When
// the server refuses the upload or the file changes, it starts over with a new URL.
func (t *transfer) send(ctx context.Context, it *item) (handle string, key []byte, err error) {
	f, err := os.Open(it.source)
	if err != nil {
		return "", nil, err
	}
	defer f.Close()
	for tries := 3; ; tries-- {
		st, err := f.Stat()
		if err == nil && !st.Mode().IsRegular() {
			err = errors.New("it is not a file any more")
		}
		if err != nil {
			return "", nil, err
		}
		screen.resize(st.Size() - it.size) // it may have changed since it was counted
		it.size = st.Size()
		url, err := t.target(ctx, it.size)
		if temporary(err) { // that has been tried long enough
			return "", nil, err
		}
		if err == nil {
			handle, key, err = t.store(ctx, f, st, url)
		}
		if tries == 1 || !refused(err) && !errors.Is(err, errChanged) {
			return handle, key, err
		}
	}
}

// store sends the parts of f to a storage server. They may arrive in any order, and
// the answer to the last one is a handle for the file.
func (t *transfer) store(ctx context.Context, f *os.File, st os.FileInfo, url string) (handle string, packed []byte, err error) {
	var counted atomic.Int64
	defer func() {
		if err != nil {
			screen.add(-counted.Load(), 0)
		}
	}()
	key, cuts := newFileKey(randomBytes(16), randomBytes(8)), split(st.Size())
	macs, server := make([][]byte, len(cuts)-1), t.storage(url)
	var answer atomic.Value
	send := func(ctx context.Context, i int) error {
		off := cuts[i]
		buf := make([]byte, cuts[i+1]-off)
		_, err := f.ReadAt(buf, off)
		if now, statErr := f.Stat(); statErr == nil && (now.Size() != st.Size() || !now.ModTime().Equal(st.ModTime())) {
			return errChanged
		}
		if err != nil {
			return err
		}
		macs[i] = key.macs(buf, off)
		key.crypt(buf, off)
		err = retry(ctx, patience, &server.taken, func() (bool, error) {
			reply, err := t.deliver(ctx, server, url+"/"+strconv.FormatInt(off, 10), buf)
			if _, bad := decode64(string(reply)); err == nil && bad != nil {
				err = remoteError{errors.New("unexpected reply from the upload server"), true}
			}
			if err == nil && len(reply) > 0 {
				answer.Store(string(reply))
			}
			return false, err
		})
		if err == nil {
			server.taken.Add(int64(len(buf)))
			gained.Add(int64(len(buf)))
			counted.Add(int64(len(buf)))
			screen.add(int64(len(buf)), int64(len(buf)))
		}
		return err
	}
	if err = each(ctx, len(macs), t.workers, one, send); err != nil {
		return "", nil, err
	}
	handle, ok := answer.Load().(string)
	if !ok {
		return "", nil, remoteError{errors.New("the upload server did not return a completion handle"), false}
	}
	return handle, key.pack(bytes.Join(macs, nil)), nil
}
