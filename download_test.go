package main

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"maps"
	"net"
	"net/http"
	"net/http/httptrace"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"
)

// get downloads a transfer to dir and returns the error and everything printed.
func get(t *testing.T, xh, dir string, more ...string) (string, error) {
	t.Helper()
	out, errs, err := cli(t.Context(), "", append([]string{"https://transfer.it/t/" + xh, "--out", dir}, more...)...)
	if err == nil {
		allCounted(t)
	}
	return out + errs, err
}

// A download goes on with whatever an earlier run left, and asks for no more than is missing.
func TestResume(t *testing.T) {
	data := sample(7654321)
	bad := "?" + data[1:]
	for name, c := range map[string]struct {
		part string
		most int // bytes to fetch
	}{
		"nothing": {"", len(data)}, "one byte": {data[:1], len(data) - 1}, "one part": {data[:2<<20-1<<17], len(data) - 1900000},
		"half a part": {data[:3000000], len(data) - 3000000}, "all but one": {data[:len(data)-1], 1}, "everything": {data, 0},
		"damaged": {bad[:3000000], 2*len(data) - 3000000}, "damaged whole": {bad, len(data)}, "too long": {data + "!", len(data)},
	} {
		s := start(t)
		xh := s.add("T", "", map[string]string{"f.bin": data})
		dir := write(t, t.TempDir(), map[string]string{"f.bin.part": c.part})
		if text, err := get(t, xh, dir); err != nil {
			t.Errorf("%s: %v\n%s", name, err, text)
		}
		same(t, read(t, dir), map[string]string{"f.bin": data})
		if s.sent > c.most || screen.moved != int64(s.sent) {
			t.Errorf("%s: fetched %d bytes, not %d, and counted %d", name, s.sent, c.most, screen.moved)
		}
	}
}

// Files that are already there are kept if they are right and replaced if not.
func TestExisting(t *testing.T) {
	s := start(t)
	want := map[string]string{"good": sample(300000), "changed": sample(300001), "short": "abc", "empty": "", "both": sample(5000000), "part": sample(300002)}
	xh := s.add("T", "", want)
	dir := write(t, t.TempDir(), map[string]string{"T/good": want["good"], "T/changed": sample(300001)[:300000] + "?", "T/short": "", "T/own": "mine",
		"T/both": strings.Repeat("?", 5000000), "T/both.part": want["both"][:4000000], // the partial download still counts
		"T/part": strings.Repeat("?", 300002), "T/part.part": want["part"]})
	text, err := get(t, xh, dir)
	if err != nil || strings.Count(text, "Already complete") != 1 || strings.Count(text, "replacing") != 4 || s.sent > 1500000 {
		t.Error(err, text, s.sent)
	}
	want["own"] = "mine"
	same(t, read(t, filepath.Join(dir, "T")), want)
}

// One item that cannot be had does not keep the others from arriving, and the run fails.
func TestPartialFailure(t *testing.T) {
	s := start(t)
	want := map[string]string{"a.bin": sample(3000000), "b.txt": "b", "sub/c.txt": "c"}
	files := maps.Clone(want)
	for _, name := range []string{"corrupt", "gone", "badkey", "blocked", "badfolder/x", "huge"} {
		files[name] = "12345"
	}
	xh := s.add("T", "", files)
	for _, n := range s.transfers[xh].nodes {
		switch n.name {
		case "corrupt":
			n.data = []byte("54321")
		case "gone":
			s.fault = func(_ string, _ int, what string) *fault {
				if strings.HasPrefix(what, "g") {
					n.H = "moved" // after it was listed
				}
				return nil
			}
		case "badkey":
			n.K = "AAAA"
		case "huge":
			n.S = 1 << 60
		}
	}
	dir := write(t, t.TempDir(), map[string]string{"T/blocked/x": "a folder in the way", "T/badfolder": "a file in the way"})
	before := read(t, dir)
	text, err := get(t, xh, dir)
	if err == nil || !strings.Contains(err.Error(), "7 of 11") {
		t.Errorf("%v\n%s", err, text)
	}
	got := read(t, filepath.Join(dir, "T"))
	for _, name := range []string{"corrupt.part", "gone.part", "badkey.part"} {
		delete(got, name)
	}
	for name, data := range before {
		if name = strings.TrimPrefix(name, "T/"); name != "" {
			want[name] = data
		}
	}
	want["sub/"] = ""
	same(t, got, want)
}

func TestPassword(t *testing.T) {
	s := start(t)
	xh := s.add("T", "secret", map[string]string{"f": "data"})
	link := "https://transfer.it/t/" + xh
	for _, c := range []struct {
		input, flag string
		works       bool
	}{{"", "secret", true}, {"", " secret ", true}, {"secret\n", "", true}, {"secret\n", " ", true}, {"", "wrong", false}, {"wrong\n", "", false}, {"", "", false}} {
		dir := t.TempDir()
		_, errs, err := cli(t.Context(), c.input, link, "--out", dir, "--password", c.flag)
		if (err == nil) != c.works || (strings.TrimSpace(c.flag) == "") != strings.Contains(errs, "Password: ") {
			t.Errorf("%+v: %v, %q", c, err, errs)
		}
		if c.works {
			same(t, read(t, dir), map[string]string{"f": "data"})
		}
	}
	if text, err := get(t, s.add("T", "", map[string]string{"f": "data"}), t.TempDir(), "--password", "needless"); err != nil {
		t.Error(err, text)
	}
	if _, err := get(t, "unknown", t.TempDir()); err == nil || !strings.Contains(err.Error(), "no such transfer") {
		t.Error(err)
	}
	if _, err := get(t, s.add("T", "", nil), t.TempDir()); err == nil || !strings.Contains(err.Error(), "empty") {
		t.Error(err)
	}
}

// The folder is named after the title, which other programs may have stored without base64.
func TestTitle(t *testing.T) {
	s := start(t)
	xh := s.add("T", "", map[string]string{"a": "1", "b": "2"})
	for title, want := range map[string]string{"TXkgdGl0bGU": "My title", "TXkgdGl0bGU=": "My title", "Photos of 2026!": "Photos of 2026!", "": xh} {
		s.fault = func(_ string, _ int, what string) *fault {
			if what == "xi" {
				return &fault{edit: func([]byte) []byte { return []byte(`[{"t":"` + title + `"}]`) }}
			}
			return nil
		}
		dir := t.TempDir()
		if text, err := get(t, xh, dir); err != nil {
			t.Error(err, text)
		}
		same(t, read(t, dir), map[string]string{want + "/": "", want + "/a": "1", want + "/b": "2"})
	}
}

// Some proxies strip the Range header or send pages of their own.
func TestProxies(t *testing.T) {
	for name, meddle := range map[string]func(n int, w http.ResponseWriter, r *http.Request) bool{
		"no ranges": func(_ int, _ http.ResponseWriter, r *http.Request) bool { r.Header.Del("Range"); return false },
		"other range": func(_ int, _ http.ResponseWriter, r *http.Request) bool {
			if r.Header.Get("Range") != "" {
				r.Header.Set("Range", "bytes=5-100")
			}
			return false
		},
		"refused range": func(_ int, w http.ResponseWriter, r *http.Request) bool {
			if r.Header.Get("Range") == "" {
				return false
			}
			w.WriteHeader(http.StatusRequestedRangeNotSatisfiable)
			return true
		},
		"one bad copy": func(n int, w http.ResponseWriter, r *http.Request) bool {
			if n == 1 {
				http.ServeContent(w, r, "", time.Time{}, strings.NewReader(strings.Repeat("?", 7654321)))
			}
			return n == 1
		},
		"sign-in page": func(n int, w http.ResponseWriter, _ *http.Request) bool {
			if n < 20 { // more than there are connections
				io.WriteString(w, "<html>"+strings.Repeat(" ", 1000*n)) // the long ones come without their length
			}
			return n < 20
		},
	} {
		for _, data := range []string{sample(1000), sample(7654321)} {
			for _, part := range []string{"", data[:len(data)/3]} {
				s := start(t)
				n := 0
				s.meddle = func(w http.ResponseWriter, r *http.Request) bool { n++; return meddle(n, w, r) }
				dir := write(t, t.TempDir(), map[string]string{"f.bin.part": part})
				if text, err := get(t, s.add("T", "", map[string]string{"f.bin": data}), dir); err != nil {
					t.Errorf("%s: %v\n%s", name, err, text)
				}
				same(t, read(t, dir), map[string]string{"f.bin": data})
			}
		}
	}
}

func TestQuota(t *testing.T) {
	s := start(t)
	files := map[string]string{}
	for i := range 300 {
		files[fmt.Sprint(i)] = sample(1000 + i)
	}
	s.fault = func(kind string, _ int, _ string) *fault {
		if kind == "dl" {
			return &fault{status: 509}
		}
		return nil
	}
	_, err := get(t, s.add("T", "", files), t.TempDir())
	if n := s.counted("dl"); err == nil || !strings.Contains(err.Error(), "quota") || n > 100 {
		t.Errorf("%v after %d requests", err, n)
	}
}

// Names that clash on some system, or are not allowed on one, are changed.
func TestNames(t *testing.T) {
	s := start(t)
	long := strings.Repeat("é", 300)
	files := map[string]string{"a.txt": "1", "A.TXT": "2", "a.txt.part": "3", "dir/x": "4", "e\u0301": "5", "\u00e9": "6",
		"STRASSE": "7", "Straße": "8", "con.txt": "9", "x:y?": "10", "x_y_": "11", "tail. ": "12", ".env": "13", ".ENV": "14",
		long + ".txt": "15", long + "2.txt": "16", "evil\u202egpj.exe": "17", "esc\x1b[2J": "18", "deep/er/": "", "GIT~1": "19"}
	xh := s.add(strings.Repeat("T", 400), "", files)
	x := s.transfers[xh]
	root := x.nodes[0].H
	x.nodes = append(x.nodes,
		s.node(root, 0, "dir", []byte("20")), // named like the folder
		s.node(root, 1, "DEEP", nil),         // folders with the same name become one
		s.node("missing", 0, "orphan", []byte("21")),
		s.node(root, 0, "", []byte("22")), s.node(root, 0, "../../up", []byte("23")), s.node(root, 0, "..", []byte("24")))
	loop := s.node("", 1, "loop", nil)
	loop.P = loop.H
	x.nodes = append(x.nodes, loop, s.node(loop.H, 0, "lost", []byte("25")))
	for _, n := range x.nodes[1:] {
		if n.T == 1 && n.name == "DEEP" {
			x.nodes = append(x.nodes, s.node(n.H, 0, "merged", []byte("26")))
		}
	}
	dir := t.TempDir()
	text, err := get(t, xh, dir)
	if err != nil {
		t.Fatal(err, text)
	}
	if strings.ContainsAny(text, "\x1b\u202e") || !strings.Contains(text, "Renaming ") {
		t.Errorf("a name got to control the terminal, or no new name was mentioned: %q", text)
	}
	entries, _ := os.ReadDir(dir)
	if len(entries) != 1 || nameLength(entries[0].Name()) != maxName {
		t.Fatalf("the output folder holds %v", entries)
	}
	var numbers []string
	seen := map[string]bool{}
	for name, data := range read(t, filepath.Join(dir, entries[0].Name())) {
		if data != "" {
			numbers = append(numbers, data)
		}
		// Folders that differ in case only are one folder or two, as the system likes.
		if key := strings.ToLower(name); seen[key] && !strings.HasSuffix(name, "/") {
			t.Errorf("%q clashes with another name", name)
		} else {
			seen[key] = true
		}
	}
	if len(numbers) != 26 {
		slices.Sort(numbers)
		t.Errorf("%d of 26 files arrived: %v", len(numbers), numbers)
	}
}

// Nothing gets written through links, neither old ones nor planted ones.
func TestLinksOnDisk(t *testing.T) {
	s := start(t)
	xh := s.add("T", "", map[string]string{"file": "new", "sub/file": "new", "ok": "ok"})
	outside := write(t, t.TempDir(), map[string]string{"victim": "old"})
	dir := write(t, t.TempDir(), map[string]string{"T/": ""})
	for name, target := range map[string]string{"file": "victim", "file.part": "victim", "sub": ""} {
		target, name = filepath.Join(outside, target), filepath.Join(dir, "T", name)
		err := os.Symlink(target, name)
		if err != nil && strings.HasSuffix(name, "sub") { // Windows wants a privilege for symlinks, but not for junctions
			err = exec.Command("cmd", "/c", "mklink", "/J", name, target).Run()
		}
		if err != nil {
			t.Log("not tested:", err)
		}
	}
	text, err := get(t, xh, dir)
	if err == nil {
		t.Error("no error", text)
	}
	same(t, read(t, outside), map[string]string{"victim": "old"})
	if data, _ := os.ReadFile(filepath.Join(dir, "T", "ok")); string(data) != "ok" {
		t.Error("the other file did not arrive")
	}
}

// The folder of the transfer itself may be a link, too.
func TestLinkedFolder(t *testing.T) {
	s := start(t)
	dir, outside := t.TempDir(), t.TempDir()
	name := filepath.Join(dir, "T")
	if os.Symlink(outside, name) != nil && exec.Command("cmd", "/c", "mklink", "/J", name, outside).Run() != nil {
		t.Skip("no links here")
	}
	if text, err := get(t, s.add("T", "", map[string]string{"a": "1", "b": "2"}), dir); err == nil || !strings.Contains(err.Error(), "in the way") {
		t.Error(err, text)
	}
	same(t, read(t, outside), nil)
}

// Two runs must not write to the same partial file.
func TestTwoRuns(t *testing.T) {
	s := start(t)
	data := map[string]string{"f": sample(3000000)}
	xh := s.add("T", "", data)
	dir := t.TempDir()
	root, err := os.OpenRoot(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	f, err := root.OpenFile("f.part", os.O_RDWR|os.O_CREATE, 0o600) // as the other run does it
	if err != nil {
		t.Fatal(err)
	}
	inUse(f)
	text, err := get(t, xh, dir)
	if err == nil || !strings.Contains(text, "another run") {
		t.Error(err, text)
	}
	if _, err := os.Stat(f.Name()); err != nil {
		t.Error("the file of the other run is gone:", err)
	}
	f.Close()

	lock := inUse
	defer func() { inUse = lock }()
	for _, third := range []bool{true, false} {
		inUse = func(*os.File) bool { // the other run finishes just before we have the lock
			os.Rename(f.Name(), filepath.Join(dir, "f"))
			if third { // and one more begins
				os.WriteFile(f.Name(), []byte(data["f"][:1000]), 0o600)
			}
			return false
		}
		os.Remove(filepath.Join(dir, "f"))
		os.WriteFile(f.Name(), []byte(data["f"]), 0o600)
		if text, err = get(t, xh, dir); err == nil || !strings.Contains(text, "another run") {
			t.Error(err, text)
		}
	}
	inUse = lock
	if text, err := get(t, xh, dir); err != nil || !strings.Contains(text, "Already complete") {
		t.Error(err, text)
	}
	same(t, read(t, dir), data)
}

// Files on servers that are busy or dead do not keep the others from arriving, and the run
// comes to an end.
func TestDeadServers(t *testing.T) {
	const big = 4300000                                 // takes more than half of the room, so these come one by one
	for wrong, visit := range map[string]time.Duration{ // how long it takes to leave such a server for later
		"down": 3 * time.Second, "busy": 3 * time.Second, "refused": 3 * time.Second, "unreachable": connectTimeout, "mute": connectTimeout,
	} {
		for name, c := range map[string]struct {
			dead, servers, good, size int
			slow                      time.Duration // for 64 KiB
			visits, minutes, requests int           // until all good files are here, until the end, and in all, at most
			want                      string        // how it ends
		}{
			"big files in turns":   {5, 1, 5, big, 0, 1, 7, 2500, "5 of 10 items failed"},
			"on a slow line":       {5, 1, 5, big, 3 * time.Second, 1, 24, 800, "5 of 10 items failed"},
			"small files in turns": {300, 1, 300, 1000, 0, 1, 9, 16000, "300 of 600 items failed"},
			"the zip file":         {0, 1, 50, 1000, 0, 1, 1, 200, "<nil>"},
			"one after many":       {70, 70, 1, big, 0, 8, 19, 20000, "70 of 71 items failed"},
			"none":                 {300, 300, 0, big, 0, 0, 11, 25000, "300 of 300 items failed"},
		} {
			virtual(t, func(t *testing.T, s *fake) {
				s.slow = c.slow
				files := map[string]string{}
				s.servers = map[string]string{"": "0." + wrong} // of the zip file, which has no name
				for i := range c.dead {
					name := fmt.Sprintf("%03d dead", i)
					files[name], s.servers[name] = "x", fmt.Sprintf("%d.%s", i%c.servers, wrong)
				}
				for i := range c.good {
					files[fmt.Sprintf("%03d good", max(i, c.servers-1))] = sample(c.size)
				}
				xh := s.add("T", "", files)
				for _, n := range s.transfers[xh].nodes[1:] {
					n.S = int64(c.size) // nobody will see that the dead ones are shorter
				}
				if c.dead == 0 {
					s.transfers[xh].pack()
				}
				began, here, last := time.Now(), 0, time.Duration(0)
				stdout, stderr = writerFunc(func(p []byte) (int, error) {
					here, last = here+1, time.Since(began) // every line is about a file that has arrived
					return len(p), nil
				}), io.Discard
				err := run(t.Context(), []string{"transfer.it/t/" + xh, "--out", t.TempDir()})
				took, requests := time.Since(began), s.counted("cs")+s.counted("dl")
				ideal := time.Duration(c.good*(c.size/64<<10+1)) * c.slow
				if here != c.good || last > ideal+time.Duration(c.visits)*visit+10*time.Second || took > time.Duration(c.minutes)*time.Minute ||
					requests > c.requests || !strings.Contains(fmt.Sprint(err), c.want) {
					t.Errorf("%s, %s: %v after %v and %d requests; %d files arrived, the last after %v", wrong, name, err, took, requests, here, last)
				}
			})
		}
	}
}

// Even if more files hang than are asked for at once, and others on the same server do not,
// those arrive. And however long nothing comes, no answer gets more than two minutes.
func TestHangingFiles(t *testing.T) {
	virtual(t, func(t *testing.T, s *fake) {
		files := map[string]string{"last": sample(4300000)}
		for i := range 40 {
			files[fmt.Sprint(i, " hangs")] = "x"
		}
		s.fault = func(kind string, _ int, what string) *fault {
			if kind == "dl" && strings.HasSuffix(s.links[path.Base(what)].name, "hangs") {
				return &fault{stall: time.Hour}
			}
			return nil
		}
		xh, began := s.add("T", "", files), time.Now()
		for _, n := range s.transfers[xh].nodes[1:] {
			n.S = 4300000
		}
		text, err := get(t, xh, t.TempDir())
		if took := time.Since(began); err == nil || took > 570*time.Second || strings.Count(text, "Downloaded: ") != 1 || strings.Count(text, "Failed: ") != 40 {
			t.Errorf("%v after %v\n%s", err, took, text)
		}
	})
}

// A run does not end because now and then a file fails, as long as others arrive. On a slow
// line, too, big files come one by one, and each in one go.
func TestLongRun(t *testing.T) {
	virtual(t, func(t *testing.T, s *fake) {
		s.slow = 5 * time.Second // for 64 KiB, so that a file takes 6 minutes
		files, good := map[string]string{"0": "x", "8": "x"}, 0
		s.servers = map[string]string{"0": "a.busy", "8": "a.busy"}
		for i := range 7 {
			files[fmt.Sprint(i+1)] = sample(5000000)
		}
		s.fault = func(kind string, _ int, _ string) *fault { // not for busy servers
			if kind == "dl" {
				if good++; s.busy["dl"] > 1 {
					t.Errorf("%d big files came at once", s.busy["dl"])
				}
			}
			return nil
		}
		xh := s.add("T", "", files)
		for _, n := range s.transfers[xh].nodes[1:] {
			n.S = 5000000
		}
		if text, err := get(t, xh, t.TempDir()); err == nil || !strings.Contains(err.Error(), "2 of 9 items failed") || good != 7 {
			t.Errorf("%v after %d requests for 7 good files\n%s", err, good, text)
		}
	})
}

// Wrong contents are fetched once more, but not for ever, and do not get the name of the file.
func TestWrongContents(t *testing.T) {
	for _, breaks := range []bool{false, true} {
		virtual(t, func(t *testing.T, s *fake) {
			xh := s.add("T", "", map[string]string{"f": sample(5000000)})
			s.transfers[xh].nodes[1].data[4999999]++
			busy := time.Now()
			s.fault = func(kind string, _ int, _ string) *fault { // the file may come in pieces with long breaks between them
				if kind != "dl" || !breaks {
					return nil
				} else if time.Now().Before(busy) {
					return &fault{status: 503}
				}
				busy = time.Now().Add(2 * time.Minute)
				return &fault{cut: 2000000}
			}
			dir := t.TempDir()
			text, err := get(t, xh, dir)
			if _, statErr := os.Stat(filepath.Join(dir, "f")); err == nil || !strings.Contains(text, "do not match the checksum") || statErr == nil || screen.moved != 10000000 {
				t.Errorf("%v after %d bytes\n%s", err, screen.moved, text)
			}
		})
	}
}

// What is here already is checked, but only once, or a run might never end.
func TestDeadUpdate(t *testing.T) {
	old, part := strings.Repeat("?", 5000000), sample(5000000)[:4500000]
	for _, here := range []map[string]string{{"f": old}, {"f.part": part}, {"f": old, "f.part": part}} {
		virtual(t, func(t *testing.T, s *fake) {
			s.servers = map[string]string{"f": "a.busy"}
			began, dir := time.Now(), write(t, t.TempDir(), here)
			text, err := get(t, s.add("T", "", map[string]string{"f": sample(5000000)}), dir)
			if err == nil || time.Since(began) > 7*time.Minute || !strings.Contains(text, "503") {
				t.Errorf("%v after %v\n%s", err, time.Since(began), text)
			}
			same(t, read(t, dir), here)
		})
	}
}

// Small files that wait long for a connection, because the line is slow, are not taken for ones
// that hang. If some do hang, and hold all the connections, the others still get their turn.
func TestQueue(t *testing.T) {
	for hanging, most := range map[int]time.Duration{0: 5 * time.Minute, 200: 20 * time.Minute} {
		virtual(t, func(t *testing.T, s *fake) {
			s.slow = 10 * time.Second // for each file
			files := map[string]string{}
			for i := range 300 {
				files[fmt.Sprintf("%03d", i)] = "x"
			}
			s.fault = func(kind string, _ int, what string) *fault {
				if kind == "dl" && s.links[path.Base(what)].name < fmt.Sprintf("%03d", hanging) {
					return &fault{stall: time.Hour}
				}
				return nil
			}
			began, last := time.Now(), time.Duration(0)
			stdout, stderr = writerFunc(func(p []byte) (int, error) { last = time.Since(began); return len(p), nil }), io.Discard
			err := run(t.Context(), []string{"transfer.it/t/" + s.add("T", "", files), "--out", t.TempDir()})
			links := 0
			for _, name := range s.commands {
				if name == "g" {
					links++
				}
			}
			if (err == nil) != (hanging == 0) || last > most || hanging == 0 && links != 300 || hanging > 0 && !strings.Contains(err.Error(), "200 of 300 items failed") {
				t.Errorf("%d hanging: %v, the last file after %v, with %d links", hanging, err, last, links)
			}
		})
	}
}

type lateConnection struct{}

func (lateConnection) RoundTrip(r *http.Request) (*http.Response, error) {
	<-r.Context().Done()
	httptrace.ContextClientTrace(r.Context()).GotConn(httptrace.GotConnInfo{})
	return nil, context.Cause(r.Context())
}

// A file that has waited too long for a connection and gets one in this very moment has not
// had its turn. If it had to wait behind all the others now, it might never get here.
func TestLateConnection(t *testing.T) {
	virtual(t, func(t *testing.T, _ *fake) {
		httpClient.Transport = lateConnection{}
		defer background.Wait()
		c := &contents{download: &download{}, node: &node{}}
		c.arrived.Store(time.Now().UnixNano())
		if _, _, err := c.ask(t.Context(), "http://a.good", nil); !errors.Is(err, errSilent) || !c.asked.IsZero() {
			t.Error(err, c.asked)
		}
	})
}

// Everyone gets a turn before anyone gets another, even if the API itself says that the file is
// not to be had. Here some are on servers that never work and the last ones on another, which
// is busy at first and then down for a while. Or a single server has all of them, but says
// that it is too busy for some big ones.
func TestTurns(t *testing.T) {
	for _, c := range []struct {
		dead, good int
		servers    int // for the dead ones
		how        string
		busy, down time.Duration
	}{
		{30, 30, 1, "down", time.Second, 3 * time.Minute},
		{1000, 4, 1, "down", 0, 10 * time.Second},
		{150, 10, 10, "mute", 0, 3 * time.Minute},
		{dead: 100, good: 10},
	} {
		virtual(t, func(t *testing.T, s *fake) {
			files, began, last := map[string]string{}, time.Now(), time.Duration(0)
			refused := map[string]int{} // how often the good server has said that it is too busy, by file
			s.fault = func(kind string, _ int, what string) *fault {
				if c.servers == 0 {
					if n := s.links[path.Base(what)]; kind == "dl" && n.S > 1 {
						refused[n.name]++
						return &fault{status: 503}
					}
					return nil
				}
				s.servers = map[string]string{}
				for i := range c.dead + c.good {
					if name, since := fmt.Sprintf("%04d", i), time.Since(began); i < c.dead {
						s.servers[name] = fmt.Sprintf("%d.%s", i%c.servers, c.how)
					} else if since < c.busy {
						s.servers[name] = "good.busy"
					} else if since < c.busy+c.down {
						s.servers[name] = "good.down"
					}
				}
				return nil
			}
			for i := range c.dead + c.good {
				files[fmt.Sprintf("%04d", i)] = "x"
			}
			xh := s.add("T", "", files)
			if c.servers == 0 {
				for _, n := range s.transfers[xh].nodes[1:][:c.dead] {
					n.S = 5000000
				}
			}
			stdout, stderr = writerFunc(func(p []byte) (int, error) { last = time.Since(began); return len(p), nil }), io.Discard
			err := run(t.Context(), []string{"transfer.it/t/" + xh, "--out", t.TempDir()})
			requests := s.counted("cs") + s.counted("dl")
			if want := fmt.Sprintf("%d of %d items failed", c.dead, len(files)); err == nil || !strings.Contains(err.Error(), want) || last > c.down+2*time.Minute || requests > 1500 && c.servers > 0 {
				t.Errorf("%v after %d requests, the last file came after %v", err, requests, last)
			}
			if often := slices.Sorted(maps.Values(refused)); len(often) > 0 && often[len(often)-1] > 2*often[0] {
				t.Errorf("one file was asked for %d times, another %d times", often[0], often[len(often)-1])
			}
		})
	}
}

// deafConn hears nothing any more from some time on.
type deafConn struct {
	net.Conn
	from time.Time
}

func (c deafConn) Read(p []byte) (n int, err error) {
	for n, err = c.Conn.Read(p); err == nil && time.Now().After(c.from); n, err = c.Conn.Read(p) {
	}
	return n, err
}

// After a change of network all old connections stay silent, but what goes on uses new ones.
func TestOtherNetwork(t *testing.T) {
	for what, most := range map[string]time.Duration{
		"download": time.Minute,
		"upload":   7 * time.Minute, // the answer to so much may come late
	} {
		virtual(t, func(t *testing.T, s *fake) {
			began, line := time.Now(), httpClient.Transport.(*http.Transport)
			dial, change := line.DialContext, began.Add(3*time.Second)
			line.DialContext = func(ctx context.Context, network, server string) (net.Conn, error) {
				c, err := dial(ctx, network, server)
				if err == nil && time.Now().Before(change) {
					c.(*stallConn).Conn = deafConn{c.(*stallConn).Conn, change}
				}
				return c, err
			}
			s.slow, s.servers = 100*time.Millisecond, map[string]string{"f": "another.good"}
			dir := write(t, t.TempDir(), map[string]string{"f": sample(20000000)})
			args := []string{"upload", filepath.Join(dir, "f")}
			if what == "download" {
				args = []string{"transfer.it/t/" + s.add("T", "", map[string]string{"f": sample(5000000)}), "--out", filepath.Join(dir, "new")}
			}
			must(t, args...)
			if took := time.Since(began); took > most {
				t.Errorf("the %s took %v", what, took)
			}
		})
	}
}

// The longer nothing comes, the longer an answer may take.
func TestLateFiles(t *testing.T) {
	virtual(t, func(t *testing.T, s *fake) {
		files := map[string]string{}
		for i := range 20 {
			files[fmt.Sprint(i)] = sample(1000)
		}
		s.fault = func(kind string, _ int, _ string) *fault {
			if kind == "dl" {
				return &fault{stall: 90 * time.Second, edit: func(body []byte) []byte { return body }}
			}
			return nil
		}
		if text, err := get(t, s.add("T", "", files), t.TempDir()); err != nil {
			t.Error(err, text)
		}
	})
}

// As long as something arrives every few minutes, no file gets lost. Here file 1 can be had after
// 200 seconds, file 2 after 400, and so on.
func TestBusyServers(t *testing.T) {
	virtual(t, func(t *testing.T, s *fake) {
		files, began := map[string]string{"1": sample(5000000), "2": sample(6000000)}, time.Now()
		for i := 3; i < 10; i++ {
			files[fmt.Sprint(i)] = "x"
		}
		s.fault = func(kind string, _ int, what string) *fault {
			if kind == "dl" {
				if turn, _ := strconv.Atoi(s.links[path.Base(what)].name); time.Since(began) < time.Duration(turn)*200*time.Second {
					return &fault{status: 503}
				}
			}
			return nil
		}
		if text, err := get(t, s.add("T", "", files), t.TempDir()); err != nil {
			t.Error(err, text)
		}
	})
}

// A file that has to wait lets the others go first. What is here of it is not fetched again,
// and the progress line does not go back, unless another run has been here in the meantime.
func TestHiccup(t *testing.T) {
	first := sample(5000000)
	for _, c := range [][2]string{{"", ""}, {"T/first.part", "?" + first[1:4000000]}, {"T/first.part", first}, {"T/first", first}} {
		virtual(t, func(t *testing.T, s *fake) {
			name, left := c[0], c[1]
			files, dir := map[string]string{"first": first, "second": sample(5000001)}, t.TempDir()
			s.servers, s.slow = map[string]string{"second": "another.good"}, 100*time.Millisecond
			began, cut := time.Now(), false
			s.fault = func(kind string, _ int, what string) *fault {
				if kind == "cs" {
					return nil
				}
				switch second := s.links[path.Base(what)].name == "second"; {
				case second && left != "":
					os.Remove(filepath.Join(dir, "T/first.part"))
					write(t, dir, map[string]string{name: left})
				case !second && !cut:
					cut = true
					return &fault{cut: 3000000}
				case !second && time.Since(began) < 270*time.Second:
					return &fault{status: 503}
				}
				return nil
			}
			var out strings.Builder
			stdout, stderr, screen.live, screen.last = &out, &out, true, time.Time{}
			err := run(t.Context(), []string{"transfer.it/t/" + s.add("T", "", files), "--out", dir})
			screen.live, screen.width = false, 0
			allCounted(t)
			text, shown := out.String(), 0.0
			for _, line := range regexp.MustCompile(`([\d.]+)%`).FindAllStringSubmatch(text, -1) {
				now, _ := strconv.ParseFloat(line[1], 64)
				if now < shown && left == "" {
					t.Errorf("the progress line went back from %v%% to %v%%", shown, now)
				}
				shown = now
			}
			if shown != 100 || err != nil || strings.Index(text, "first (") < strings.Index(text, "second (") || left == "" && screen.moved != 10000001 || time.Since(began) > 5*time.Minute {
				t.Errorf("%v after %v and %d bytes\n%s", err, time.Since(began), screen.moved, text)
			}
			same(t, read(t, filepath.Join(dir, "T")), files)
		})
	}
}

// A link that is worn out gets replaced, even if the API needs a while for that.
func TestWornLink(t *testing.T) {
	virtual(t, func(t *testing.T, s *fake) {
		links := 0
		s.fault = func(kind string, n int, what string) *fault {
			if kind == "dl" && n == 1 {
				return &fault{status: 403}
			} else if what == "g" {
				if links++; links == 2 {
					return &fault{stall: 40 * time.Second, edit: func(body []byte) []byte { return body }}
				}
			}
			return nil
		}
		if text, err := get(t, s.add("T", "", map[string]string{"f": "x"}), t.TempDir()); err != nil {
			t.Error(err, text)
		}
	})
}

// If someone in between knows no ranges, it may take long to get past what is here already. But
// that is nothing new: if the line always breaks before, the run ends.
func TestNoRanges(t *testing.T) {
	for _, breaks := range []bool{false, true} {
		virtual(t, func(t *testing.T, s *fake) {
			s.slow = 3 * time.Second // for 64 KiB, so that it takes 3 minutes
			data, began := sample(5000000), time.Now()
			s.meddle = func(_ http.ResponseWriter, r *http.Request) bool { r.Header.Del("Range"); return false }
			s.fault = func(kind string, _ int, _ string) *fault {
				if kind == "dl" && breaks {
					return &fault{cut: 2000000}
				}
				return nil
			}
			dir := write(t, t.TempDir(), map[string]string{"f.part": data[:4000000]})
			text, err := get(t, s.add("T", "", map[string]string{"f": data}), dir)
			if (err != nil) != breaks || time.Since(began) > 7*time.Minute {
				t.Errorf("%v after %v\n%s", err, time.Since(began), text)
			}
		})
	}
}

// An answer of the API that makes no sense costs one file, not all.
func TestOddAnswer(t *testing.T) {
	s := start(t)
	files, odd := map[string]string{}, false
	for i := range 300 {
		files[fmt.Sprint(i)] = "x"
	}
	s.fault = func(_ string, _ int, what string) *fault {
		if odd || !strings.HasPrefix(what, "g") {
			return nil
		}
		odd = true
		return &fault{edit: func(body []byte) []byte { return bytes.Replace(body, []byte(`"g":"`), []byte(`"g":7,"q":"`), 1) }}
	}
	text, err := get(t, s.add("T", "", files), t.TempDir())
	if n := strings.Count(text, "Downloaded: "); err == nil || !strings.Contains(err.Error(), "1 of 300 items failed") || n != 299 {
		t.Errorf("%v, %d files arrived", err, n)
	}
}

// After a short failure a file goes on at once, and big ones still come one by one, which is
// fastest.
func TestBlip(t *testing.T) {
	virtual(t, func(t *testing.T, s *fake) {
		s.fault = func(kind string, n int, _ string) *fault {
			if kind == "dl" && n == 1 {
				return &fault{}
			}
			return nil
		}
		s.servers = map[string]string{"1": "another.good", "2": "another.good", "3": "another.good"}
		text, err := get(t, s.add("T", "", map[string]string{"1": sample(5000000), "2": sample(5000001), "3": sample(5000002)}), t.TempDir())
		if err != nil || s.most["dl"] > 1 || strings.Index(text, "1 (") > strings.Index(text, "2 (") {
			t.Errorf("%v, and %d files came at once\n%s", err, s.most["dl"], text)
		}
	})
}

// Nothing is left of a download that never began.
func TestNothingArrived(t *testing.T) {
	s := start(t)
	for want, c := range map[string]struct {
		step  string
		fault fault
	}{
		"Not Found":     {"dl", fault{status: 404}},
		"download link": {"g", fault{edit: func(b []byte) []byte { return bytes.ReplaceAll(b, []byte(`"g":`), []byte(`"q":`)) }}},
	} {
		s.fault = func(kind string, _ int, what string) *fault {
			if kind == c.step || what == c.step {
				return &c.fault
			}
			return nil
		}
		dir := t.TempDir()
		if text, err := get(t, s.add("T", "", map[string]string{"f": "x"}), dir); err == nil || !strings.Contains(text, want) {
			t.Error(err, text)
		}
		same(t, read(t, dir), nil)
	}
}

// If a network drive goes away for a moment, open files are dead, but what is in them is not lost.
func TestDeadDrive(t *testing.T) {
	s := start(t)
	var part *os.File
	lock := inUse
	defer func() { inUse = lock }()
	inUse = func(f *os.File) bool { part = f; return lock(f) }
	s.fault = func(kind string, _ int, _ string) *fault {
		if kind == "dl" {
			part.Close()
		}
		return nil
	}
	left := map[string]string{"f.part": sample(5000000)[:4000000]}
	dir := write(t, t.TempDir(), left)
	if text, err := get(t, s.add("T", "", map[string]string{"f": sample(5000000)}), dir); err == nil {
		t.Error("no error", text)
	}
	same(t, read(t, dir), left)
}

func TestReadOnlyFolder(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("folders cannot be read-only there")
	}
	s := start(t)
	dir := t.TempDir()
	os.Chmod(dir, 0o500)
	defer os.Chmod(dir, 0o700)
	if text, err := get(t, s.add("T", "", map[string]string{"f": "x"}), dir); err == nil && os.Getuid() != 0 {
		t.Error("no error", text)
	}
}

// Small files come out of the server's zip file, if it is there and right.
func TestZip(t *testing.T) {
	files := map[string]string{"empty/": "", "nothing": "", "big.bin": sample(3000000), "medium.bin": sample(1048000), "ünï.txt": "x"}
	for i := range 300 {
		files[fmt.Sprintf("dir:%d/f%03d", i%7, i)] = sample(20000 + i)
	}
	want := map[string]string{} // the same on disk
	for name, data := range files {
		name = strings.ReplaceAll(name, ":", "_")
		want[path.Dir(name)+"/"], want[name] = "", data
	}
	delete(want, "./")
	for name, c := range map[string]struct {
		spoil func(x *fakeTransfer)
		most  int // requests for files
	}{
		"right":        {func(*fakeTransfer) {}, 20},
		"out of reach": {nil, 400},
		"with a wrong file": {func(x *fakeTransfer) {
			i := bytes.Index(x.zip.data, []byte(want["dir_1/f001"]))
			x.zip.data[i]++
		}, 20},
		"damaged": {func(x *fakeTransfer) { clear(x.zip.data[len(x.zip.data)-3000:]) }, 400},
		"gone":    {func(x *fakeTransfer) { x.zip = &fakeNode{H: "z", S: 5, data: []byte("short")} }, 400},
	} {
		s := start(t)
		s.fault = func(kind string, n int, _ string) *fault {
			if kind == "dl" && n == 2 { // the first load of files, after the directory
				return &fault{cut: 100000}
			}
			return nil
		}
		xh := s.add("Z:", "", files)
		x := s.transfers[xh]
		x.pack()
		if c.spoil != nil {
			c.spoil(x)
		} else { // someone in between strips the Range header
			s.meddle = func(_ http.ResponseWriter, r *http.Request) bool { r.Header.Del("Range"); return false }
		}
		dir := write(t, t.TempDir(), map[string]string{"Z_/dir_0/f007": want["dir_0/f007"], "Z_/dir_1/f008": "other", "Z_/dir_2/f009.part": "?"})
		text, err := get(t, xh, dir)
		if err != nil {
			t.Errorf("%s: %v\n%s", name, err, text)
		}
		same(t, read(t, filepath.Join(dir, "Z_")), want)
		if s.count["dl"] > c.most {
			t.Errorf("%s: %d requests", name, s.count["dl"])
		}
	}
}

// For empty files nobody has to be asked, not even for the zip file.
func TestEmptyFiles(t *testing.T) {
	s := start(t)
	files := map[string]string{}
	for i := range 40 {
		files[fmt.Sprint(i)] = ""
	}
	xh, dir := s.add("T", "", files), t.TempDir()
	s.transfers[xh].pack()
	if text, err := get(t, xh, dir); err != nil || s.count["dl"] > 0 || slices.Contains(s.commands, "g") {
		t.Errorf("%v, %d requests for files\n%s", err, s.count["dl"], text)
	}
	same(t, read(t, filepath.Join(dir, "T")), files)
}

// What has come of the zip file before Ctrl-C is not lost.
func TestInterruptedZip(t *testing.T) {
	virtual(t, func(t *testing.T, s *fake) {
		files := map[string]string{}
		for i := range 40 {
			files[fmt.Sprint(i)] = sample(200000)
		}
		xh := s.add("T", "", files)
		s.transfers[xh].pack()
		ctx, stop := context.WithCancel(t.Context())
		s.fault = func(kind string, n int, _ string) *fault {
			switch {
			case kind == "cs" || n == 1: // the directory
				return nil
			case n < 4:
				return &fault{cut: 1 << 20}
			}
			stop()
			return &fault{}
		}
		dir := t.TempDir()
		if text, errs, err := cli(ctx, "", "transfer.it/t/"+xh, "--out", dir); !errors.Is(err, context.Canceled) {
			t.Error(err, text, errs)
		}
		if here := len(read(t, filepath.Join(dir, "T"))); here < 10 {
			t.Errorf("%d files are here after 2 MiB", here)
		}
	})
}

// Only what is missing gets fetched from the zip file, however long its directory is.
func TestZipTraffic(t *testing.T) {
	for _, c := range []struct {
		title           string
		every, requests int
	}{{"T", 10, 43}, {strings.Repeat("t", 230), 1, 12}} {
		s := start(t)
		files, have, missing := map[string]string{}, map[string]string{}, 0
		for i := range 400 {
			name := fmt.Sprintf("a folder for file number %03d/f", i)
			files[name] = sample(40000)
			if i%c.every > 0 {
				have[c.title+"/"+name] = files[name]
			} else {
				missing += len(files[name])
			}
		}
		xh := s.add(c.title, "", files)
		s.transfers[xh].pack()
		dir := write(t, t.TempDir(), have)
		if text, err := get(t, xh, dir); err != nil {
			t.Error(err, text)
		}
		got := read(t, filepath.Join(dir, c.title))
		maps.DeleteFunc(got, func(name, _ string) bool { return strings.HasSuffix(name, "/") })
		same(t, got, files)
		if s.count["dl"] > c.requests || s.sent > missing*3/2 || screen.moved != int64(s.sent) {
			t.Errorf("%d requests and %d bytes for %d, and %d were counted", s.count["dl"], s.sent, missing, screen.moved)
		}
	}
}

// If the server does not hand out all of the zip file, the files still arrive.
func TestZipRefused(t *testing.T) {
	files := map[string]string{}
	for i := range 20 {
		files[fmt.Sprint(i)] = sample(1000000 + i)
	}
	for range 5 {
		s := start(t)
		xh := s.add("T", "", files)
		s.transfers[xh].pack()
		s.fault = func(kind string, n int, what string) *fault {
			if kind == "dl" && n > 1 && s.links[path.Base(what)].name == "" {
				return &fault{status: 403, stall: time.Duration(n%2) * 5 * time.Millisecond}
			}
			return nil
		}
		dir := t.TempDir()
		if text, err := get(t, xh, dir); err != nil {
			t.Fatal(err, text)
		}
		same(t, read(t, filepath.Join(dir, "T")), files)
	}
}

// If the server of the zip file dies halfway, the rest soon comes from the others.
func TestZipDies(t *testing.T) {
	for _, how := range []string{"busy", "mute", "down"} {
		virtual(t, func(t *testing.T, s *fake) {
			files, began := map[string]string{}, time.Now()
			for i := range 40 {
				files[fmt.Sprint(i)] = sample(1000000 + i)
			}
			s.servers, s.rtt = map[string]string{"": "another.good"}, 3*time.Second
			s.fault = func(kind string, n int, _ string) *fault {
				if kind == "dl" && n == 2 {
					s.servers[""] = "another." + how
				}
				return nil
			}
			xh := s.add("T", "", files)
			s.transfers[xh].pack()
			dir := t.TempDir()
			if text, err := get(t, xh, dir); err != nil || time.Since(began) > 2*time.Minute {
				t.Errorf("%s: %v after %v\n%s", how, err, time.Since(began), text)
			}
			same(t, read(t, filepath.Join(dir, "T")), files)
		})
	}
}

// While a part of the zip file arrives, a request to the API that fails is worth repeating.
func TestSlowZip(t *testing.T) {
	virtual(t, func(t *testing.T, s *fake) {
		s.slow = 3 * time.Second // for 64 KiB, so that a part of 8 MiB takes more than 6 minutes
		files := map[string]string{}
		for i := range 20 {
			files[fmt.Sprint(i)] = sample(1000000)
		}
		var gone time.Time
		s.fault = func(kind string, n int, _ string) *fault {
			if kind == "dl" && n == 3 { // after the directory and the first part
				gone = time.Now()
				return &fault{cut: 1000}
			} else if kind == "cs" && !gone.IsZero() && time.Since(gone) < 8*time.Minute {
				return &fault{status: 500}
			}
			return nil
		}
		xh := s.add("T", "", files)
		s.transfers[xh].pack()
		if text, err := get(t, xh, t.TempDir()); err != nil {
			t.Error(err, text)
		}
	})
}

// Numbers that make no sense, in the listing or in the zip file, do no harm.
func TestHostileNumbers(t *testing.T) {
	s := start(t)
	files := map[string]string{}
	for i := range 40 {
		files[fmt.Sprintf("f%02d", i)] = sample(1000 + i)
	}
	xh := s.add("T", "", files)
	x := s.transfers[xh]
	x.pack()
	x.nodes[5].S = -5
	// The offset of f30 becomes 1<<30. That of f20 moves to an extra field for big zip files
	// and becomes 1<<63.
	zip, far := x.zip.data, []byte("\x01\x00\x08\x00\x00\x00\x00\x00\x00\x00\x00\x80")
	copy(zip[bytes.LastIndex(zip, []byte("T/f30"))-4:], "\x00\x00\x00\x40")
	name := bytes.LastIndex(zip, []byte("T/f20"))
	copy(zip[name-4:], "\xff\xff\xff\xff")
	zip[name-16] = byte(len(far))
	size := zip[len(zip)-10:]
	binary.LittleEndian.PutUint32(size, binary.LittleEndian.Uint32(size)+uint32(len(far)))
	x.zip.data = slices.Insert(zip, name+len("T/f20"), far...)
	x.zip.S = int64(len(x.zip.data))

	dir := t.TempDir()
	text, err := get(t, xh, dir)
	if err == nil || !strings.Contains(err.Error(), "1 of 40") {
		t.Errorf("%v\n%s", err, text)
	}
	delete(files, x.nodes[5].name)
	same(t, read(t, filepath.Join(dir, "T")), files)
}
