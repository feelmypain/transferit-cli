package main

import (
	"bufio"
	"context"
	"errors"
	"flag"
	"fmt"
	"io/fs"
	"maps"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"
)

func TestMain(m *testing.M) {
	if os.Getenv("AS_PROGRAM") != "" { // see TestExitCodes
		main()
		return
	}
	firstPause, patience, stallTimeout = time.Millisecond, time.Minute, time.Minute // long enough for a busy computer
	home, err := os.MkdirTemp("", "transferit")
	if err != nil {
		panic(err)
	}
	for _, name := range []string{"APPDATA", "HOME", "XDG_CONFIG_HOME"} {
		os.Setenv(name, home)
	}
	os.Stdin, _ = os.Open(os.DevNull)
	code := m.Run()
	os.RemoveAll(home)
	os.Exit(code)
}

// cli runs the program with input on stdin and returns what it prints.
func cli(ctx context.Context, input string, args ...string) (out, errs string, err error) {
	var o, e strings.Builder
	stdout, stderr, stdin = &o, &e, bufio.NewReader(strings.NewReader(input))
	screen.live = false
	screen.begin(0)
	err = run(ctx, args)
	return o.String(), e.String(), err
}

// must is cli for commands that have to work.
func must(t *testing.T, args ...string) string {
	t.Helper()
	out, errs, err := cli(t.Context(), "", args...)
	if err != nil || strings.Contains(errs, "\r") { // there is no progress line when nobody watches
		t.Fatalf("%q: %v\n%s%q", args, err, out, errs)
	}
	allCounted(t)
	return out
}

// allCounted checks that a run that worked has counted every byte once in its progress line.
func allCounted(t *testing.T) {
	t.Helper()
	if screen.done != screen.total {
		t.Errorf("the progress line ended with %d of %d bytes", screen.done, screen.total)
	}
}

// write makes files, given as path: contents. A path that ends in "/" is a folder.
func write(t *testing.T, dir string, files map[string]string) string {
	t.Helper()
	for name, data := range files {
		p := filepath.Join(dir, name)
		if strings.HasSuffix(name, "/") {
			p = filepath.Join(p, "x")
		}
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if !strings.HasSuffix(name, "/") {
			if err := os.WriteFile(p, []byte(data), 0o644); err != nil {
				t.Fatal(err)
			}
		}
	}
	return dir
}

// read is the reverse of write, and lists every folder.
func read(t *testing.T, dir string) map[string]string {
	t.Helper()
	files := map[string]string{}
	err := filepath.WalkDir(dir, func(p string, d fs.DirEntry, err error) error {
		if err != nil || p == dir {
			return err
		}
		rel, _ := filepath.Rel(dir, p)
		rel = filepath.ToSlash(rel)
		if d.IsDir() {
			files[rel+"/"] = ""
			return nil
		}
		data, err := os.ReadFile(p)
		files[rel] = string(data)
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	return files
}

// same compares two sets of files without printing their contents.
func same(t *testing.T, got, want map[string]string) {
	t.Helper()
	for name, data := range want {
		if g, ok := got[name]; !ok {
			t.Errorf("%q is missing", name)
		} else if g != data {
			t.Errorf("%q has the wrong contents (%d bytes, not %d)", name, len(g), len(data))
		}
	}
	for _, name := range slices.Sorted(maps.Keys(got)) {
		if _, ok := want[name]; !ok {
			t.Errorf("%q should not be there", name)
		}
	}
}

// A script sees from the exit code how it went, and errors do not mix with the output.
func TestExitCodes(t *testing.T) {
	for args, want := range map[string]string{"": "2||Usage:", "help": "0|Usage:|", "fetch": "1||error:", "upload --bad": "1||error:"} {
		var out, errs strings.Builder
		c := exec.Command(os.Args[0], strings.Fields(args)...)
		c.Env, c.Stdout, c.Stderr = append(os.Environ(), "AS_PROGRAM=1"), &out, &errs
		c.Run()
		if got := fmt.Sprintf("%d|%.6s|%.6s", c.ProcessState.ExitCode(), out.String(), errs.String()); got != want {
			t.Errorf("%q gave %s, not %s", args, got, want)
		}
	}
}

func TestUsage(t *testing.T) {
	for _, args := range [][]string{{"help"}, {"-h"}, {"--help"}, {"upload", "--help"}, {"download", "-h"},
		{"account"}, {"account", "help"}, {"account", "login", "--help"}, {"https://transfer.it/t/abc", "-h"}} {
		if out := must(t, args...); !strings.HasPrefix(out, "Usage:") {
			t.Errorf("%q printed %q", args, out)
		}
	}
	s := start(t)
	t.Chdir(write(t, t.TempDir(), map[string]string{"x": "x"}))
	late := strconv.FormatInt(time.Now().AddDate(0, 0, 8).Unix(), 10)
	later := strconv.FormatInt(time.Now().AddDate(0, 0, 91).Unix(), 10)
	for line, why := range map[string]string{
		"fetch": "unknown command", "download": "exactly one", "download|a|b": "exactly one", "download|nonsense": "not a transfer.it link",
		"account|delete": "unknown account command", "account|status|extra": "no arguments", "account|logout|--email|a@b": "no arguments",
		"account|login|--unknown": "not defined", "account|login|--no-save|--save-password": "exclude each other",
		"upload": "at least one file", "upload||x": "is empty", "upload|/": "whole file system", "upload|missing": syscall.Errno(2).Error(),
		"upload|--expire|8|x": "must be one of", "upload|--upload-workers|0|x": "between 1 and", "upload|--password| |x": "-password: it is empty",
		"upload|--to|,|x": "no address in it", "upload|--to|a@b|--to||x": "no address in it", "upload|--to|a@b,nobody|x": `"nobody" is not an e-mail address`, "upload|--send-at||x": "Unix seconds or RFC3339",
		"upload|x|--to|a@" + strings.Repeat("b", 253): "not an e-mail address", "upload|x|--from|" + strings.Repeat("f", 255): "254 bytes at most",
		"upload|x|--title|" + strings.Repeat("ж", 128): "254 bytes at most", "upload|x|--message|" + strings.Repeat("m", 16<<10+1): "16384",
		"upload|--send-at|2100-01-01T00:00:00Z|x": "at least one --to", "upload|--to|a@b|--send-at|tomorrow|x": "Unix seconds or RFC3339",
		"upload|--to|a@b|--send-at|1600000000|x": "in the future", "upload|--to|a@b|--send-at|" + late + "|--expire|7|x": "will have expired",
		"upload|--to|a@b|--send-at|1900000000000|--expire|0|x": "will have expired", "upload|--to|a@b|--send-at|" + later + "|--expire|0|x": "will have expired",
		"upload|--to|a@b|--send-at|1900000000000|--expire|0|--account|x": "will have expired", "upload|--account-email||x": "nothing was entered",
		"upload|--to|a@b|--send-at|" + later + "|--expire|0|--account|x": "nothing was entered", // but the date is fine
		"upload|x|--account-password=":                                   "nothing was entered", "upload|x|--account-mfa=": "nothing was entered"} {
		_, _, err := cli(t.Context(), "", strings.Split(line, "|")...)
		if err == nil || strings.Contains(err.Error(), `\\?\`) || !strings.Contains(err.Error(), why) {
			t.Errorf("%s: %v", line, err)
		}
	}
	if len(s.count) > 0 {
		t.Error("something was sent all the same")
	}
}

func TestLinks(t *testing.T) {
	for text, want := range map[string]string{
		"https://transfer.it/t/AbC-_9": "AbC-_9", "http://www.transfer.it/t/x": "x", "transfer.it/t/x": "x",
		"HTTPS://TRANSFER.IT/t/x": "x", "https://transfer.it/t/x?a=b#c": "x", "https://transfer.it/t/x/": "x",
		"https://transfer.it:443/t/x": "x", "https://transfer.it/en/t/x": "x", "see <https://transfer.it/t/x>.": "x",
		"(transfer.it/t/x), thanks": "x", "open https://transfer.it/t/x": "x", "\"transfer.it/t/x\"": "x", "https://transfer.it//t/x": "x", "//transfer.it/t/x": "x",
		"https://example.com/t/x": "", "https://eviltransfer.it/t/x": "", "https://transfer.it.example.com/t/x": "",
		"https://example.com/?u=transfer.it/t/x": "", "https://transfer.it/x": "", "transfer.it/t/": "", "AbC": "",
	} {
		got := ""
		if m := linkPattern.FindStringSubmatch(text); m != nil {
			got = m[1]
		}
		if got != want {
			t.Errorf("%q: got %q, want %q", text, got, want)
		}
	}
	s := start(t) // some programs encode the _ or - in a handle
	xh := s.add("T", "", map[string]string{"f": "x"})
	must(t, fmt.Sprintf("https://transfer.it/t/%s%%%02X%s", xh[:5], xh[5], xh[6:]), "--out", t.TempDir())
}

func TestParse(t *testing.T) {
	for _, c := range []struct{ args, title, rest string }{
		{"a --title T b", "T", "a b"},
		{"--title=T a", "T", "a"},
		{"a -- --title T", "", "a --title T"},
		{"-- a -- b", "", "a -- b"},
		{"--title -- a", "--", "a"},
		{"--title T --title -- a", "--", "a"},
		{"a --account b --title T", "T", "a b"},
		{"a --title -x", "-x", "a"},
	} {
		flags := flag.NewFlagSet("", flag.ContinueOnError)
		title := flags.String("title", "", "")
		flags.Bool("account", false, "")
		rest, err := parse(flags, strings.Fields(c.args))
		if got := strings.Join(rest, " "); err != nil || got != c.rest || *title != c.title {
			t.Errorf("%s: title %q, rest %q, %v", c.args, *title, got, err)
		}
	}
}

func TestPrompt(t *testing.T) {
	var out strings.Builder
	stderr, stdin = &out, bufio.NewReader(strings.NewReader("\ufeffone\r\n two \n\nlast"))
	for _, want := range []string{"one", " two ", "", "last", ""} { // all from one reader, which reads ahead
		got, err := prompt(t.Context(), "Q: ", want != "one")
		if got != want || (err == nil) != (want != "") {
			t.Errorf("got %q, %v; want %q", got, err, want)
		}
	}
	if out.String() != strings.Repeat("Q: ", 5) {
		t.Errorf("printed %q", out.String())
	}
	r, w, _ := os.Pipe() // nobody ever writes
	defer w.Close()
	stdin = bufio.NewReader(r)
	ctx, stop := context.WithTimeout(t.Context(), 10*time.Millisecond)
	defer stop()
	if _, err := prompt(ctx, "", false); !errors.Is(err, context.DeadlineExceeded) {
		t.Errorf("an interrupt gave %v", err)
	}
}
