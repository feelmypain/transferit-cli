package main

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
	"golang.org/x/term"
)

// A Git Bash window may connect programs by pipes instead of a console. Someone is
// watching there, too.
func TestGitBash(t *testing.T) {
	if os.Getenv("WATCHED") != "" {
		t.Log("watched:", screen.live)
		return
	}
	for name, want := range map[string]string{"msys-1888ae32e00d56aa-pty7-to-master": "watched: true", "some-pty7-to-master": "watched: false"} {
		name = fmt.Sprintf(`\\.\pipe\%s-%d`, name, os.Getpid()) // two test runs may meet
		p, err := windows.UTF16PtrFromString(name)
		if err != nil {
			t.Fatal(err)
		}
		pipe, err := windows.CreateNamedPipe(p, windows.PIPE_ACCESS_INBOUND, 0, 1, 1<<16, 1<<16, 0, nil)
		if err != nil {
			t.Fatal(err)
		}
		defer windows.CloseHandle(pipe)
		window, err := os.OpenFile(name, os.O_WRONLY, 0)
		if err != nil {
			t.Fatal(err)
		}
		defer window.Close()
		c := exec.Command(os.Args[0], "-test.run", "^TestGitBash$", "-test.v")
		c.Env, c.Stderr = append(os.Environ(), "WATCHED=?"), window
		if out, err := c.Output(); err != nil || !strings.Contains(string(out), want) {
			t.Errorf("%s: %v\n%s", name, err, out)
		}
	}
}

// The test starts itself again with a console of its own, which nobody sees, and
// types there.
func TestHiddenPrompt(t *testing.T) {
	if os.Getenv("TRANSFERIT_TYPE") == "" {
		c := exec.Command(os.Args[0], "-test.run=^TestHiddenPrompt$")
		c.Env = append(os.Environ(), "TRANSFERIT_TYPE=1")
		c.SysProcAttr = &syscall.SysProcAttr{CreationFlags: windows.CREATE_NO_WINDOW}
		if out, err := c.CombinedOutput(); err != nil {
			t.Fatalf("%v\n%s", err, out)
		}
		return
	}
	console, err := os.OpenFile("CONIN$", os.O_RDWR, 0)
	if err != nil {
		t.Fatal(err)
	}
	os.Stdin, stdin, stderr = console, bufio.NewReader(console), io.Discard
	before, _ := term.GetState(int(console.Fd()))
	press := func(key, char uint16) {
		event := [10]uint16{0: 1, 2: 1, 4: 1, 5: key, 7: char} // an INPUT_RECORD for a key that goes down
		var n uint32
		if ok, _, err := windows.NewLazySystemDLL("kernel32.dll").NewProc("WriteConsoleInputW").Call(
			console.Fd(), uintptr(unsafe.Pointer(&event)), 1, uintptr(unsafe.Pointer(&n))); ok == 0 {
			t.Error(err)
		}
	}
	go func() {
		for mode := uint32(windows.ENABLE_ECHO_INPUT); mode&windows.ENABLE_ECHO_INPUT != 0; time.Sleep(time.Millisecond) {
			windows.GetConsoleMode(windows.Handle(console.Fd()), &mode) // while this is on, everybody can read along
		}
		press(windows.VK_F1, 0)
		press(windows.VK_ESCAPE, 0x1b)
		for _, char := range "pé€\b\bässword\r123456\r" {
			press(0, uint16(char))
		}
	}()
	ctx, stop := context.WithTimeout(t.Context(), time.Minute)
	defer stop()
	password, err1 := prompt(ctx, "", true)
	code, err2 := prompt(ctx, "", false)
	if password != "pässword" || code != "123456" {
		t.Errorf("got %q, %v and %q, %v", password, err1, code, err2)
	}
	stop()
	prompt(ctx, "", true)
	if after, _ := term.GetState(int(console.Fd())); *after != *before {
		t.Error("an interrupt left the console silent")
	}
}

// The progress line has to fit into the window, or every update would take a new row.
func TestNarrowWindow(t *testing.T) {
	if os.Getenv("TRANSFERIT_NARROW") == "" {
		c := exec.Command(os.Args[0], "-test.run=^TestNarrowWindow$")
		c.Env = append(os.Environ(), "TRANSFERIT_NARROW=1")
		c.SysProcAttr = &syscall.SysProcAttr{HideWindow: true, CreationFlags: windows.CREATE_NEW_CONSOLE}
		if out, err := c.CombinedOutput(); err != nil {
			t.Fatalf("%v\n%s", err, out)
		}
		return
	}
	console, err := os.OpenFile("CONOUT$", os.O_RDWR, 0)
	if err != nil {
		t.Fatal(err)
	}
	kernel32, size := windows.NewLazySystemDLL("kernel32.dll"), windows.SmallRect{Right: 29, Bottom: 9}
	kernel32.NewProc("SetConsoleWindowInfo").Call(console.Fd(), 1, uintptr(unsafe.Pointer(&size)))
	if ok, _, err := kernel32.NewProc("SetConsoleScreenBufferSize").Call(console.Fd(), 30|10<<16); ok == 0 {
		t.Skip(err)
	}
	os.Stderr, stderr = console, console
	s := terminal{live: true}
	s.begin(5 << 30)
	for range 5 {
		s.last = time.Time{}
		s.add(1<<30, 1<<30)
	}
	var info windows.ConsoleScreenBufferInfo
	if err := windows.GetConsoleScreenBufferInfo(windows.Handle(console.Fd()), &info); err != nil || info.CursorPosition != (windows.Coord{X: 29}) {
		t.Errorf("%v, the cursor is at %+v", err, info.CursorPosition)
	}
}

// A file that cannot be written beyond some point keeps no other from arriving.
func TestUnwritable(t *testing.T) {
	s := start(t)
	s.rtt = 10 * time.Millisecond // so that the others are not done before
	files := map[string]string{"!big": sample(5000000)}
	for i := range 300 {
		files[fmt.Sprint(i)] = "x"
	}
	dir := write(t, t.TempDir(), map[string]string{"T/!big.part": ""})
	f, err := os.OpenFile(filepath.Join(dir, "T", "!big.part"), os.O_RDWR, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if err := windows.LockFileEx(windows.Handle(f.Fd()), windows.LOCKFILE_EXCLUSIVE_LOCK, 0, 1<<30, 0, &windows.Overlapped{Offset: 3 << 20}); err != nil {
		t.Fatal(err)
	}
	text, err := get(t, s.add("T", "", files), dir)
	if n := strings.Count(text, "Downloaded:"); err == nil || n != 300 {
		t.Errorf("%d of 300 others arrived, %v", n, err)
	}
}

// Windows drops dots and spaces at the end of a name and knows devices in every folder,
// unless it is told to take a path as it is.
func TestExactNames(t *testing.T) {
	dir := filepath.Join(write(t, t.TempDir(), map[string]string{"d/name": "name"}), "d")
	exact, share := `\\?\`+dir, `\\localhost\`+strings.Replace(dir, ":", "$", 1)
	for _, name := range []string{"name.", "name ", "aux.txt"} {
		if err := os.WriteFile(exact+`\`+name, []byte(name), 0o644); err != nil {
			t.Fatal(err)
		}
		defer os.Remove(exact + `\` + name)
	}
	t.Chdir(dir)
	paths := []string{dir, exact, dir + `\name.`, exact + `\name `, "name.", "aux.txt", dir + `\aux.txt`}
	if _, err := os.Stat(share); err == nil {
		paths = append(paths, share, share+`\name `, `\\?\UNC`+share[1:]+`\name.`)
	}
	for _, p := range paths {
		items, err := collect(t.Context(), []string{p}, &item{})
		if err != nil {
			t.Error(err)
		}
		for _, it := range items {
			name := filepath.Base(it.rel)
			if data, err := os.ReadFile(it.source); !it.dir && (err != nil || string(data) != name || len(items) == 1 && !strings.HasSuffix(p, name)) {
				t.Errorf("%s: %q has the contents of %q, %v", p, it.rel, data, err)
			}
		}
	}
	if _, err := collect(t.Context(), []string{"nul"}, &item{}); !errors.Is(err, fs.ErrNotExist) {
		t.Error("there is no file nul here:", err)
	}
}

// Some network drives report a failed write only when the file is closed.
func TestCloseFails(t *testing.T) {
	s := start(t)
	var f windows.Handle
	const protect = 2 // HANDLE_FLAG_PROTECT_FROM_CLOSE
	lock := inUse
	defer func() { inUse = lock }()
	inUse = func(file *os.File) bool {
		f = windows.Handle(file.Fd())
		if err := windows.SetHandleInformation(f, protect, protect); err != nil {
			t.Fatal(err)
		}
		return lock(file)
	}
	text, err := get(t, s.add("T", "", map[string]string{"f": "data"}), t.TempDir())
	windows.SetHandleInformation(f, protect, 0)
	windows.CloseHandle(f)
	if err == nil {
		t.Error("no error", text)
	}
}
