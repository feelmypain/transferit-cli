package main

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/term"
)

const filesAtOnce = 256 // enough to keep every connection busy with small files

var (
	stdout, stderr io.Writer = os.Stdout, os.Stderr
	stdin                    = bufio.NewReader(os.Stdin) // shared, because it reads ahead
	screen                   = terminal{live: term.IsTerminal(int(os.Stderr.Fd()))}
)

// each runs fn for 0 to n-1, starting them in this order, as many at once as fit into
// room, of which number i takes size(i). The first error stops the others and is returned.
func each(ctx context.Context, n, room int, size func(int) int, fn func(context.Context, int) error) error {
	ctx, stop := context.WithCancelCause(ctx)
	defer stop(nil)
	taken := make(chan struct{}, room)
	var running sync.WaitGroup
	for i := 0; i < n && ctx.Err() == nil; i++ {
		need := min(size(i), room)
		for range need {
			taken <- struct{}{}
		}
		running.Go(func() {
			if err := fn(ctx, i); err != nil {
				stop(err)
			}
			for range need {
				<-taken
			}
		})
	}
	running.Wait()
	return context.Cause(ctx)
}

func one(int) int { return 1 }

// weight is what a file takes of the room for filesAtOnce tiny ones. It keeps the bytes
// under way below 8 MiB, which fill the fastest line; more would clog it. Big files go one
// by one, with some small ones beside them.
func weight(size int64) int { return int(min(1+size/(8<<20/filesAtOnce), filesAtOnce*3/4)) }

// terminal keeps normal output and the progress line from tearing each other up.
type terminal struct {
	mu          sync.Mutex
	live        bool  // someone is watching
	total, done int64 // bytes in place, from this run or an earlier one
	moved       int64 // bytes this run transferred itself, for the speed
	start, last time.Time
	width       int          // of the progress line on screen, 0 if there is none
	complained  atomic.Int64 // when trouble last said something
}

// begin starts a new progress line.
func (t *terminal) begin(total int64) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.total, t.done, t.moved, t.start = total, 0, 0, time.Now()
}

// resize corrects the total.
func (t *terminal) resize(by int64) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.total += by
}

func (t *terminal) add(done, moved int64) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.done, t.moved = t.done+done, t.moved+moved
	if !t.live || time.Since(t.last) < 200*time.Millisecond && t.done < t.total {
		return
	}
	t.last = time.Now()
	total := max(t.total, t.done, 1) // a file may have grown since it was counted
	speed := float64(t.moved) / max(time.Since(t.start).Seconds(), 0.2)
	line := fmt.Sprintf("  %.1f%%  %s / %s  %s/s", 100*float64(t.done)/float64(total),
		readable(t.done), readable(total), readable(int64(speed)))
	if window, _, _ := term.GetSize(int(os.Stderr.Fd())); window > 0 { // some do not know their size
		line = line[:min(len(line), window-1)] // a longer one would take a new row every time
	}
	fmt.Fprintf(stderr, "\r%-*s", t.width, line)
	t.width = len(line)
}

// say prints a line of output.
func (t *terminal) say(format string, args ...any) error { return t.print(stdout, format, args) }

// warn prints a line for the user that is not part of the output.
func (t *terminal) warn(format string, args ...any) { t.print(stderr, format, args) }

// trouble says why nothing moves, but not over and over.
func (t *terminal) trouble(err error) {
	now, last := time.Now().Unix(), t.complained.Load()
	if now-last >= 10 && t.complained.CompareAndSwap(last, now) {
		t.warn("Trouble: %v. Still trying...", err)
	}
}

func (t *terminal) print(w io.Writer, format string, args []any) error {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.width > 0 {
		fmt.Fprintf(stderr, "\r%*s\r", t.width, "")
		t.width = 0
	}
	_, err := fmt.Fprintln(w, strings.Map(func(r rune) rune {
		if invisible(r) {
			return '_' // a name must not control the terminal or look like another line
		}
		return r
	}, fmt.Sprintf(format, args...)))
	return err
}

// reason drops the path from a file error, for messages that name the file anyway.
func reason(err error) error {
	var p *fs.PathError
	if errors.As(err, &p) {
		return p.Err
	}
	return err
}

func readable(n int64) string {
	if n < 1024 {
		return fmt.Sprintf("%d B", n)
	}
	v, unit := float64(n)/1024, 0
	for ; v >= 1024 && unit < 3; unit++ {
		v /= 1024
	}
	return fmt.Sprintf("%.1f %ciB", v, "KMGT"[unit])
}

// parse reads flags from anywhere on the command line and returns the other
// arguments. After "--" everything is an argument.
func parse(flags *flag.FlagSet, args []string) (rest []string, err error) {
	flags.SetOutput(io.Discard) // main reports errors and prints the help
	for len(args) > 0 && args[0] != "--" {
		n := 1
		if err = flags.Parse(args[:1]); err != nil && len(args) > 1 {
			n, err = 2, flags.Parse(args[:2]) // the next word may be the value it needs
		}
		if err != nil {
			return nil, err
		}
		rest, args = append(rest, flags.Args()...), args[n:]
	}
	return append(rest, args[min(1, len(args)):]...), nil
}

// prompt asks the user for one line. The question goes to stderr so that it stays
// visible when the output is redirected.
func prompt(ctx context.Context, question string, secret bool) (string, error) {
	fmt.Fprint(stderr, question)
	in := stdin // the read may outlive this call
	read := func() ([]byte, error) { return in.ReadBytes('\n') }
	if fd := int(os.Stdin.Fd()); secret && term.IsTerminal(fd) {
		state, err := term.GetState(fd)
		if err != nil {
			return "", err
		}
		defer fmt.Fprintln(stderr)    // Enter was not shown either
		defer term.Restore(fd, state) // even if an interrupt leaves the read waiting
		read = hidden(fd)
	}
	var line []byte
	var err error
	done := make(chan struct{})
	go func() {
		line, err = read()
		close(done)
	}()
	select {
	case <-done:
	case <-ctx.Done():
		return "", context.Cause(ctx)
	}
	line = bytes.TrimPrefix(bytes.TrimRight(line, "\r\n"), []byte("\ufeff")) // some shells begin with a byte order mark
	switch {
	case len(bytes.TrimSpace(line)) > 0:
		err = nil // the last line may lack its end
	case err == nil || errors.Is(err, io.EOF):
		err = errors.New("nothing was entered")
	}
	return string(line), err
}

// hidden makes a terminal stop showing what is typed and returns a function that reads a
// line from it.
var hidden = func(fd int) func() ([]byte, error) {
	return func() ([]byte, error) { return term.ReadPassword(fd) }
}
