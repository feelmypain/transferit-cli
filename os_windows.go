package main

import (
	"os"
	"regexp"
	"unicode/utf8"
	"unsafe"

	"golang.org/x/sys/windows"
)

func init() {
	inUse = func(f *os.File) bool {
		far := &windows.Overlapped{OffsetHigh: 1 << 30} // a locked byte of the contents could not be read
		mode := uint32(windows.LOCKFILE_EXCLUSIVE_LOCK | windows.LOCKFILE_FAIL_IMMEDIATELY)
		return windows.LockFileEx(windows.Handle(f.Fd()), mode, 0, 1, 0, far) == windows.ERROR_LOCK_VIOLATION
	}

	// Unlike term.ReadPassword, this takes back whole characters, and what was pasted
	// behind the line stays there for the next question.
	hidden = func(fd int) func() ([]byte, error) {
		err := windows.SetConsoleMode(windows.Handle(fd), windows.ENABLE_PROCESSED_INPUT)
		return func() (line []byte, _ error) {
			for b := make([]byte, 1); err == nil; {
				if _, err = os.Stdin.Read(b); err != nil {
					break
				}
				switch c := b[0]; {
				case c == '\r':
					return line, nil
				case c == '\b' || c == 0x7f:
					_, size := utf8.DecodeLastRune(line)
					line = line[:len(line)-size]
				case c >= ' ':
					line = append(line, c)
				}
			}
			return line, err
		}
	}

	// A Git Bash window may be a pipe with a special name instead of a console.
	var pipe struct {
		size uint32
		name [windows.MAX_PATH]uint16
	}
	windows.GetFileInformationByHandleEx(windows.Handle(os.Stderr.Fd()), windows.FileNameInfo, (*byte)(unsafe.Pointer(&pipe)), uint32(unsafe.Sizeof(pipe)))
	window := regexp.MustCompile(`^\\(cygwin|msys)-\w+-pty`)
	screen.live = screen.live || window.MatchString(windows.UTF16ToString(pipe.name[:]))
}
