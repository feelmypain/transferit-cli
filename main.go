// Command transferit uploads files to transfer.it and downloads them from there.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"path/filepath"
	"regexp"
	"strings"
	"syscall"
	"time"
)

// The API hosts are variables so that tests can run against a local server.
var (
	megaAPI     = "https://g.api.mega.co.nz"   // accounts and sessions
	transferAPI = "https://bt7.api.mega.co.nz" // everything about transfers
)

// linkPattern finds a transfer link in a text, with or without the https://.
var linkPattern = regexp.MustCompile("(?i)(?:^|[\\s<(\"'`])(?:(?:https?:)?//)?(?:www\\.)?transfer\\.it(?::\\d+)?/(?:[^\\s?#]*/)??t/([A-Za-z0-9_-]+)")

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	context.AfterFunc(ctx, stop) // the first Ctrl-C winds things up, a second one kills
	if len(os.Args) < 2 {
		fmt.Fprint(os.Stderr, usage())
		os.Exit(2)
	}
	if err := run(ctx, os.Args[1:]); err != nil {
		screen.warn("error: %v", err)
		os.Exit(1)
	}
}

func run(ctx context.Context, args []string) error {
	ctx, stop := context.WithCancel(ctx)
	defer background.Wait() // nothing goes on when the run is over
	defer stop()
	var err error
	switch cmd := args[0]; {
	case cmd == "download":
		err = runDownload(ctx, args[1:])
	case cmd == "upload":
		err = runUpload(ctx, args[1:])
	case cmd == "account":
		err = runAccount(ctx, args[1:])
	case cmd == "help" || cmd == "-h" || cmd == "--help":
		err = flag.ErrHelp
	case strings.Contains(cmd, "://") || linkPattern.MatchString(cmd):
		err = runDownload(ctx, args)
	default:
		err = fmt.Errorf("unknown command %q", cmd)
	}
	if errors.Is(err, flag.ErrHelp) {
		fmt.Fprint(stdout, usage())
		return nil
	}
	return err
}

func usage() string {
	config, _ := configPath()
	return fmt.Sprintf(`Usage:
  %[1]s <transfer.it-url> [--password PASS] [--out DIR]
  %[1]s download <transfer.it-url> [--password PASS] [--out DIR]
  %[1]s upload [options] FILE_OR_DIR [FILE_OR_DIR...]
  %[1]s account login [--email EMAIL] [--password PASS] [--mfa CODE] [--save-password] [--no-save]
  %[1]s account status
  %[1]s account logout

Upload options:
  --title TEXT              transfer title; defaults to the file name or a timestamp
  --message TEXT            transfer message
  --from EMAIL              your email, shown to the recipients
  --password PASS           protect the link with a password
  --expire DAYS             7, 30, 90, or 0 to leave it to the server; default 90
  --to EMAILS               comma-separated addresses that get the link by mail
  --send-at TIME            when to mail them, as Unix seconds or RFC3339; default now
  --account                 upload with your MEGA account instead of as a guest
  --account-email EMAIL     log in to this account (implies --account, as do the next three)
  --account-password PASS   password for that login; prompted if needed
  --account-mfa CODE        two-factor code for that login
  --save-account-password   save the password in the config file for later logins
  --upload-workers N        parts of a file to send at once, 1 to %[2]d; default 4
                            (1 also sends the files one by one)

Account options:
  --email EMAIL             MEGA account email; default is the saved one, or else prompted
  --password PASS           MEGA account password; prompted if omitted
  --mfa CODE                two-factor code; prompted if the account needs one
  --save-password           save the password in the config file for later logins
  --no-save                 only check the login, save nothing

The session is saved in %[3]s

Examples:
  %[1]s https://transfer.it/t/TRANSFER_HANDLE --password YOUR_LINK_PASSWORD
  %[1]s account login --email user@example.com --save-password
  %[1]s upload --title "Big test" --message "hello" --expire 7 ./file.bin
  %[1]s upload --account --title "Account upload" ./file.bin
  %[1]s upload --to a@example.com,b@example.com --from me@example.com --send-at %[4]s ./file.bin
`, filepath.Base(os.Args[0]), connections, config, time.Now().AddDate(0, 0, 7).UTC().Format(time.RFC3339))
}
