package main

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"time"
)

func runAccount(ctx context.Context, args []string) error {
	var who login
	noSave, forget := false, false
	flags := flag.NewFlagSet("account", flag.ContinueOnError)
	flags.StringVar(&who.email, "email", "", "")
	flags.StringVar(&who.password, "password", "", "")
	flags.StringVar(&who.mfa, "mfa", "", "")
	flags.BoolVar(&who.keep, "save-password", false, "")
	flags.BoolVar(&noSave, "no-save", false, "")
	args, err := parse(flags, args)
	if err != nil {
		return err
	}
	flags.Visit(func(f *flag.Flag) { forget = forget || f.Name == "save-password" && !who.keep })
	path, err := configPath()
	switch {
	case len(args) == 0 || args[0] == "help":
		return flag.ErrHelp
	case err != nil:
		return err
	case len(args) > 1 || args[0] != "login" && flags.NFlag() > 0:
		return fmt.Errorf("account %s takes no arguments", args[0])
	case args[0] == "logout":
		return forgetAccount(path)
	case args[0] == "status":
		return showAccount(path)
	case args[0] != "login":
		return fmt.Errorf("unknown account command %q", args[0])
	case noSave && who.keep:
		return errors.New("--save-password and --no-save exclude each other")
	}

	saved, err := loadAccount()
	if err != nil {
		return err
	}
	who.email = cmp.Or(strings.TrimSpace(who.email), saved.Email)
	sid, err := who.signIn(ctx, "")
	if err != nil {
		return err
	}
	screen.say("Login OK for %s.", who.email)
	if noSave {
		return nil
	}
	if saved, err = loadAccount(); err != nil { // again, in case it changed at the prompt
		return err
	}
	if forget {
		saved.Password = ""
	}
	if err := who.save(sid, saved); err != nil {
		return err
	}
	screen.say("Saved account session to %s.", path)
	if who.keep {
		screen.say("Saved account password too. Protect the config file as an account credential.")
	}
	return nil
}

func showAccount(path string) error {
	saved, err := loadAccount()
	if err != nil {
		return err
	}
	screen.say("Config: %s", path)
	if saved.Email == "" {
		screen.say("No saved MEGA account.")
		return nil
	}
	screen.say("Email: %s", saved.Email)
	screen.say("Saved session: %t", saved.SID != "")
	screen.say("Saved password: %t", saved.Password != "")
	if saved.UpdatedAt != "" {
		screen.say("Updated: %s", saved.UpdatedAt)
	}
	return nil
}

// login is what the user told us about an account.
type login struct {
	email, password, mfa string
	keep                 bool // save the password too
}

// session returns a session to upload with: the saved one if it fits and need not be
// fresh, otherwise a new one.
func (l *login) session(ctx context.Context, fresh bool) (sid string, err error) {
	saved, err := loadAccount()
	if err != nil {
		return "", err
	}
	l.email = cmp.Or(strings.TrimSpace(l.email), saved.Email)
	same := strings.EqualFold(l.email, saved.Email)
	if same && saved.SID != "" && l.password == "" && !fresh {
		if l.keep && saved.Password == "" {
			screen.warn("The password is only saved when a login is needed. To save it anyway, use account login --save-password.")
		}
		screen.say("Using saved MEGA account session for %s.", saved.Email)
		return saved.SID, nil
	}
	spare := ""
	if same {
		spare = saved.Password
	}
	if sid, err = l.signIn(ctx, spare); err != nil {
		return "", err
	}
	// Another account stays saved unless the user wants this one saved, and an account
	// that was removed in the meantime stays removed.
	now, err := loadAccount()
	if err == nil && (l.keep || now.Email == saved.Email && (same || saved.Email == "")) {
		err = l.save(sid, now)
	}
	if err != nil {
		screen.warn("Could not save the session: %v", err)
	}
	screen.say("Using MEGA account session for %s.", l.email)
	return sid, nil
}

// signIn opens a session, asking for whatever is missing. spare is a saved password.
func (l *login) signIn(ctx context.Context, spare string) (string, error) {
	if l.email == "" {
		var err error
		if l.email, err = prompt(ctx, "MEGA account email: ", false); err != nil {
			return "", err
		}
	}
	l.email = strings.ToLower(strings.TrimSpace(l.email))
	l.password = cmp.Or(l.password, spare)
	for {
		if l.password == "" {
			var err error
			if l.password, err = prompt(ctx, "MEGA password for "+l.email+": ", true); err != nil {
				return "", err
			}
		}
		screen.say("Logging in to MEGA account %s...", l.email)
		sid, err := l.open(ctx)
		switch code := codeOf(err); {
		case code == codeNotFound && l.password == spare:
			screen.warn("The saved password is no longer right.")
			l.password, spare = "", ""
		case code == codeNotFound:
			return "", errors.New("wrong email address or password")
		case code == codeNeedsMFA && l.mfa == "":
			if l.mfa, err = prompt(ctx, "Two-factor code: ", false); err != nil {
				return "", fmt.Errorf("this account needs a two-factor code: %w", err)
			}
		case code == codeNeedsMFA || code == codeWrongMFA:
			return "", errors.New("wrong two-factor code")
		default:
			return sid, err
		}
	}
}

// open does the actual login.
func (l *login) open(ctx context.Context) (string, error) {
	api := newClient(ctx, megaAPI, "", 1)
	var method struct {
		V int
		S string
	}
	if err := api.do(ctx, map[string]any{"a": "us0", "user": l.email}, &method); err != nil {
		return "", err
	}
	var key []byte
	var proof string
	var err error
	switch method.V {
	case 0, 1:
		key, proof = loginKeyV1(l.email, l.password)
	case 2:
		key, proof, err = loginKeyV2(l.password, method.S)
	default:
		err = fmt.Errorf("this account uses an unknown login method (version %d)", method.V)
	}
	if err != nil {
		return "", err
	}
	command := map[string]any{"a": "us", "user": l.email, "uh": proof}
	if code := strings.Join(strings.Fields(l.mfa), ""); code != "" { // some apps show it with a gap
		command["mfa"] = code
	}
	var answer struct{ K, CSID, PrivK, TSID string }
	if err := api.do(ctx, command, &answer); err != nil {
		return "", err
	}
	sealed, err := decode64(answer.K)
	if err != nil || len(sealed) != 16 {
		return "", errBadSession
	}
	master := ecb(newAES(key).Decrypt, sealed)
	if answer.TSID != "" {
		return openTSID(answer.TSID, master)
	}
	return openCSID(answer.CSID, answer.PrivK, master)
}

// guestSession opens a session without an account, by making up a user.
func guestSession(ctx context.Context) (string, error) {
	api := newClient(ctx, megaAPI, "", 1)
	password, master, check := randomBytes(16), randomBytes(16), randomBytes(16)
	var user string
	err := api.do(ctx, map[string]any{"a": "up", "k": encode64(ecb(newAES(password).Encrypt, master)),
		"ts": encode64(append(check, ecb(newAES(master).Encrypt, check)...))}, &user)
	var answer struct{ TSID string }
	if err == nil {
		err = api.do(ctx, map[string]any{"a": "us", "user": user}, &answer)
	}
	if err != nil {
		return "", err
	}
	screen.say("Using anonymous MEGA/transfer.it session.")
	return openTSID(answer.TSID, master)
}

// account is what the config file remembers.
type account struct {
	Email     string `json:"email,omitempty"`
	Password  string `json:"password,omitempty"`
	SID       string `json:"sid,omitempty"`
	UpdatedAt string `json:"updated_at,omitempty"`
}

type config struct {
	Version int     `json:"version"`
	Account account `json:"account"`
}

func configPath() (string, error) {
	dir, err := os.UserConfigDir()
	if err != nil {
		home, homeErr := os.UserHomeDir()
		if homeErr != nil {
			return "", err
		}
		dir = filepath.Join(home, ".config")
	}
	path := filepath.Join(dir, "transferit-cli", "config.json")
	// It may be a link, which an os.Root would not follow. After a logout it leads nowhere.
	if real, err := filepath.EvalSymlinks(path); err == nil {
		path = real
	} else if target, err := os.Readlink(path); err == nil {
		if !filepath.IsAbs(target) {
			target = filepath.Join(filepath.Dir(path), target)
		}
		path = target
	}
	return path, nil
}

func loadAccount() (account, error) {
	var c config
	path, err := configPath()
	if err != nil {
		return c.Account, err
	}
	root, err := os.OpenRoot(filepath.Dir(path)) // on Windows, only this lets another run replace the file meanwhile
	if err == nil {
		defer root.Close()
		var data []byte
		if data, err = root.ReadFile(filepath.Base(path)); err == nil {
			err = json.Unmarshal(data, &c)
		}
		if err != nil {
			err = fmt.Errorf("%s is not readable (%w); if it is damaged, account logout removes it", path, reason(err))
		}
	}
	if errors.Is(err, fs.ErrNotExist) {
		return account{}, nil
	}
	return c.Account, err
}

// save remembers a session. The password goes along if the user wants that, or did so
// before for the same account.
func (l *login) save(sid string, before account) error {
	c := config{1, account{Email: l.email, SID: sid, UpdatedAt: time.Now().UTC().Format(time.RFC3339)}}
	if l.keep || before.Password != "" && strings.EqualFold(before.Email, l.email) {
		c.Account.Password = l.password
	}
	data, _ := json.MarshalIndent(c, "", "  ")
	path, err := configPath()
	if err == nil {
		err = os.MkdirAll(filepath.Dir(path), 0o700)
	}
	if err != nil {
		return err
	}
	root, err := os.OpenRoot(filepath.Dir(path))
	if err != nil {
		return err
	}
	defer root.Close()
	temporary := ".config-" + encode64(randomBytes(9)) + ".tmp"
	defer root.Remove(temporary)
	if err = root.WriteFile(temporary, append(data, '\n'), 0o600); err == nil {
		err = root.Rename(temporary, filepath.Base(path))
	}
	if err != nil {
		err = fmt.Errorf("%s cannot be replaced: %w", path, err)
	}
	return err
}

func forgetAccount(path string) error {
	left, _ := fs.Glob(os.DirFS(filepath.Dir(path)), ".config-*.tmp") // from a save that was cut short
	for _, name := range left {
		if err := os.RemoveAll(filepath.Join(filepath.Dir(path), name)); err != nil {
			return err
		}
	}
	err := os.Remove(path)
	if errors.Is(err, fs.ErrNotExist) {
		screen.say("No saved MEGA account.")
		return nil
	}
	if err == nil {
		screen.say("Removed saved account config: %s", path)
	}
	return err
}
