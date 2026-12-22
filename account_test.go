package main

import (
	"crypto/rand"
	"crypto/rsa"
	"encoding/base64"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

// signUp adds an account to the server. Its session id starts with a zero byte, which one
// in 256 does.
func (s *fake) signUp(t *testing.T, email, password string) *fakeAccount {
	key, err := rsa.GenerateKey(rand.Reader, 1024)
	if err != nil {
		t.Fatal(err)
	}
	a := &fakeAccount{version: 2, secret: refPasswordKey(password), master: randomBytes(16), key: key, sid: append([]byte{0}, randomBytes(42)...)}
	s.accounts[email] = a
	return a
}

// saved returns the config file, after an optional change.
func saved(t *testing.T, change ...string) string {
	t.Helper()
	path, err := configPath()
	if err != nil {
		t.Fatal(err)
	}
	data, _ := os.ReadFile(path)
	if len(change) > 0 {
		data = []byte(strings.NewReplacer(change...).Replace(string(data)))
		if err := os.WriteFile(path, data, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return string(data)
}

func TestAccount(t *testing.T) {
	s := start(t)
	s.signUp(t, "me@example.com", "hunter2 ")
	s.signUp(t, "other@example.com", "other").mfa = "123456"
	s.signUp(t, "new@example.com", "new").version = 3
	old := s.signUp(t, "old@example.com", "")
	key, proof := loginKeyV1("old@example.com", "veteran") // see TestKnownAnswers
	old.version, old.secret = 1, append(key, dec64(proof)...)
	file := filepath.Join(write(t, t.TempDir(), map[string]string{"f": "x"}), "f")
	t.Cleanup(func() { must(t, "account", "logout") })

	// Every step depends on what the ones before it saved.
	for _, c := range []struct{ name, input, args, output, fails, config string }{
		{"nothing saved", "", "account status", "No saved MEGA account", "", ""},
		{"nothing to forget", "", "account logout", "No saved MEGA account", "", ""},
		{"no credentials", "", "account login", "", "nothing was entered", ""},
		{"blank address", " \nhunter2 \n", "account login", "", "nothing was entered", ""},
		{"wrong password", "wrong\n", "account login --email me@example.com", "", "wrong email address or password", ""},
		{"unknown method", "", "account login --email new@example.com --password new", "", "unknown login method", ""},
		{"old account", "", "account login --email old@example.com --password veteran --no-save", "Login OK", "", ""},
		{"only a check", "hunter2 \n", "account login --email me@example.com --no-save", "Login OK", "", ""},
		{"contradiction", "", "account login --no-save --save-password", "", "exclude", ""},
		{"asked for everything", " ME@Example.com\nhunter2 \n", "account login", "Saved account session", "", `"email": "me@example.com"`},
		{"status", "", "account status", "Saved session: true\nSaved password: false\nUpdated: 2", "", ""},
		{"saved session", "", "upload --account f", "saved MEGA account session for me@example.com", "", ""},
		{"no password to save", "", "upload --account --save-account-password f", "only saved when a login is needed", "", "!password"},
		{"a guest", "", "upload f", "anonymous", "", "me@example.com"},
		{"another account for once", "", "upload --account-email other@example.com --account-password other --account-mfa 123456 f",
			"session for other@example.com", "", "me@example.com"},
		{"a blank address is none", "", "account login --email _ --password hunter2_", "Login OK for me@example.com", "", ""},
		{"password saved", "", "account login --password hunter2_ --save-password", "Saved account password", "", `"password": "hunter2 "`},
		{"password kept", "hunter2 \n", "account login", "Saved account session", "", `"password": "hunter2 "`},
		{"password dropped", "hunter2 \n", "account login --save-password=false", "Saved account session", "", "!password"},
		{"two factors", "other\n123 456\n", "account login --email other@example.com", "Login OK", "", `"email": "other@example.com"`},
		{"wrong code", "", "account login --password other --mfa 1", "", "wrong two-factor code", "other@example.com"},
		{"logged out", "", "account logout", "Removed", "", "!other"},
		{"flags alone mean the account", "", "upload --account-email me@example.com --account-password hunter2_ --save-account-password f",
			"MEGA account session for me@example.com", "", `"password": "hunter2 "`},
		{"even if they are empty", "", "upload --account-email= f", "saved MEGA account session for me@example.com", "", ""},
		{"or say no", "", "upload --save-account-password=false f", "saved MEGA account session for me@example.com", "", ""},
		{"another account has another password", "other\n123456\n", "account login --email other@example.com", "Login OK", "", "!password"},
	} {
		args := strings.Fields(c.args)
		for i, a := range args {
			if args[i] = strings.ReplaceAll(a, "_", " "); a == "f" {
				args[i] = file
			}
		}
		out, errs, err := cli(t.Context(), c.input, args...)
		if (err != nil) != (c.fails != "") || err != nil && !strings.Contains(err.Error(), c.fails) || !strings.Contains(out+errs, c.output) {
			t.Errorf("%s: %v\n%s%s", c.name, err, out, errs)
		}
		text, unwanted := strings.CutPrefix(c.config, "!")
		if text != "" && strings.Contains(saved(t), text) == unwanted {
			t.Errorf("%s: saved %s", c.name, saved(t))
		}
	}

	path, _ := configPath()
	if info, err := os.Stat(path); err != nil || runtime.GOOS != "windows" && info.Mode().Perm() != 0o600 {
		t.Error(info, err)
	}
	for _, a := range s.accounts {
		if strings.Contains(saved(t), base64.RawURLEncoding.EncodeToString(a.master)) {
			t.Error("the master key got saved")
		}
	}
}

// A saved session that has ended is replaced on the way.
func TestSessionEnded(t *testing.T) {
	s := start(t)
	me := s.signUp(t, "me@example.com", "old")
	file := filepath.Join(write(t, t.TempDir(), map[string]string{"f": "x"}), "f")
	t.Cleanup(func() { must(t, "account", "logout") })
	must(t, "account", "login", "--email", "me@example.com", "--password", "old", "--save-password")

	expire := func() { saved(t, `"sid": "`, `"sid": "x`) }
	expire()
	if out := must(t, "upload", "--account", file); !strings.Contains(out, "rejected") || strings.Contains(saved(t), `"sid": "x`) {
		t.Error(out, saved(t))
	}
	expire()
	me.secret = refPasswordKey("new")
	out, errs, err := cli(t.Context(), "new\n", "upload", "--account", file)
	if err != nil || !strings.Contains(errs, "saved password is no longer right") || !strings.Contains(saved(t), `"password": "new"`) {
		t.Error(err, out, errs, saved(t))
	}
	must(t, "account", "login", "--password", "new", "--save-password=false")
	expire()
	out, errs, err = cli(t.Context(), "new\n", "upload", "--account", "--save-account-password", file)
	if err != nil || !strings.Contains(saved(t), `"password": "new"`) {
		t.Error(err, out, errs, saved(t))
	}
	expire()
	me.mfa = "42"
	if out, errs, err := cli(t.Context(), "42\n", "upload", "--account", file); err != nil {
		t.Error(err, out, errs)
	}
	me.sid[0]++ // a server that does not know the session it has just given out
	if _, _, err := cli(t.Context(), "42\n", "upload", "--account", file); err == nil {
		s.sessions = map[string]*fakeSession{}
	}
}

func TestDamagedConfig(t *testing.T) {
	s := start(t)
	s.signUp(t, "me@example.com", "pass")
	path, _ := configPath()
	os.MkdirAll(filepath.Dir(path), 0o700)
	write(t, filepath.Dir(path), map[string]string{"config.json": "{", ".config-abc.tmp": "secret"})
	path, _ = configPath() // which may look different once it exists
	login := []string{"account", "login", "--email", "me@example.com", "--password", "pass"}
	if _, _, err := cli(t.Context(), "", login...); err == nil || !strings.Contains(err.Error(), path) || !strings.Contains(err.Error(), "account logout") {
		t.Error(err)
	}
	must(t, "account", "logout")
	if left := read(t, filepath.Dir(path)); len(left) > 0 {
		t.Error("left:", left)
	}
	s.fault = func(_ string, _ int, what string) *fault {
		if what == "us" {
			write(t, filepath.Dir(path), map[string]string{"config.json": "{"})
		}
		return nil
	}
	file := filepath.Join(write(t, t.TempDir(), map[string]string{"f": "x"}), "f")
	_, errs, err := cli(t.Context(), "", "upload", "--account-email", "me@example.com", "--account-password", "pass", file)
	if err != nil || !strings.Contains(errs, "Could not save the session") { // the login was good all the same
		t.Error(err, errs)
	}
	s.fault = nil
	must(t, "account", "logout")
	must(t, login...)
	os.Chmod(path, 0o400)               // cannot be replaced on Windows
	os.Chmod(filepath.Dir(path), 0o500) // nor in this folder elsewhere
	if _, _, err := cli(t.Context(), "", login...); err != nil && !strings.Contains(err.Error(), path) {
		t.Error(err)
	}
	if left := read(t, filepath.Dir(path)); len(left) != 1 {
		t.Error("left:", left)
	}
	os.Chmod(filepath.Dir(path), 0o700)
	must(t, "account", "logout")
}

// Without the usual variables the config file goes to the home folder, if there is one.
func TestConfigPath(t *testing.T) {
	home := t.TempDir()
	for name, value := range map[string]string{"APPDATA": "", "XDG_CONFIG_HOME": "not/absolute", "HOME": home, "USERPROFILE": home} {
		t.Setenv(name, value)
	}
	if out := must(t, "account", "status"); !strings.Contains(out, home) {
		t.Error(out)
	}
	t.Setenv("HOME", "")
	t.Setenv("USERPROFILE", "")
	if out, _, err := cli(t.Context(), "", "account", "logout"); err == nil {
		t.Error(out)
	}
	must(t, "help")
}

// The config file may be a link to a place outside its folder.
func TestLinkedConfig(t *testing.T) {
	s := start(t)
	s.signUp(t, "me@example.com", "pass")
	link, _ := configPath()
	real := filepath.Join(write(t, t.TempDir(), map[string]string{"mine.json": "{}"}), "mine.json")
	os.MkdirAll(filepath.Dir(link), 0o700)
	defer os.Remove(link)
	near, _ := filepath.Rel(filepath.Dir(link), real)
	for _, to := range []string{real, "", near, ""} { // after a logout, the link leads nowhere
		if to != "" {
			os.Remove(link)
			if err := os.Symlink(to, link); err != nil {
				t.Skip(err)
			}
		}
		must(t, "account", "login", "--email", "me@example.com", "--password", "pass")
		if data, _ := os.ReadFile(real); !strings.Contains(string(data), "me@example.com") {
			t.Errorf("saved %q", data)
		}
		if out := must(t, "account", "status"); !strings.Contains(out, "Saved session: true") {
			t.Error(out)
		}
		must(t, "account", "logout")
		if _, err := os.Stat(real); err == nil {
			t.Error("the session is still there")
		}
		if out := must(t, "account", "status"); !strings.Contains(out, "No saved MEGA account") {
			t.Error(out)
		}
	}
}

// A save that ends while a logout is at work takes its temporary file away.
func TestLogoutWhileSaving(t *testing.T) {
	path, _ := configPath()
	files := map[string]string{}
	for i := range 200 {
		files[fmt.Sprintf(".config-%d.tmp", 100+i)] = "secret"
	}
	dir := write(t, filepath.Dir(path), files)
	go func() {
		for _, err := os.Stat(filepath.Join(dir, ".config-100.tmp")); err == nil; {
			_, err = os.Stat(filepath.Join(dir, ".config-100.tmp")) // until the logout has begun
		}
		os.Rename(filepath.Join(dir, ".config-299.tmp"), path)
	}()
	must(t, "account", "logout")
	same(t, read(t, dir), nil)
}
