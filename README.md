# transferit-cli

A command-line program that uploads files and folders to [transfer.it](https://transfer.it) and downloads them
from there. It works for guests and for MEGA accounts. It is not an official client.

## Quick start

Go 1.26.12 or newer builds it:

```bash
CGO_ENABLED=0 go build -trimpath -o transferit .
```

On Windows, use `go build -trimpath -o transferit.exe .`, and `.\transferit` instead of `./transferit` in what follows.

| Command | What it does |
| --- | --- |
| `./transferit https://transfer.it/t/HANDLE` | download into the current folder |
| `./transferit upload report.pdf photos/` | upload, prints a link |
| `./transferit upload --password SECRET --expire 7 report.pdf` | with a password, for a week |
| `./transferit account login --email me@example.com` | log in to a MEGA account once ... |
| `./transferit upload --account report.pdf` | ... and upload with it |

`transferit --help` lists every option. The command or the link comes first, options may stand anywhere behind it, and
after `--` everything is a path.

## Download

```text
transferit [download] LINK [--password PASS] [--out DIR]
```

| Option | Meaning | Default |
| --- | --- | --- |
| `--password PASS` | password of the link | asked for if needed |
| `--out DIR` | folder to download into, made if missing | current folder |

- A transfer of one file goes straight into the folder. Everything else goes into a subfolder named after the
  transfer, with its folders, including empty ones.
- **Every file is checked** against the checksum in the transfer before it gets its name. Until then it is called
  `NAME.part`.
- **An interrupted download continues** where it stopped when you run the same command again. Files that are already
  there and pass the check are skipped. A file with other contents is replaced once the new one is complete.
- Lost connections and busy servers are retried until nothing has moved for five minutes; files that have to wait come
  last. A file that fails does not keep the others from arriving; the exit code is then 1.
- Names are made safe for every system: characters such as `:` or `?` become `_`, and Windows device names get a `_` in
  front. If two files would end up with one name (`Readme.md` and `README.md`), the second becomes `README (1).md`,
  and the program says so. Folders with the same name are merged.

## Upload

```text
transferit upload [options] FILE_OR_DIR...
```

| Option | Meaning | Default |
| --- | --- | --- |
| `--title TEXT` | title of the transfer, up to 254 bytes | name of the single file or folder, or the time |
| `--message TEXT` | message to show with it, up to 16 KiB | none |
| `--from EMAIL` | your address, shown to the recipients | none |
| `--password PASS` | password that the link will need | none |
| `--expire DAYS` | `7`, `30`, `90`, or `0` to leave it to the server (90 days for guests) | `90` |
| `--to EMAILS` | addresses to mail the link to, separated by commas | nobody |
| `--send-at TIME` | when to mail it: Unix seconds or `2030-01-31T09:00:00Z` | at once |
| `--upload-workers N` | parts of a file to send at once, 1 to 16; with `1` the files go one by one, too | `4` |
| `--account` | use your MEGA account instead of a guest session | off |
| `--account-email EMAIL` | log in to this account | the saved one |
| `--account-password PASS` | password for that login | the saved one, or asked for |
| `--account-mfa CODE` | two-factor code for that login | asked for if needed |
| `--save-account-password` | keep the password in the config file | off |

Any of the last four implies `--account`.

- Folders keep their structure, including empty folders. Several files and folders go side by side into one transfer.
- Files are encrypted before they leave your computer.
- Symbolic links and special files are refused before anything is sent. A file that cannot be read, or that keeps
  changing, is left out: the link works for the rest, but nobody is mailed and the exit code is 1.
- Lost connections and busy servers are retried for five minutes, silent ones for up to half an hour. Then a file goes to
  another storage server, and after the third the upload fails.
- Nobody can open the link before the program prints it. If you press Ctrl-C or the upload fails, the unfinished transfer
  is deleted. An upload cannot be continued later.
- `--send-at` must lie before the transfer expires. If an address gets no mail, the link works all the same, and the exit
  code is 1.

## MEGA account

```text
transferit account login [--email EMAIL] [--password PASS] [--mfa CODE] [--save-password] [--no-save]
transferit account status
transferit account logout
```

`login` asks for whatever is missing and saves the session, not the password, for `upload --account`. When the session
ends, the next upload asks for the password again, unless you saved it with `--save-password`. A later login to the same
account keeps a saved password; `--save-password=false` or `logout` removes it. `--no-save` only checks the login. An upload
that has to log in saves its session, too, but one with a different `--account-email` leaves the saved account alone,
unless you add `--save-account-password`.

| System | Config file |
| --- | --- |
| Linux, BSD | `~/.config/transferit-cli/config.json` (or below `$XDG_CONFIG_HOME`) |
| macOS | `~/Library/Application Support/transferit-cli/config.json` |
| Windows | `%AppData%\transferit-cli\config.json` |

The file holds the session and, if you asked for that, the password as **plain text**. Whoever can read it can use the
account. It is created with mode `0600`; on Windows it has the permissions of `%AppData%`.

## Scripts

- Results go to stdout: a line for every file and `Link: https://transfer.it/t/...` at the end of an upload. Progress,
  questions, warnings and errors go to stderr; progress only if that is a terminal.
- Questions are answered from stdin, so `echo "$PASS" | transferit LINK` works.
- Exit codes: `0` all done, `1` something failed or is missing, `2` called without arguments.
- `HTTPS_PROXY` and `NO_PROXY` are respected.

## If something goes wrong

| Message | What to do |
| --- | --- |
| `there is no such transfer` | The link is mistyped or expired, or its upload is still running. |
| `invalid transfer password` | Check the spelling, and quote the password for your shell. |
| `the transfer quota of this network is used up` | MEGA limits traffic per address. Wait, then run the command again. |
| `N of M items failed` | The reasons are above that line. Run the command again; it only fetches what is missing. |
| `special file is not supported` | The folder contains a symbolic link or a device. Upload its target instead. |
| `config.json is not readable` | If it is damaged, `transferit account logout` removes it. |

transfer.it has no official API. If the website changes its protocol, this program may need an update. Over a VPN, the
website sometimes refuses downloads that work here.

## Security

- Passwords on the command line can show up in the shell history and in the list of processes. For downloads and accounts,
  leave the option out to be asked, or use stdin. `upload` does not ask: without `--password` the link needs none.
- Whoever has the link, and the password if there is one, can download the files. transfer.it can decrypt them too: it
  serves them decrypted.
- Downloads never leave the target folder, whatever names a transfer contains and wherever links in it lead.

## Development

`go test ./...` needs no network: the tests run the whole program against a fake server, which is in `fake_test.go`.
[`API.md`](API.md) describes the protocol.
