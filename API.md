# The transfer.it protocol

What this program knows about the servers behind transfer.it. There is no official description: everything here comes
from watching the website and from experiments with the real servers in 2026, and it can change at any time.

transfer.it is a front end for MEGA. Commands are JSON, sent to a `/cs` address. File contents travel over separate
storage URLs. Names, keys and checksums are MEGA's.

| Host | Used for |
| --- | --- |
| `https://g.api.mega.co.nz` | sessions: `up`, `us0`, `us` |
| `https://bt7.api.mega.co.nz` | transfers: every other command |

## Commands

```http
POST /cs?id=<number>[&sid=<session>][&x=<transfer>[&pw=<password token>]]
Content-Type: application/json

[{"a":"xi","xh":"<transfer>"}]
```

- The body is an array of commands, the reply an array with one answer for each, in the same order. One request can carry
  many commands; this program sends up to 256.
- `sid` goes with commands that make or change a transfer. `x`, and `pw` if needed, goes with `f` and `g`, which read one.
- **`id` makes a request safe to repeat.** If the server has seen the same `id` with the same body, it sends the stored
  reply and does nothing twice. So use a new `id` for a new request and the old one to fetch a lost reply. Any number
  below 2^53 works; random ones cannot clash.
- **A session takes one request at a time.** A second one gets `-3` until the first is finished. Requests without `sid`
  may overlap.

### Errors

An answer that is a negative number is an error. If it concerns the whole request, the reply is the bare number, not
an array. Handles and storage answers can begin with `-` too, so check that all of it is a number.

| Number | Meaning |
| --- | --- |
| `-3`, `-4`, `-18` | busy, too many requests, unavailable for now: send the same request again |
| `-2` | invalid request, for `xr` an address the server does not like |
| `-5`, `-26` | wrong two-factor code, two-factor code needed |
| `-9` | not found: transfer unknown, expired or not closed yet; for `us`, wrong email address or password |
| `-11` | access denied, for example closing a transfer twice |
| `-14` | transfer password missing or wrong |
| `-15` | session no longer valid |

HTTP `408`, `429` and `5xx` pass, too, except `509` from a storage server: the traffic quota of this address is used up.

### Proof of work

HTTP `402` with the header `X-Hashcash: 1:<easiness>:<time>:<token>` is a demand for computing time, mostly before
logins. Send the same request again with `X-Hashcash: 1:<token>:<prefix>`, where `prefix` is four bytes in base64url
for which

```text
SHA-256(prefix || token[0:48] repeated 262144 times)
```

begins with a big-endian 32-bit number of at most `((easiness & 63) * 2 + 1) << ((easiness >> 6) * 7 + 3)`.

## Encoding and keys

- Binary values are base64url without padding.
- MEGA thinks in 32-bit words. Written as bytes, big-endian, they need no conversion at all, so this text only uses bytes.
- A link is `https://transfer.it/t/<transfer handle>`.
- Every file and folder is a node with a handle and a key. A folder's key is 16 random bytes. A file's key has 32 bytes:

| Bytes | Contents |
| --- | --- |
| 0–15 | encryption key XOR bytes 16–31 |
| 16–23 | nonce |
| 24–31 | checksum of the contents, see below |

- The keys of a transfer are not encrypted. Whoever may list it can read it, and so can the server.
- The attributes of a node are `MEGA` followed by JSON such as `{"n":"name.txt"}`, padded with zero bytes to a multiple of
  16 and encrypted with AES-128-CBC and a zero IV. The key is the folder's key, or bytes 0–15 XOR 16–31 of a file's key.

### Contents and checksum

An upload is encrypted with AES-128-CTR. The counter block for offset `pos` is the nonce followed by `pos / 16` as a
64-bit number.

The checksum is computed over the plain contents, in chunks of 128, 256, 384 KiB and so on up to 1 MiB, then always 1 MiB:

1. The MAC of a chunk is the last block of its AES-128-CBC encryption with the file's key. The IV is the nonce twice; the
   chunk is padded with zero bytes to a multiple of 16.
2. Encrypt all chunk MACs in a row with AES-128-CBC and a zero IV, and take the last block `m`.
3. The checksum is `m[0:4] XOR m[4:8]` followed by `m[8:12] XOR m[12:16]`.

An empty file has no chunks, so its checksum is zero. (Versions of this program from before 26 July 2026 got that
wrong, so it does not check empty files.)

### Transfer password

The server never sees the password, only `PBKDF2-HMAC-SHA256(password, salt, 100000 rounds, 32 bytes)`. The salt is the
last six bytes of the decoded transfer handle, three times over. This program ignores spaces around the password.

## Sessions

**Guest.** Make up a master key, a password key and a check value, 16 random bytes each.

| Command | Answer |
| --- | --- |
| `{"a":"up","k":ECB(password key, master key),"ts":check‖ECB(master key, check)}` | the handle of a new user |
| `{"a":"us","user":handle}` | `{"tsid":...,"k":...}` |

`tsid` is the session. It has 43 bytes; the last 16 have to be the first 16 encrypted with the master key.

**Account.** `{"a":"us0","user":email}` answers with the version `v` and salt `s` of the login. Derive a password key and a
proof from the password, then send `{"a":"us","user":email,"uh":proof}`, with `"mfa":"123456"` if there is a second factor.

| `v` | Password key and proof |
| --- | --- |
| 2 | first and last 16 bytes of `PBKDF2-HMAC-SHA512(password, s, 100000 rounds, 32 bytes)` |
| 1 | For accounts from before 2018. Password key: start with `93c467e37db0c7a4d1be3f810152cb56` and encrypt it 65536 times with every 16-byte piece of the password, zero-padded, as the key. Proof: XOR the 16-byte pieces of the lower-case email address, encrypt 16384 times with the password key, take bytes 0–3 and 8–11. |

Version 1 packs text as the old website did: four UTF-16 units to a 32-bit word, eight bits apart, so the upper half of a
character beyond Latin-1 is ORed into the one before it.

The answer has the master key `k`, encrypted with the password key; the private key `privk`, encrypted with the master
key; and the encrypted session `csid`. All of these use AES-128-ECB. `privk` consists of the numbers p, q, d and u, and
`csid` is one such number: two bytes with the length in bits, then the number. The session is in `csid^d mod p*q`,
written with leading zeros to the length of the modulus: skip one zero byte, or two if there are two, and take 43 bytes.

## Upload

| Step | Command | Answer |
| --- | --- | --- |
| 1. Create | `{"a":"xn","at":attributes,"k":folder key}` with attributes `{"t":unix time,"n":title}` | `[transfer handle, root folder handle]` |
| 2. Folder | `{"a":"xp","v":3,"t":parent,"n":[{"h":"xxxxxxxx","t":1,"a":attributes,"k":key}]}` | `{"f":[{"h":handle}]}` |
| 3. Upload URL | `{"a":"u","s":size,"ssl":2}` | `{"p":url}` |
| 4. Contents | `POST <url>/<offset>` with encrypted bytes | nothing, or the completion handle |
| 5. File | `{"a":"xp","v":3,"t":parent,"n":[{"h":completion handle,"t":0,"a":attributes,"k":key}]}` | `{"f":[{"h":handle}]}` |
| 6. Settings | `{"a":"xm","xh":transfer,"t":title,"m":message,"se":sender,"pw":password token,"e":seconds}` | `0` |
| 7. Recipient | `{"a":"xr","xh":transfer,"e":address,"s":unix time or 0}` | a number that is not negative |
| 8. Close | `{"a":"xc","xh":transfer}` | `0` |

- Contents may be sent in pieces, in any order and over several connections. Let them begin and end where chunks do; one
  can hold several chunks. The request that completes the file is answered with a 36-character handle, and repeating a
  request then gives it again. An empty file takes one empty `POST` to offset 0.
- A storage URL works for a limited time. If the server refuses a piece for good, ask for a new URL and start the file over.
  `u` names one of a few storage servers, so if one does not work, the next answer may lead to another.
- In `xm`, title and message are base64url, and everything but `xh` may be left out. The life of the link counts from
  closing; without `e`, a guest's transfer lives 90 days. The website offers more, or no end, to paying accounts only.
- The settings can be sent any time between creating and closing. A title can have 254 bytes before encoding, a message
  16384, an address 254. A longer title gets `-2`. For anything else that is longer, `xm` and `xr` answer `-3` for ever.
- `xr` always needs `s`: without it no mail is sent. With `0` it goes out after closing. The server accepts a time at
  which the link is long dead, and does not let it live longer for that.
- Until it is closed, a transfer cannot be opened by anyone (`-9`).

Other commands of the same session: `xd` deletes a transfer (`xh`), `xl` lists the transfers of the session with their
times of closing (`ct`) and expiry (`e`), `xrf` lists the recipients of one (`xh`).

## Download

| Step | Command | Answer |
| --- | --- | --- |
| 1. About | `{"a":"xi","xh":transfer}` | `t` title, `m` message (base64url), `pw` if it has a password, `size` `[bytes, files, folders, 0, 0]`, `z` and `zp`, see below |
| 2. List | `{"a":"f","c":1,"r":1}` | `{"f":[node, ...]}` |
| 3. URL | `{"a":"g","n":node,"g":1,"pt":1,"ssl":1}` | `{"g":url,"s":size}` |
| 4. Contents | `GET <url>` | the plain contents |

- A node has a handle `h`, the handle of its parent `p`, a type `t` (0 is a file), attributes `a`, a key `k`, and for files
  the size `s`. The folder without a parent is the transfer itself.
- `f` and `g` answer `-14` if the password is missing or wrong, so nothing else has to check it. (`xv` does, with `xh` and
  `pw`; it answers `1`.)
- The storage server decrypts the file. It honours `Range`. If the range ends behind the file, it sends what there is; if it
  *begins* there, it never answers.
- `GET /cs/g?x=<transfer>&n=<node>&fn=<name>[&pw=<token>]` on the API host redirects to the same URL, but only with the
  headers `Referer: https://transfer.it/t/<transfer>` and `Origin: https://transfer.it`. It takes a request for every
  file, so `g` in batches is much faster.

### The zip file

A few minutes after closing, the server has packed a transfer with more than one file into a zip
file. While it packs, `xi` shows the progress in `zp`, out of 65536; when it is done, the handle of the zip file is in `z`,
and `g` gives a URL for it. Entries are stored without compression as `<title>/<path>`, in alphabetical order, with
folders. A `/` inside a name becomes `%2f`, and a second file with the same name gets ` (1)`. With `Range` requests a client
can read the directory at the end and then many small files at once.

## Costs

Measured over a line of about 1 Gbit/s with a round trip of 18 ms:

- For every node, `u` takes the server 2 ms, `g` 4.5 ms and `xp` 8–11 ms, however many travel in one command or request.
  More sessions are slower, not faster. So an upload gets no further than about 100 small files a second. Downloads get
  around such a limit with the zip file.
- One stream downloads 128 MB with 730–950 Mbit/s, two streams with 430–880, four or more with 320–570.
- Uploads are fastest with four pieces of 2 MiB at once: 64 MB take 1.1 s, with sixteen pieces 1.3–2.1 s.
