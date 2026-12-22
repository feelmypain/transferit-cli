package main

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/pbkdf2"
	"crypto/rand"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/subtle"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"math/big"
	"slices"
	"strings"
	"unicode/utf16"
)

const (
	partSize  = 2 << 20 // most bytes in one request
	chunkStep = 128 << 10
	chunkMax  = 1 << 20
)

func encode64(b []byte) string { return base64.RawURLEncoding.EncodeToString(b) }

var toURL64 = strings.NewReplacer("+", "-", "/", "_", "=", "")

// decode64 takes both base64 alphabets, with or without padding.
func decode64(s string) ([]byte, error) {
	return base64.RawURLEncoding.DecodeString(toURL64.Replace(s))
}

func randomBytes(n int) []byte {
	b := make([]byte, n)
	rand.Read(b) // never fails
	return b
}

// newAES makes a cipher from a key that is known to have 16 bytes.
func newAES(key []byte) cipher.Block {
	block, err := aes.NewCipher(key)
	if err != nil {
		panic(err)
	}
	return block
}

// ecb runs every 16-byte block of data through crypt on its own.
func ecb(crypt func(dst, src []byte), data []byte) []byte {
	out := make([]byte, len(data)&^15)
	for i := 0; i < len(out); i += 16 {
		crypt(out[i:], data[i:])
	}
	return out
}

func xor(a, b []byte) []byte {
	out := make([]byte, len(a))
	subtle.XORBytes(out, a, b)
	return out
}

// chunkSize returns the length of the MAC chunk that starts at off. Chunks grow from
// 128 KiB to 1 MiB in steps of 128 KiB.
func chunkSize(off int64) (size int64) {
	for start := int64(0); start <= off && size < chunkMax; start += size {
		size += chunkStep
	}
	return size
}

// split returns the offsets at which a file is cut into parts of whole chunks, from 0
// to its size. An empty file has one empty part.
func split(size int64) []int64 {
	cuts := []int64{0}
	for off := int64(0); off < size || len(cuts) == 1; cuts = append(cuts, off) {
		end := off
		for end < size && end+chunkSize(end)-off <= partSize {
			end += chunkSize(end)
		}
		off = min(end, size)
	}
	return cuts
}

// fileKey encrypts and authenticates the contents of one file.
type fileKey struct {
	key, nonce []byte // 16 and 8 bytes
	block      cipher.Block
}

func newFileKey(key, nonce []byte) fileKey { return fileKey{key, nonce, newAES(key)} }

// crypt encrypts data, which starts at off in the file, in place.
func (k fileKey) crypt(data []byte, off int64) {
	counter := binary.BigEndian.AppendUint64(slices.Clone(k.nonce), uint64(off/16))
	cipher.NewCTR(k.block, counter).XORKeyStream(data, data)
}

// macs returns the MACs of the chunks in data, which starts at off in the file.
func (k fileKey) macs(data []byte, off int64) (macs []byte) {
	for len(data) > 0 {
		n := min(chunkSize(off), int64(len(data)))
		macs = append(macs, cbcMAC(k.block, slices.Concat(k.nonce, k.nonce), data[:n])...)
		data, off = data[n:], off+n
	}
	return macs
}

// pack returns the node key of a file, given the MACs of all its chunks: the key
// mixed with everything after it, then the nonce, then the MAC of the whole file.
func (k fileKey) pack(macs []byte) []byte {
	m := cbcMAC(k.block, make([]byte, 16), macs)
	rest := slices.Concat(k.nonce, xor(m[0:4], m[4:8]), xor(m[8:12], m[12:16]))
	return append(xor(k.key, rest), rest...)
}

// cbcMAC returns the last block of data encrypted with AES-CBC. The rest is thrown
// away in small pieces, which stay in the processor's cache.
func cbcMAC(block cipher.Block, iv, data []byte) []byte {
	mac, waste := slices.Clone(iv), make([]byte, 4096)
	mode := cipher.NewCBCEncrypter(block, iv)
	for len(data) >= 16 {
		n := min(len(data)&^15, len(waste))
		mode.CryptBlocks(waste[:n], data[:n])
		copy(mac, waste[n-16:n])
		data = data[n:]
	}
	if len(data) > 0 {
		mac = append(slices.Clone(data), make([]byte, 16-len(data))...)
		mode.CryptBlocks(mac, mac)
	}
	return mac
}

// unpack is the reverse of pack.
func unpack(packed []byte) (fileKey, error) {
	if len(packed) != 32 {
		return fileKey{}, errors.New("bad file key")
	}
	return newFileKey(xor(packed[:16], packed[16:]), packed[16:24]), nil
}

// nameKey returns the AES key for a node's attributes: a folder's key as it is, or a
// file's key without what pack mixed in.
func nameKey(nodeKey []byte) ([]byte, bool) {
	switch len(nodeKey) {
	case 16:
		return nodeKey, true
	case 32:
		return xor(nodeKey[:16], nodeKey[16:]), true
	}
	return nil, false
}

func sealAttributes(attributes map[string]any, nodeKey []byte) string {
	text, _ := json.Marshal(attributes)
	text = append([]byte("MEGA"), text...)
	text = append(text, make([]byte, -len(text)&15)...)
	key, _ := nameKey(nodeKey)
	cipher.NewCBCEncrypter(newAES(key), make([]byte, 16)).CryptBlocks(text, text)
	return encode64(text)
}

// openName returns the name in a node's attributes, or "" if they make no sense.
func openName(attributes, nodeKey string) string {
	text, err1 := decode64(attributes)
	raw, err2 := decode64(nodeKey)
	key, ok := nameKey(raw)
	if err1 != nil || err2 != nil || !ok || len(text)%16 != 0 {
		return ""
	}
	cipher.NewCBCDecrypter(newAES(key), make([]byte, 16)).CryptBlocks(text, text)
	text, ok = bytes.CutPrefix(bytes.TrimRight(text, "\x00"), []byte("MEGA"))
	var parsed map[string]any
	if !ok || json.Unmarshal(text, &parsed) != nil {
		return ""
	}
	name, _ := parsed["n"].(string)
	return name
}

// passwordToken turns a transfer's password into what the API wants to see.
func passwordToken(xh, password string) (string, error) {
	raw, err := decode64(xh)
	if err != nil || len(raw) < 6 {
		return "", errors.New("the link is not complete")
	}
	key, err := pbkdf2.Key(sha256.New, strings.TrimSpace(password), bytes.Repeat(raw[len(raw)-6:], 3), 100000, 32)
	return encode64(key), err
}

// loginKeyV2 returns the key that protects an account's master key, and the proof of
// the password that the API expects.
func loginKeyV2(password, salt string) (key []byte, proof string, err error) {
	raw, err := decode64(salt)
	if err != nil || len(raw) == 0 {
		return nil, "", errors.New("the login answer has no usable salt")
	}
	both, err := pbkdf2.Key(sha512.New, password, raw, 100000, 32)
	if err != nil {
		return nil, "", err
	}
	return both[:16], encode64(both[16:]), nil
}

// packV1 packs text like the website did before 2018: four characters to a 32-bit
// word, where the high half of a character runs into the one before it.
func packV1(text string) []byte {
	units := utf16.Encode([]rune(text))
	out := make([]byte, (len(units)+15)&^15)
	for i, u := range units {
		out[i] |= byte(u)
		if i%4 > 0 {
			out[i-1] |= byte(u >> 8)
		}
	}
	return out
}

// loginKeyV1 does the same for accounts from before 2018.
func loginKeyV1(email, password string) (key []byte, proof string) {
	var blocks []cipher.Block
	for piece := range slices.Chunk(packV1(password), 16) {
		blocks = append(blocks, newAES(piece))
	}
	key, _ = hex.DecodeString("93c467e37db0c7a4d1be3f810152cb56")
	for range 1 << 16 {
		for _, b := range blocks {
			b.Encrypt(key, key)
		}
	}
	hash, block := make([]byte, 16), newAES(key)
	for piece := range slices.Chunk(packV1(email), 16) {
		hash = xor(hash, piece)
	}
	for range 1 << 14 {
		block.Encrypt(hash, hash)
	}
	return key, encode64(slices.Concat(hash[0:4], hash[8:12]))
}

var errBadSession = errors.New("the server sent a session that does not fit this login")

// openTSID checks a guest's session: its last block is its first, encrypted.
func openTSID(tsid string, master []byte) (string, error) {
	raw, err := decode64(tsid)
	if err != nil || len(raw) != 43 || !bytes.Equal(ecb(newAES(master).Encrypt, raw[:16]), raw[27:]) {
		return "", errBadSession
	}
	return encode64(raw), nil
}

// openCSID decrypts an account's session with the RSA key that comes along with it.
func openCSID(csid, privateKey string, master []byte) (string, error) {
	sealed, err1 := decode64(privateKey)
	message, err2 := decode64(csid)
	rest := ecb(newAES(master).Decrypt, sealed)
	var n [4]*big.Int // the primes, the private exponent, the encrypted session
	for i := range n {
		if i == 3 {
			rest = message
		}
		if len(rest) < 2 {
			return "", errBadSession
		}
		size := (int(binary.BigEndian.Uint16(rest)) + 7) / 8
		if len(rest) < 2+size {
			return "", errBadSession
		}
		n[i], rest = new(big.Int).SetBytes(rest[2:2+size]), rest[2+size:]
	}
	modulus := new(big.Int).Mul(n[0], n[1])
	bits := modulus.BitLen()
	if err1 != nil || err2 != nil || bits < 512 || bits > 8192 || n[2].BitLen() > bits {
		return "", errBadSession // absurd numbers could keep Exp busy forever
	}
	// The session follows two zero bytes, or one if the account is old. It may start
	// with a zero itself, so leading zeros must not get lost.
	plain := new(big.Int).Exp(n[3], n[2], modulus).FillBytes(make([]byte, (bits+7)/8))
	if plain[1] == 0 {
		plain = plain[1:]
	}
	return encode64(plain[1:44]), nil
}
