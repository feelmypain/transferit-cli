package main

import (
	"bytes"
	"crypto/rand"
	"crypto/rsa"
	"math/big"
	"slices"
	"strings"
	"testing"
)

func TestSplit(t *testing.T) {
	for _, size := range []int64{0, 1, 1<<17 - 1, 1 << 17, 1<<17 + 1, 3 << 17, 1900544, 2 << 20, 9 << 19, 100_000_000} {
		cuts, starts := split(size), refChunks(size)
		if cuts[0] != 0 || cuts[len(cuts)-1] != size || len(cuts) < 2 {
			t.Errorf("%d: %v", size, cuts)
		}
		for i, cut := range cuts[1:] {
			if n := cut - cuts[i]; n > partSize || n == 0 && size > 0 || cut < size && !slices.Contains(starts, cut) {
				t.Errorf("%d: part %d is %d bytes to %d", size, i, n, cut)
			}
			if next := slices.Index(starts, cut) + 1; cut < size && next < len(starts) && starts[next]-cuts[i] <= partSize {
				t.Errorf("%d: part %d ends at %d, but could be longer", size, i, cut)
			}
		}
	}
}

// Files of all sizes come out like those of the reference, in one part or in several.
func TestFileCrypto(t *testing.T) {
	for _, size := range []int{0, 1, 15, 16, 17, 1 << 17, 1<<17 + 1, 1<<20 + 5, 5_000_001} {
		secret, nonce := randomBytes(16), randomBytes(8)
		plain := []byte(sample(size))
		data, k := slices.Clone(plain), newFileKey(secret, nonce)
		var macs []byte
		for cuts := split(int64(size)); len(cuts) > 1; cuts = cuts[1:] {
			macs = append(macs, k.macs(data[cuts[0]:cuts[1]], cuts[0])...)
			k.crypt(data[cuts[0]:cuts[1]], cuts[0])
		}
		packed := k.pack(macs)
		k2, n2, mac := refSplit(packed)
		if !bytes.Equal(k2, secret) || !bytes.Equal(n2, nonce) || !bytes.Equal(mac, refMAC(secret, nonce, plain)) {
			t.Errorf("%d bytes: wrong node key", size)
		}
		if refCrypt(secret, nonce, data); !bytes.Equal(data, plain) {
			t.Errorf("%d bytes: wrong contents", size)
		}
		if back, err := unpack(packed); err != nil || !bytes.Equal(back.key, secret) || !bytes.Equal(back.nonce, nonce) {
			t.Errorf("%d bytes: %v", size, err)
		}
	}
	for _, n := range []int{0, 16, 31, 33} {
		if _, err := unpack(make([]byte, n)); err == nil {
			t.Errorf("a key of %d bytes was accepted", n)
		}
	}
}

func TestAttributes(t *testing.T) {
	for _, n := range []int{16, 32} {
		key := randomBytes(n)
		for _, name := range []string{"x", "a \"quoted\" ünï日本 & <name>", strings.Repeat("long", 100)} {
			sealed := sealAttributes(map[string]any{"n": name}, key)
			if got := openName(sealed, encode64(key)); got != name || refName(sealed, key) != name {
				t.Errorf("%q became %q", name, got)
			}
			if got := openName(sealed, encode64(randomBytes(n))); got != "" {
				t.Errorf("another key gave %q", got)
			}
		}
	}
}

func FuzzOpenName(f *testing.F) {
	f.Add("", "")
	f.Add(sealAttributes(map[string]any{"n": 5}, make([]byte, 16)), encode64(make([]byte, 16)))
	f.Add("AAAA", encode64(make([]byte, 32)))
	f.Fuzz(func(_ *testing.T, attributes, key string) { openName(attributes, key) })
}

// The website's own code gives these values.
func TestKnownAnswers(t *testing.T) {
	for password, want := range map[string][2]string{
		"correct horse battery staple": {"V9l474LpnqUKsABF6GFNew", "sSgbS6ks0bE"},
		"pässwörd€ 𝄞, longer than 16":  {"dlXVrEc3s63N3kh5uq8ytw", "HREtSOTIF2s"},
	} {
		if key, proof := loginKeyV1("user@example.com", password); encode64(key) != want[0] || proof != want[1] {
			t.Error("v1:", password, encode64(key), proof)
		}
	}
	key, proof, err := loginKeyV2("hunter2hunter2", encode64([]byte("0123456789abcdef")))
	if err != nil || encode64(key) != "Bj_WykjLEC8Xqx_hC2mgvw" || proof != "dcotppAiMSUMwRUzgQM_4A" {
		t.Error("v2:", encode64(key), proof, err)
	}
	if token, err := passwordToken("MTIzNDU2Nzg5", "secret"); err != nil || token != "aqkBRcA5d8Dw92o_TB8i8VhrkypZy89IRBGYHHk2yCM" {
		t.Error("link:", token, err)
	}
	if _, _, err := loginKeyV2("x", ""); err == nil {
		t.Error("no salt was fine")
	}
	if _, err := passwordToken("abc", "x"); err == nil {
		t.Error("a short handle was fine")
	}
}

// A session id of 43 bytes follows two zero bytes, or one in old accounts, and may itself
// begin with a zero.
func TestSessions(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 1024)
	if err != nil {
		t.Fatal(err)
	}
	master := randomBytes(16)
	private := slices.Concat(mpi(key.Primes[0]), mpi(key.Primes[1]), mpi(key.D), make([]byte, 15))
	sealed := encode64(refECB(master, private[:len(private)&^15]))
	for _, first := range []byte{0, 1, 255} {
		sid := append([]byte{first}, randomBytes(42)...)
		for _, zeros := range []int{1, 2} {
			if zeros == 1 && first == 0 {
				continue // looks the same as two
			}
			plain := make([]byte, 128)
			rand.Read(plain[zeros:])
			copy(plain[zeros:], sid)
			c := new(big.Int).Exp(new(big.Int).SetBytes(plain), big.NewInt(int64(key.E)), key.N)
			if got, err := openCSID(encode64(mpi(c)), sealed, master); got != encode64(sid) {
				t.Errorf("%d zeros before %d: %q, %v", zeros, first, got, err)
			}
		}
	}
	big16 := append([]byte{0xff, 0xff}, make([]byte, 1<<13)...)
	big16[2] = 0xff
	for _, bad := range [][]byte{nil, {0}, {0, 8}, make([]byte, 64), slices.Concat(big16, big16, big16)} {
		if _, err := openCSID(encode64(mpi(big.NewInt(5))), encode64(refECB(master, append(bad, make([]byte, -len(bad)&15)...))), master); err == nil {
			t.Errorf("a private key of %d bytes was accepted", len(bad))
		}
	}
	check := randomBytes(16)
	good := slices.Concat(check, make([]byte, 11), refECB(master, check))
	if got, err := openTSID(encode64(good), master); err != nil || got != encode64(good) {
		t.Error(got, err)
	}
	good[42]++
	for _, bad := range [][]byte{nil, good, good[:42]} {
		if _, err := openTSID(encode64(bad), master); err == nil {
			t.Errorf("a wrong session of %d bytes was accepted", len(bad))
		}
	}
}
