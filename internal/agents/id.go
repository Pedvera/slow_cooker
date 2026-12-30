package agents

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
)

const base62 = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"

func encode(prefix string, raw []byte) string {
	out := make([]byte, len(raw))
	for i, b := range raw {
		out[i] = base62[int(b)%62]
	}
	return prefix + "_" + string(out)
}

// NewID returns a random Stripe-style id such as evt_4fK2...
func NewID(prefix string) string {
	raw := make([]byte, 24)
	rand.Read(raw)
	return encode(prefix, raw)
}

func fingerprint(secret []byte, ip, client string) string {
	m := hmac.New(sha256.New, secret)
	m.Write([]byte(ip + "\x00" + clip(client)))
	return encode("agt", m.Sum(nil)[:24])
}
