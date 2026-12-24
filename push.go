package main

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/hkdf"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"time"
)

// Web Push: notifications sent straight to the phone maker's own push service,
// encrypted so that only the phone can read them (RFC 8291, 8188 and 8292).

var b64 = base64.RawURLEncoding

type subscription struct {
	Endpoint string `json:"endpoint"`
	Keys     struct {
		P256dh string `json:"p256dh"`
		Auth   string `json:"auth"`
	} `json:"keys"`
}

func (s subscription) check() error {
	u, err := url.Parse(s.Endpoint)
	if err != nil || u.Scheme != "https" || u.Host == "" || len(s.Endpoint) > 2000 {
		return errors.New("bad push address")
	}
	_, _, err = s.keys()
	return err
}

func (s subscription) keys() (*ecdh.PublicKey, []byte, error) {
	p, err := b64.DecodeString(s.Keys.P256dh)
	if err != nil {
		return nil, nil, err
	}
	auth, err := b64.DecodeString(s.Keys.Auth)
	if err != nil {
		return nil, nil, err
	}
	pub, err := ecdh.P256().NewPublicKey(p)
	return pub, auth, err
}

func pushEncrypt(plain []byte, phone *ecdh.PublicKey, auth []byte, ours *ecdh.PrivateKey, salt []byte) ([]byte, error) {
	shared, err := ours.ECDH(phone)
	if err != nil {
		return nil, err
	}
	pub := ours.PublicKey().Bytes()
	ikm, err := hkdf.Key(sha256.New, shared, auth, "WebPush: info\x00"+string(phone.Bytes())+string(pub), 32)
	if err != nil {
		return nil, err
	}
	key, err := hkdf.Key(sha256.New, ikm, salt, "Content-Encoding: aes128gcm\x00", 16)
	if err != nil {
		return nil, err
	}
	nonce, err := hkdf.Key(sha256.New, ikm, salt, "Content-Encoding: nonce\x00", 12)
	if err != nil {
		return nil, err
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	head := append(bytes.Clone(salt), 0, 0, 16, 0, byte(len(pub))) // one record of up to 4096 bytes
	head = append(head, pub...)
	return gcm.Seal(head, nonce, append(bytes.Clone(plain), 2), nil), nil
}

// vapid signs a statement of who is sending, which push services require.
func vapid(key *ecdsa.PrivateKey, endpoint, contact string, now time.Time) (string, error) {
	u, err := url.Parse(endpoint)
	if err != nil {
		return "", err
	}
	claims, _ := json.Marshal(map[string]any{"aud": u.Scheme + "://" + u.Host, "exp": now.Add(12 * time.Hour).Unix(), "sub": contact})
	token := b64.EncodeToString([]byte(`{"typ":"JWT","alg":"ES256"}`)) + "." + b64.EncodeToString(claims)
	h := sha256.Sum256([]byte(token))
	r, s, err := ecdsa.Sign(rand.Reader, key, h[:])
	if err != nil {
		return "", err
	}
	sig := make([]byte, 64)
	r.FillBytes(sig[:32])
	s.FillBytes(sig[32:])
	pub, err := key.PublicKey.Bytes()
	if err != nil {
		return "", err
	}
	return "vapid t=" + token + "." + b64.EncodeToString(sig) + ", k=" + b64.EncodeToString(pub), nil
}

var errGone = errors.New("this phone no longer accepts notifications")

func sendPush(sub subscription, raw []byte, contact string, msg any) error {
	key, err := ecdsa.ParseRawPrivateKey(elliptic.P256(), raw)
	if err != nil {
		return err
	}
	phone, auth, err := sub.keys()
	if err != nil {
		return err
	}
	ours, err := ecdh.P256().GenerateKey(rand.Reader)
	if err != nil {
		return err
	}
	salt := make([]byte, 16)
	rand.Read(salt)
	plain, err := json.Marshal(msg)
	if err != nil {
		return err
	}
	body, err := pushEncrypt(plain, phone, auth, ours, salt)
	if err != nil {
		return err
	}
	who, err := vapid(key, sub.Endpoint, contact, time.Now())
	if err != nil {
		return err
	}
	req, err := http.NewRequest("POST", sub.Endpoint, bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", who)
	req.Header.Set("Content-Encoding", "aes128gcm")
	req.Header.Set("Content-Type", "application/octet-stream")
	req.Header.Set("TTL", "86400")
	req.Header.Set("Urgency", "high")
	resp, err := client.Do(req)
	if err != nil {
		return errors.New("cannot reach the push service") // the real error contains the phone's secret address
	}
	defer resp.Body.Close()
	why, _ := io.ReadAll(io.LimitReader(resp.Body, 200))
	switch {
	case resp.StatusCode == http.StatusGone || resp.StatusCode == http.StatusNotFound:
		return errGone
	case resp.StatusCode >= 300:
		return fmt.Errorf("push service said %s %s", resp.Status, clean(string(why)))
	}
	return nil
}
