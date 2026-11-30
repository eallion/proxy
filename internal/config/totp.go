package config

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha1"
	"crypto/subtle"
	"encoding/base32"
	"encoding/binary"
	"fmt"
	"net/url"
	"strings"
	"time"
)

const totpPeriodSeconds = 30

var totpBase32 = base32.StdEncoding.WithPadding(base32.NoPadding)

// GenerateTOTPSecret generates a 160-bit random Base32-encoded TOTP secret.
func GenerateTOTPSecret() (string, error) {
	b := make([]byte, 20)
	if _, err := rand.Read(b); err != nil {
		return "", fmt.Errorf("generate TOTP secret: %w", err)
	}
	return totpBase32.EncodeToString(b), nil
}

// BuildOTPAuthURI formats a standard RFC 6238 otpauth URI for authenticator apps / Bitwarden / QR codes.
func BuildOTPAuthURI(issuer, account, secret string) string {
	label := url.PathEscape(issuer + ":" + account)
	q := url.Values{}
	q.Set("secret", secret)
	q.Set("issuer", issuer)
	q.Set("algorithm", "SHA1")
	q.Set("digits", "6")
	q.Set("period", "30")
	return "otpauth://totp/" + label + "?" + q.Encode()
}

// TOTPCodeAt computes the 6-digit RFC 6238 SHA1 TOTP code and time step counter for timestamp t.
func TOTPCodeAt(secret string, t time.Time) (string, int64, error) {
	norm := strings.ToUpper(strings.ReplaceAll(strings.TrimSpace(secret), " ", ""))
	key, err := totpBase32.DecodeString(norm)
	if err != nil {
		return "", 0, fmt.Errorf("decode TOTP secret: %w", err)
	}
	step := t.Unix() / totpPeriodSeconds
	var counter [8]byte
	binary.BigEndian.PutUint64(counter[:], uint64(step))

	mac := hmac.New(sha1.New, key)
	mac.Write(counter[:])
	sum := mac.Sum(nil)

	offset := sum[len(sum)-1] & 0x0f
	truncated := (uint32(sum[offset]&0x7f) << 24) |
		(uint32(sum[offset+1]) << 16) |
		(uint32(sum[offset+2]) << 8) |
		uint32(sum[offset+3])

	return fmt.Sprintf("%06d", truncated%1_000_000), step, nil
}

// ValidateTOTP verifies a 6-digit user-supplied TOTP code with +-1 period skew tolerance.
func ValidateTOTP(secret, code string, now time.Time) (int64, bool) {
	clean := strings.TrimSpace(code)
	if len(clean) != 6 {
		return 0, false
	}
	for _, ch := range clean {
		if ch < '0' || ch > '9' {
			return 0, false
		}
	}

	for _, skew := range []int{-1, 0, 1} {
		targetTime := now.Add(time.Duration(skew*totpPeriodSeconds) * time.Second)
		want, step, err := TOTPCodeAt(secret, targetTime)
		if err != nil {
			return 0, false
		}
		if subtle.ConstantTimeCompare([]byte(clean), []byte(want)) == 1 {
			return step, true
		}
	}
	return 0, false
}
