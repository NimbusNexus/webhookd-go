// Package webhookd is the official Go SDK for NimbusNexus Webhooks (webhookd).
//
//   - VerifyHeaders — verify an incoming webhook's HMAC signature (for subscribers).
//   - Client — publish events to webhookd and manage endpoints/deliveries (for producers).
//
// webhookd signs every delivery as HMAC_SHA256(secret, "<timestamp>." + rawBody) and sends
// X-Webhook-Signature: sha256=<hex> plus X-Webhook-Timestamp (unix seconds). A subscriber MUST
// verify the signature to prove the request genuinely came from webhookd and was not tampered with.
// This mirrors delivery_core.webhook_outbox.{sign,verify} byte-for-byte.
package webhooks

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"math"
	"strconv"
	"strings"
	"time"
)

const (
	signaturePrefix = "sha256="
	// DefaultToleranceSeconds is webhookd's default replay window for signature verification.
	DefaultToleranceSeconds = 300
	// VerifyEventType is the event type webhookd sends to verify an endpoint (data.challenge
	// carries the token).
	VerifyEventType = "webhook.verify"
	// maxTimestampDigits is webhookd's guide, rule 3: X-Webhook-Timestamp is 1–20 ASCII digits.
	maxTimestampDigits = 20
)

// signedBytes rebuilds the exact bytes webhookd signs: the timestamp's ASCII digits, ".", then the
// raw body; or just the raw body when digits is empty.
func signedBytes(body []byte, digits string) []byte {
	if digits == "" {
		return body
	}
	out := make([]byte, 0, len(digits)+1+len(body))
	out = append(out, digits...)
	out = append(out, '.')
	out = append(out, body...)
	return out
}

// signRaw computes the "sha256=<hex>" signature over signedBytes(body, digits).
func signRaw(secret string, body []byte, digits string) string {
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write(signedBytes(body, digits))
	return signaturePrefix + hex.EncodeToString(mac.Sum(nil))
}

// Sign returns the "sha256=<hex>" signature webhookd would send for body, signing over
// "<timestamp>." + body. Mainly useful for tests; subscribers call VerifyHeaders.
func Sign(secret string, body []byte, timestamp int64) string {
	return signRaw(secret, body, strconv.FormatInt(timestamp, 10))
}

// VerifyOptions configures VerifyHeaders and Verify. A nil *VerifyOptions means the defaults.
type VerifyOptions struct {
	// Timestamp is a timestamp you parsed yourself, for Verify. It must not be negative.
	// VerifyHeaders refuses a request when it's set, since VerifyHeaders takes the header itself.
	//
	// Deprecated: a parsed value can't show how the header was spelled. strconv.ParseInt, for one,
	// also reads "+<ts>". Pass the header to VerifyHeaders, which checks its digits.
	Timestamp *int64
	// ToleranceSeconds is the replay window; 0 means the default (300).
	ToleranceSeconds int
	// Now overrides the current unix time (for tests); 0 means time.Now().Unix().
	Now int64
	// AllowBodyOnlyWithoutReplayProtection, when true, checks a request with no timestamp over its
	// body alone. This gives up replay protection: anyone holding one such request can replay it
	// at any time, and anyone holding a webhookd delivery can replay it with its timestamp moved
	// into the body. webhookd always sends a timestamp, so its subscribers never need this. A
	// timestamp that is present is still checked.
	AllowBodyOnlyWithoutReplayProtection bool
}

// VerifyHeaders reports whether signature is a valid webhookd signature for body, given the
// X-Webhook-Signature and X-Webhook-Timestamp headers exactly as received:
//
//	ok := webhooks.VerifyHeaders(secret, body,
//		r.Header.Get("X-Webhook-Signature"), r.Header.Get("X-Webhook-Timestamp"), nil)
//
// Pass the EXACT bytes you received as body — do not re-serialize the JSON, or the signature won't
// match. The timestamp must be 1–20 ASCII digits within the tolerance window (replay protection),
// and the signature is checked over those exact digits. A missing (empty) timestamp is refused,
// unless opts.AllowBodyOnlyWithoutReplayProtection is set. X-Webhook-Signature carries one
// sha256=<hex> token normally, or several comma-separated tokens during a signing-secret rotation
// (dual-sign overlap); VerifyHeaders accepts the request if ANY token matches, using a
// constant-time comparison. Every token must carry sha256=. It returns false, and never panics,
// for anything it can't verify, including an empty or all-zero secret.
func VerifyHeaders(secret string, body []byte, signature, timestamp string, opts *VerifyOptions) bool {
	var o VerifyOptions
	if opts != nil {
		o = *opts
	}
	if o.Timestamp != nil {
		return false // two timestamps: refuse rather than pick one
	}
	if timestamp == "" {
		return verify(secret, body, signature, "", 0, o)
	}
	if !isTimestampDigits(timestamp) {
		return false
	}
	ts, err := strconv.ParseInt(timestamp, 10, 64)
	if err != nil {
		return false // more than math.MaxInt64
	}
	return verify(secret, body, signature, timestamp, ts, o)
}

// Verify reports whether signature is a valid webhookd signature for body, given a timestamp you
// parsed yourself in opts.Timestamp. It works as VerifyHeaders does, except that it can't check the
// header's spelling: it signs over the value's decimal digits. A nil timestamp is refused, unless
// opts.AllowBodyOnlyWithoutReplayProtection is set, and so is a negative one.
//
// Deprecated: use VerifyHeaders, which takes the X-Webhook-Timestamp header and checks its digits.
func Verify(secret string, body []byte, signature string, opts *VerifyOptions) bool {
	var o VerifyOptions
	if opts != nil {
		o = *opts
	}
	if o.Timestamp == nil {
		return verify(secret, body, signature, "", 0, o)
	}
	if *o.Timestamp < 0 {
		return false
	}
	return verify(secret, body, signature, strconv.FormatInt(*o.Timestamp, 10), *o.Timestamp, o)
}

// verify is VerifyHeaders' and Verify's shared check. digits is the timestamp's exact ASCII digits
// and ts their value, or digits is "" when there's no timestamp.
func verify(secret string, body []byte, signature, digits string, ts int64, o VerifyOptions) bool {
	if isZeroKey(secret) {
		return false
	}
	if digits == "" {
		// DEV-1337: with no timestamp there is no replay window, so a captured delivery would
		// verify at any later time with "<ts>." moved to the front of its body.
		if !o.AllowBodyOnlyWithoutReplayProtection {
			return false
		}
	} else {
		tolerance := int64(DefaultToleranceSeconds)
		if o.ToleranceSeconds != 0 {
			tolerance = int64(o.ToleranceSeconds)
		}
		now := o.Now
		if now == 0 {
			now = time.Now().Unix()
		}
		if !withinWindow(now, ts, tolerance) {
			return false
		}
	}

	expected := []byte(signRaw(secret, body, digits))
	// Accept if ANY comma-separated token verifies, so a subscriber configured with EITHER the
	// current or the previous secret keeps working during a rotation overlap.
	for _, raw := range strings.Split(signature, ",") {
		if hmac.Equal(expected, []byte(strings.TrimSpace(raw))) {
			return true
		}
	}
	return false
}

// isZeroKey reports whether key is empty or only zero bytes. HMAC pads a key shorter than its
// 64-byte block with zero bytes, so such a key signs as the empty key does, and a longer one is no
// secret either: anyone can sign with it.
func isZeroKey(key string) bool {
	for i := 0; i < len(key); i++ {
		if key[i] != 0 {
			return false
		}
	}
	return true
}

// isTimestampDigits reports whether s is 1–20 ASCII digits: webhookd's guide, rule 3, checked
// before the value is parsed.
func isTimestampDigits(s string) bool {
	if len(s) == 0 || len(s) > maxTimestampDigits {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}

// withinWindow reports whether ts is at most tolerance seconds from now. ts is never negative here.
// The subtraction can't wrap: the old abs(now - ts) did, at ts = now − 2⁶³.
func withinWindow(now, ts, tolerance int64) bool {
	diff := now - ts
	if now < 0 && diff >= 0 {
		return false // now − ts fell below math.MinInt64 and wrapped
	}
	if diff == math.MinInt64 {
		return false // its absolute value doesn't fit an int64 either
	}
	if diff < 0 {
		diff = -diff
	}
	return diff <= tolerance
}

// ChallengeResponse returns the body that answers webhookd's endpoint-verification challenge, and
// false when body is not one.
//
// webhookd verifies an endpoint by sending it a signed webhook.verify event whose data.challenge is
// a random token; the endpoint passes by answering 2xx with that token in its body. Call this after
// VerifyHeaders has accepted the request:
//
//	if challenge, ok := webhooks.ChallengeResponse(body); ok {
//		w.Write([]byte(challenge))
//		return
//	}
func ChallengeResponse(body []byte) (string, bool) {
	var event struct {
		Type string `json:"type"`
		Data struct {
			Challenge string `json:"challenge"`
		} `json:"data"`
	}
	if err := json.Unmarshal(body, &event); err != nil {
		return "", false
	}
	if event.Type != VerifyEventType || event.Data.Challenge == "" {
		return "", false
	}
	return event.Data.Challenge, true
}
