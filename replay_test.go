package webhooks

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"math"
	"strconv"
	"strings"
	"testing"
)

// Replays and timestamp spellings: DEV-1337 and DEV-1334.
//
// webhookd signs "<ts>." + body and sends <ts> in X-Webhook-Timestamp. Before these tickets, Verify
// checked the body alone when it got no timestamp, so a captured delivery verified at any later
// time with "<ts>." moved to the front of its body. It took a timestamp the caller had parsed, and
// strconv.ParseInt also reads "+<ts>" and leading zeros, so a re-spelled header verified with the
// genuine signature; VerifyHeaders takes the header and checks its digits. Verify's window also
// wrapped at ts = now - 2^63.
//
// The tests build each signature with crypto/hmac, as webhookd does, not with Sign. The secrets are
// fake, and a failure names its case without printing a secret or a signature.

const (
	replaySecret   = "whsec_test_replay_current_not_real"
	replayPrevious = "whsec_test_replay_previous_not_real"
	replayDay      = int64(86_400)
	replayYear     = 365 * replayDay
)

// replayHeader is the X-Webhook-Timestamp webhookd sends at testTS, and replayGenuine is the
// X-Webhook-Signature it sends with it for testBody.
var (
	replayHeader  = strconv.FormatInt(testTS, 10)
	replayGenuine = signedAt(replayHeader, testBody, replaySecret)
)

// hmacToken is "sha256=" and the hex HMAC-SHA256 of signed under secret, as webhookd computes it.
func hmacToken(secret string, signed []byte) string {
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write(signed)
	return "sha256=" + hex.EncodeToString(mac.Sum(nil))
}

// withTimestamp is "<ts>." and then body: the bytes webhookd signs.
func withTimestamp(ts string, body []byte) []byte {
	out := append([]byte(ts), '.')
	return append(out, body...)
}

// signedAt is the token webhookd sends for body with the timestamp header ts.
func signedAt(ts string, body []byte, secret string) string {
	return hmacToken(secret, withTimestamp(ts, body))
}

// verifyAt is VerifyHeaders with replaySecret and testBody, at the clock now.
func verifyAt(signature, timestamp string, now int64) bool {
	return VerifyHeaders(replaySecret, testBody, signature, timestamp, &VerifyOptions{Now: now})
}

// TestReplayWithTheTimestampMovedIntoTheBodyIsRefused is DEV-1337: a captured delivery replayed a
// day and a year later, with its header dropped and its timestamp moved into the body.
func TestReplayWithTheTimestampMovedIntoTheBodyIsRefused(t *testing.T) {
	replayed := withTimestamp(replayHeader, testBody)
	if VerifyHeaders(replaySecret, replayed, replayGenuine, "", nil) {
		t.Error("VerifyHeaders accepted the replay with nil options")
	}
	if Verify(replaySecret, replayed, replayGenuine, nil) {
		t.Error("Verify accepted the replay with nil options")
	}
	for _, later := range []int64{replayDay, replayYear} {
		now := testTS + later
		if VerifyHeaders(replaySecret, replayed, replayGenuine, "", &VerifyOptions{Now: now}) {
			t.Errorf("%ds later: VerifyHeaders accepted the replay with no timestamp", later)
		}
		if Verify(replaySecret, replayed, replayGenuine, &VerifyOptions{Now: now}) {
			t.Errorf("%ds later: Verify accepted the replay with no timestamp", later)
		}
		// Replayed with its timestamp header, the replay window refuses it.
		if verifyAt(replayGenuine, replayHeader, now) {
			t.Errorf("%ds later: VerifyHeaders accepted the replay with its timestamp", later)
		}
		ts := testTS
		if Verify(replaySecret, testBody, replayGenuine, &VerifyOptions{Timestamp: &ts, Now: now}) {
			t.Errorf("%ds later: Verify accepted the replay with its timestamp", later)
		}
	}
}

// TestMissingTimestampIsRefusedUnlessTheCallerOptsIn: the opt-in is the only way to check a body
// alone.
func TestMissingTimestampIsRefusedUnlessTheCallerOptsIn(t *testing.T) {
	bodyOnly := hmacToken(replaySecret, testBody)
	if VerifyHeaders(replaySecret, testBody, bodyOnly, "", nil) {
		t.Error("nil options: a missing timestamp was accepted")
	}
	if VerifyHeaders(replaySecret, testBody, bodyOnly, "", &VerifyOptions{}) {
		t.Error("default options: a missing timestamp was accepted")
	}
	if Verify(replaySecret, testBody, bodyOnly, nil) {
		t.Error("Verify, nil options: a missing timestamp was accepted")
	}
	optIn := &VerifyOptions{AllowBodyOnlyWithoutReplayProtection: true}
	if !VerifyHeaders(replaySecret, testBody, bodyOnly, "", optIn) {
		t.Error("opted in: a body-only signature was refused")
	}
	if !Verify(replaySecret, testBody, bodyOnly, optIn) {
		t.Error("Verify, opted in: a body-only signature was refused")
	}
}

// TestOptInStillChecksATimestampThatIsPresent: the opt-in changes nothing when the header is there.
func TestOptInStillChecksATimestampThatIsPresent(t *testing.T) {
	opts := &VerifyOptions{Now: testTS, AllowBodyOnlyWithoutReplayProtection: true}
	if !VerifyHeaders(replaySecret, testBody, replayGenuine, replayHeader, opts) {
		t.Error("opted in: a genuine delivery was refused")
	}
	late := &VerifyOptions{Now: testTS + replayDay, AllowBodyOnlyWithoutReplayProtection: true}
	if VerifyHeaders(replaySecret, testBody, replayGenuine, replayHeader, late) {
		t.Error("opted in: a delivery a day late was accepted")
	}
	plus := "+" + replayHeader
	if VerifyHeaders(replaySecret, testBody, replayGenuine, plus, opts) {
		t.Error("opted in: a re-spelled timestamp was accepted")
	}
	bodyOnly := hmacToken(replaySecret, testBody)
	if VerifyHeaders(replaySecret, testBody, bodyOnly, replayHeader, opts) {
		t.Error("opted in: a body-only token was accepted with a timestamp")
	}
	// What the opt-in gives up, as its name says: the DEV-1337 replay verifies again.
	replayed := withTimestamp(replayHeader, testBody)
	if !VerifyHeaders(replaySecret, replayed, replayGenuine, "", opts) {
		t.Error("opted in: the body-only replay was refused, so the opt-in's name overstates it")
	}
}

// replayRespellings are X-Webhook-Timestamp headers that webhookd wouldn't send for testTS.
var replayRespellings = []struct{ name, header string }{
	{"plus", "+1700000000"},
	{"leading space", " 1700000000"},
	{"trailing space", "1700000000 "},
	{"trailing newline", "1700000000\n"},
	{"leading tab", "\t1700000000"},
	{"underscores", "1_700_000_000"},
	{"leading zero", "01700000000"},
	{"21 digits", strings.Repeat("0", 11) + replayHeader},
	{"arabic-indic digits", "١٧" + strings.Repeat("٠", 8)},
	{"fullwidth digits", "１７" + strings.Repeat("０", 8)},
	{"fraction", "1700000000.0"},
	{"trailing dot", "1700000000."},
	{"hex", "0x6553f100"},
	{"exponent", "1.7e9"},
	{"minus", "-1700000000"},
	{"two values", "1700000000,1700000000"},
	{"NUL", "1700000000\x00"},
	{"invalid UTF-8", "1700000000\xff"},
}

// TestRespelledTimestampIsRefused is DEV-1334: VerifyHeaders takes only 1-20 ASCII digits, and
// checks the signature over them exactly as sent.
func TestRespelledTimestampIsRefused(t *testing.T) {
	for _, c := range replayRespellings {
		if verifyAt(replayGenuine, c.header, testTS) {
			t.Errorf("%s: a re-spelled timestamp verified", c.name)
		}
	}
}

// TestRespelledTimestampSignedAsSentIsRefused signs each re-spelling over its exact bytes with the
// real secret, so only the 1-20 ASCII digits rule can refuse it. "leading zero" is left out: it's
// 11 ASCII digits, so signed as sent it's genuine.
func TestRespelledTimestampSignedAsSentIsRefused(t *testing.T) {
	for _, c := range replayRespellings {
		if c.name == "leading zero" {
			continue
		}
		if verifyAt(signedAt(c.header, testBody, replaySecret), c.header, testTS) {
			t.Errorf("%s: a re-spelled timestamp signed as sent verified", c.name)
		}
	}
}

// TestSignatureCoversTheTimestampExactlyAsSent: zero-padded digits verify only when they were
// signed that way, which only a holder of the secret can do.
func TestSignatureCoversTheTimestampExactlyAsSent(t *testing.T) {
	padded := strings.Repeat("0", 10) + replayHeader
	signedPadded := signedAt(padded, testBody, replaySecret)
	if !verifyAt(signedPadded, padded, testTS) {
		t.Error("padded, signed padded: refused")
	}
	if verifyAt(replayGenuine, padded, testTS) {
		t.Error("padded, signed unpadded: accepted")
	}
	if verifyAt(signedPadded, replayHeader, testTS) {
		t.Error("unpadded, signed padded: accepted")
	}
}

// TestMovingTheStartOfTheBodyIntoTheTimestampIsRefused: a timestamp of "<ts>.7" can't take a
// leading "7." out of the body.
func TestMovingTheStartOfTheBodyIntoTheTimestampIsRefused(t *testing.T) {
	body := append([]byte("7."), testBody...)
	captured := signedAt(replayHeader, body, replaySecret)
	if !VerifyHeaders(replaySecret, body, captured, replayHeader, &VerifyOptions{Now: testTS}) {
		t.Error("as delivered: refused")
	}
	moved := replayHeader + ".7"
	if verifyAt(captured, moved, testTS) {
		t.Error("with \"7.\" moved into the timestamp: accepted")
	}
}

// TestSignedTimestampOutOfRangeIsRefused: 20 digits can be more than an int64 holds, and a value
// that fits can still be far from now.
func TestSignedTimestampOutOfRangeIsRefused(t *testing.T) {
	for _, c := range []struct{ name, header string }{
		{"20 nines", strings.Repeat("9", 20)},
		{"math.MaxInt64 + 1", "9223372036854775808"},
		{"math.MaxInt64", strconv.FormatInt(math.MaxInt64, 10)},
		{"zero", "0"},
	} {
		if verifyAt(signedAt(c.header, testBody, replaySecret), c.header, testTS) {
			t.Errorf("%s: accepted", c.name)
		}
	}
}

// TestWindowDoesNotWrap: the old abs(now - ts) wrapped to math.MinInt64 at ts = now - 2^63, and
// math.MinInt64 <= tolerance passed the check.
func TestWindowDoesNotWrap(t *testing.T) {
	wrapped := testTS + math.MinInt64
	if withinWindow(testTS, wrapped, DefaultToleranceSeconds) {
		t.Error("withinWindow accepted ts = now - 2^63")
	}
	minNow := int64(math.MinInt64)
	if withinWindow(minNow, 0, DefaultToleranceSeconds) {
		t.Error("withinWindow accepted now = math.MinInt64, ts = 0")
	}
	if withinWindow(-1, math.MaxInt64, DefaultToleranceSeconds) {
		t.Error("withinWindow accepted now = -1, ts = math.MaxInt64")
	}
	nearMin := minNow + 1
	if withinWindow(nearMin, math.MaxInt64, DefaultToleranceSeconds) {
		t.Error("withinWindow accepted now = math.MinInt64 + 1, ts = math.MaxInt64")
	}
	earliest := testTS - DefaultToleranceSeconds
	latest := testTS + DefaultToleranceSeconds
	for _, ts := range []int64{earliest, testTS, latest} {
		if !withinWindow(testTS, ts, DefaultToleranceSeconds) {
			t.Errorf("withinWindow refused ts = now %+d", ts-testTS)
		}
	}
	tooLate := latest + 1
	if withinWindow(testTS, tooLate, DefaultToleranceSeconds) {
		t.Error("withinWindow accepted ts = now + 301")
	}
	// The deprecated Verify, given that timestamp and a signature made over it, refuses it too.
	ts := wrapped
	sig := signedAt(strconv.FormatInt(ts, 10), testBody, replaySecret)
	if Verify(replaySecret, testBody, sig, &VerifyOptions{Timestamp: &ts, Now: testTS}) {
		t.Error("Verify accepted a timestamp at now - 2^63")
	}
}

// TestVerifyRefusesANegativeTimestamp: no webhookd timestamp is negative.
func TestVerifyRefusesANegativeTimestamp(t *testing.T) {
	ts := -testTS
	sig := signedAt(strconv.FormatInt(ts, 10), testBody, replaySecret)
	if Verify(replaySecret, testBody, sig, &VerifyOptions{Timestamp: &ts, Now: ts}) {
		t.Error("Verify accepted a negative timestamp")
	}
}

// TestGenuineDeliveryIsAcceptedInsideTheWindowOnly: 300 seconds either side, and no more.
func TestGenuineDeliveryIsAcceptedInsideTheWindowOnly(t *testing.T) {
	for _, offset := range []int64{-300, 0, 300} {
		now := testTS + offset
		if !verifyAt(replayGenuine, replayHeader, now) {
			t.Errorf("%+ds from its timestamp: refused", offset)
		}
	}
	for _, offset := range []int64{-301, 301, replayDay, replayYear} {
		now := testTS + offset
		if verifyAt(replayGenuine, replayHeader, now) {
			t.Errorf("%+ds from its timestamp: accepted", offset)
		}
	}
	ts := testTS
	if !Verify(replaySecret, testBody, replayGenuine, &VerifyOptions{Timestamp: &ts, Now: testTS}) {
		t.Error("Verify, with a timestamp the caller parsed: refused")
	}
}

// TestEitherTokenOfARotationIsAccepted: webhookd's sign_many sends one header, the current
// secret's token first.
func TestEitherTokenOfARotationIsAccepted(t *testing.T) {
	header := replayGenuine + "," + signedAt(replayHeader, testBody, replayPrevious)
	spaced := strings.ReplaceAll(header, ",", ", ")
	opts := &VerifyOptions{Now: testTS}
	for _, c := range []struct{ name, secret string }{
		{"current", replaySecret},
		{"previous", replayPrevious},
	} {
		if !VerifyHeaders(c.secret, testBody, header, replayHeader, opts) {
			t.Errorf("%s secret: refused", c.name)
		}
		if !VerifyHeaders(c.secret, testBody, spaced, replayHeader, opts) {
			t.Errorf("%s secret, comma and space: refused", c.name)
		}
	}
	if VerifyHeaders("whsec_test_neither_not_real", testBody, header, replayHeader, opts) {
		t.Error("neither secret: accepted")
	}
}

// TestEmptySecretIsRefused: anyone can sign with an empty key.
func TestEmptySecretIsRefused(t *testing.T) {
	forged := signedAt(replayHeader, testBody, "")
	if VerifyHeaders("", testBody, forged, replayHeader, &VerifyOptions{Now: testTS}) {
		t.Error("VerifyHeaders accepted an empty secret")
	}
	ts := testTS
	if Verify("", testBody, forged, &VerifyOptions{Timestamp: &ts, Now: testTS}) {
		t.Error("Verify accepted an empty secret")
	}
}

// TestAllZeroSecretIsRefused: HMAC pads a key shorter than its 64-byte block with zero bytes, so up
// to 64 a zero key signs as the empty key does. A longer one is no secret either.
func TestAllZeroSecretIsRefused(t *testing.T) {
	opts := &VerifyOptions{Now: testTS}
	for _, n := range []int{1, 16, 32, 64, 65} {
		zeros := strings.Repeat("\x00", n)
		forged := signedAt(replayHeader, testBody, zeros) // anyone can make this one
		if VerifyHeaders(zeros, testBody, forged, replayHeader, opts) {
			t.Errorf("VerifyHeaders accepted a secret of %d zero bytes", n)
		}
	}
}

// TestTokenMustBeSha256AndLowercaseHex: every token carries "sha256=", as webhookd sends it.
func TestTokenMustBeSha256AndLowercaseHex(t *testing.T) {
	hexDigits := strings.TrimPrefix(replayGenuine, "sha256=")
	for _, c := range []struct{ name, token string }{
		{"bare hex", hexDigits},
		{"uppercase prefix", "SHA256=" + hexDigits},
		{"uppercase hex", "sha256=" + strings.ToUpper(hexDigits)},
		{"prefix twice", "sha256=sha256=" + hexDigits},
		{"another algorithm", "sha512=" + hexDigits},
		{"a digit missing", replayGenuine[:len(replayGenuine)-1]},
		{"a digit extra", replayGenuine + "0"},
	} {
		if verifyAt(c.token, replayHeader, testTS) {
			t.Errorf("%s: accepted", c.name)
		}
	}
}

// TestBadHeadersAreRefused: nothing VerifyHeaders is given makes it accept, or panic.
func TestBadHeadersAreRefused(t *testing.T) {
	for _, c := range []struct{ name, signature string }{
		{"empty", ""},
		{"comma", ","},
		{"spaces and comma", " , "},
		{"prefix only", "sha256="},
		{"invalid UTF-8", "sha256=\xff\xfe"},
		{"NUL bytes", strings.Repeat("\x00", len(replayGenuine))},
		{"many tokens", strings.Repeat("sha256=00,", 10000)},
	} {
		if verifyAt(c.signature, replayHeader, testTS) {
			t.Errorf("%s signature: accepted", c.name)
		}
	}
	for _, c := range []struct{ name, timestamp string }{
		{"plus only", "+"},
		{"minus only", "-"},
		{"space", " "},
		{"10000 digits", strings.Repeat("1", 10000)},
		{"invalid UTF-8", "\xff"},
	} {
		if verifyAt(replayGenuine, c.timestamp, testTS) {
			t.Errorf("%s timestamp: accepted", c.name)
		}
	}
	opts := &VerifyOptions{Now: testTS}
	if VerifyHeaders(replaySecret, nil, replayGenuine, replayHeader, opts) {
		t.Error("a nil body was accepted with another body's signature")
	}
	emptyBody := signedAt(replayHeader, nil, replaySecret)
	if !VerifyHeaders(replaySecret, nil, emptyBody, replayHeader, opts) {
		t.Error("a nil body was refused with its own signature")
	}
	ts := testTS
	both := &VerifyOptions{Timestamp: &ts, Now: testTS}
	if VerifyHeaders(replaySecret, testBody, replayGenuine, replayHeader, both) {
		t.Error("VerifyHeaders accepted a request with opts.Timestamp set as well")
	}
}
