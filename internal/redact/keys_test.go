package redact

import (
	"encoding/base64"
	"encoding/json"
	"strings"
	"testing"
)

func TestJSONValuesUnderSecretKeysAreRedacted(t *testing.T) {
	r := New()
	in := `{"id":42,"email":"a@b.test","password":"hunter2!","accessToken":"opaque-abc-123",
	  "refresh_token": "r-456", "token_type":"Bearer","x-api-key":"k-789","pin":1234,
	  "profile":{"clientSecret":"cs-000","name":"Alice"},"escaped":"q\"x","newPassword":"p\"w"}`
	out := r.String(in)
	for _, gone := range []string{"hunter2", "opaque-abc-123", "r-456", "k-789", "1234", "cs-000", `p\"w`} {
		if strings.Contains(out, gone) {
			t.Errorf("%q survived: %s", gone, out)
		}
	}
	for _, kept := range []string{`"id":42`, `"email":"a@b.test"`, `"token_type":"Bearer"`, `"name":"Alice"`,
		`"password":"[REDACTED]"`, `"refresh_token": "[REDACTED]"`, `"escaped":"q\"x"`} {
		if !strings.Contains(out, kept) {
			t.Errorf("%q was lost: %s", kept, out)
		}
	}
}

// A body cut at the evidence limit is not valid JSON and is still redacted.
func TestTruncatedJSONIsRedacted(t *testing.T) {
	out := New().String(`{"items":[{"password":"cut-here-secret"},{"password":"zz-partial-secret`)
	for _, gone := range []string{"cut-here-secret", "zz-partial-secret", "zz"} {
		if strings.Contains(out, gone) {
			t.Errorf("truncated body leaked %q: %s", gone, out)
		}
	}
	if out := New().String(`{"token":"abc\`); strings.Contains(out, "abc") {
		t.Errorf("a cut after an escape leaked: %s", out)
	}
}

func TestMoreSecretKeyForms(t *testing.T) {
	r := New()
	for _, key := range []string{"secret_key", "SecretAccessKey", "aws_secret_access_key", "access_key",
		"credentials", "_csrf", "xsrf", "signingKey"} {
		if out := r.String(`{"` + key + `":"v-123456"}`); strings.Contains(out, "v-123456") {
			t.Errorf("%s survived: %s", key, out)
		}
	}
	for _, key := range []string{"primaryKey", "sortKey", "token_type", "key_id"} {
		if out := r.String(`{"` + key + `":"keep-me"}`); !strings.Contains(out, "keep-me") {
			t.Errorf("%s was redacted: %s", key, out)
		}
	}
}

func TestCardNumbersAreRedactedButIdsAndTimestampsAreNot(t *testing.T) {
	r := New()
	for _, card := range []string{"4111111111111111", "4111 1111 1111 1111", "5500-0000-0000-0004", "378282246310005"} {
		if out := r.String(`{"pan_display":"` + card + `"}`); strings.Contains(out, card) {
			t.Errorf("card %s survived: %s", card, out)
		}
	}
	for _, keep := range []string{"1734307200000", "1234567890123456789", "4111111111111112"} {
		if out := r.String(`{"id":` + keep + `}`); !strings.Contains(out, keep) {
			t.Errorf("%s was redacted as a card: %s", keep, out)
		}
	}
	// A bare 16-digit JSON number that happens to pass Luhn is an id. It is
	// kept, and the body stays valid JSON for the checks that parse it.
	for _, body := range []string{`{"id": 4000000000000002}`, `[4000000000000002, 1]`} {
		out := r.String(body)
		var v any
		if err := json.Unmarshal([]byte(out), &v); err != nil || !strings.Contains(out, "4000000000000002") {
			t.Errorf("%s became %s (%v)", body, out, err)
		}
	}
	if out := r.String("card 4111 1111 1111 1111 on file"); strings.Contains(out, "4111 1111") {
		t.Errorf("a card in text survived: %s", out)
	}
}

func TestRegisteredSecretsAreCaughtInURLSafeBase64(t *testing.T) {
	r := New()
	secret := "s3cr3t??>>value~~"
	r.Register(secret, "")
	for _, enc := range []string{base64.RawURLEncoding.EncodeToString([]byte(secret)),
		base64.URLEncoding.EncodeToString([]byte(secret)), base64.RawStdEncoding.EncodeToString([]byte(secret))} {
		if out := r.String("x=" + enc); strings.Contains(out, enc) {
			t.Errorf("encoded form %s survived", enc)
		}
	}
}
