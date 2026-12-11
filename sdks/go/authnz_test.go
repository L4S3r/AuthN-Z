package authnz

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"fmt"
	"testing"
)

func TestVerifyStandardWebhook(t *testing.T) {
	secret := "whsec_MfKQ9r8GKYqrTwjUPD8ILPZIo2LaLaSw"
	msgID := "msg_go_test"
	ts := int64(1700000000)
	payload := []byte(`{"type":"user.created","data":{"id":"u-1"}}`)

	rawKey, _ := base64.StdEncoding.DecodeString("MfKQ9r8GKYqrTwjUPD8ILPZIo2LaLaSw")
	mac := hmac.New(sha256.New, rawKey)
	mac.Write([]byte(fmt.Sprintf("%s.%d.", msgID, ts)))
	mac.Write(payload)
	sig := "v1," + base64.StdEncoding.EncodeToString(mac.Sum(nil))

	if !VerifyStandardWebhook(secret, msgID, ts, payload, sig, 300, ts+10) {
		t.Fatal("expected valid Standard Webhooks signature to verify")
	}
	if VerifyStandardWebhook(secret, msgID, ts, payload, sig, 300, ts+500) {
		t.Fatal("expected expired timestamp to fail verification")
	}
	if VerifyStandardWebhook(secret, msgID, ts, []byte(`{"tampered":true}`), sig, 300, ts) {
		t.Fatal("expected tampered payload to fail verification")
	}
}
