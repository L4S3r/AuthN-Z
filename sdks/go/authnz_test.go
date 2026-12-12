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
	// toleranceSecs <= 0 defaults to 300s (never disables replay window)
	if VerifyStandardWebhook(secret, msgID, ts, payload, sig, 0, ts+999) {
		t.Fatal("expected toleranceSecs=0 to enforce default 300s replay window")
	}
	// Replay cache rejects duplicate webhook-id deliveries
	cache := NewWebhookReplayCache(100)
	if !VerifyStandardWebhookWithReplay(secret, msgID, ts, payload, sig, 300, ts+5, cache) {
		t.Fatal("expected first webhook delivery to succeed")
	}
	if VerifyStandardWebhookWithReplay(secret, msgID, ts, payload, sig, 300, ts+6, cache) {
		t.Fatal("expected duplicate webhook delivery to be rejected by replay cache")
	}
	// Non-loopback HTTP URL rejected by default
	if _, err := NewJWKSVerifierWithOptions("http://auth.remote.example", JWKSVerifierOptions{}); err == nil {
		t.Fatal("expected non-loopback http baseURL to be rejected")
	}
	if _, err := NewJWKSVerifierWithOptions("http://auth.remote.example", JWKSVerifierOptions{AllowInsecureHTTP: true}); err != nil {
		t.Fatalf("expected AllowInsecureHTTP=true to allow http URL: %v", err)
	}
}

func TestFailClosedRolesAndWorkspaceRole(t *testing.T) {
	claims := &Claims{
		Sub:           "u-1",
		Roles:         []string{"viewer"},
		WorkspaceID:   "ws-1",
		WorkspaceRole: "admin",
	}
	if !claims.HasRole("viewer") {
		t.Fatal("expected viewer role to pass")
	}
	if claims.HasRole("admin") {
		t.Fatal("workspace admin must not satisfy global admin")
	}
	if (&Claims{Roles: []string{"superadmin"}}).HasRole("admn") {
		t.Fatal("unknown required role must fail closed")
	}
	if (&Claims{Roles: []string{"guest"}}).HasRole("viewer") {
		t.Fatal("unknown caller role must fail closed")
	}
	if !claims.HasWorkspaceRole("ws-1", "admin") || !claims.HasWorkspaceRole("ws-1", "editor") {
		t.Fatal("expected workspace admin to satisfy ws-1 admin/editor")
	}
	if claims.HasWorkspaceRole("ws-2", "viewer") {
		t.Fatal("workspace role must not apply to other workspace")
	}
	if claims.HasWorkspaceRole("ws-1", "admn") {
		t.Fatal("unknown workspace required role must fail closed")
	}
	if !(&Claims{Roles: []string{"superadmin"}}).HasWorkspaceRole("ws-2", "admin") {
		t.Fatal("global superadmin should override workspace role")
	}
}
