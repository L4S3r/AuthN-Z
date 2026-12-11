// Package authnz provides a zero-dependency Go client, EdDSA (Ed25519) JWKS verifier,
// Standard Webhooks HMAC-SHA256 verifier, and net/http authentication/RBAC middleware
// for the Auth N&Z standalone IAM service.
package authnz

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"
)

// Claims represents a verified Auth N&Z JWT payload.
type Claims struct {
	Sub         string   `json:"sub"`
	Iat         int64    `json:"iat"`
	Exp         int64    `json:"exp"`
	Jti         string   `json:"jti"`
	Type        string   `json:"type"`
	FamilyID    string   `json:"family_id,omitempty"`
	Roles       []string `json:"roles,omitempty"`
	WorkspaceID string   `json:"workspace_id,omitempty"`
}

type jwkKey struct {
	Kty string `json:"kty"`
	Crv string `json:"crv"`
	Alg string `json:"alg"`
	Kid string `json:"kid"`
	X   string `json:"x"`
}

type jwksDoc struct {
	Keys []jwkKey `json:"keys"`
}

// JWKSVerifier caches public Ed25519 keys from /.well-known/jwks.json and verifies access tokens locally.
type JWKSVerifier struct {
	jwksURL    string
	cacheTTL   time.Duration
	httpClient *http.Client

	mu        sync.RWMutex
	keys      map[string]ed25519.PublicKey
	expiresAt time.Time
}

// NewJWKSVerifier creates a JWKS verifier targeting baseURL (e.g. "http://authnz:8000").
func NewJWKSVerifier(baseURL string, cacheTTL time.Duration) *JWKSVerifier {
	if cacheTTL <= 0 {
		cacheTTL = 5 * time.Minute
	}
	return &JWKSVerifier{
		jwksURL:    strings.TrimRight(baseURL, "/") + "/.well-known/jwks.json",
		cacheTTL:   cacheTTL,
		httpClient: &http.Client{Timeout: 5 * time.Second},
		keys:       make(map[string]ed25519.PublicKey),
	}
}

func (v *JWKSVerifier) refresh(ctx context.Context) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, v.jwksURL, nil)
	if err != nil {
		return err
	}
	resp, err := v.httpClient.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("authnz: jwks returned HTTP %d", resp.StatusCode)
	}
	var doc jwksDoc
	if err := json.NewDecoder(resp.Body).Decode(&doc); err != nil {
		return err
	}
	next := make(map[string]ed25519.PublicKey, len(doc.Keys))
	for _, k := range doc.Keys {
		if k.Kty == "OKP" && k.Crv == "Ed25519" && k.X != "" && k.Kid != "" {
			raw, err := base64.RawURLEncoding.DecodeString(k.X)
			if err == nil && len(raw) == ed25519.PublicKeySize {
				next[k.Kid] = ed25519.PublicKey(raw)
			}
		}
	}
	v.mu.Lock()
	v.keys = next
	v.expiresAt = time.Now().Add(v.cacheTTL)
	v.mu.Unlock()
	return nil
}

func (v *JWKSVerifier) lookupKey(ctx context.Context, kid string) (ed25519.PublicKey, error) {
	v.mu.RLock()
	expired := time.Now().After(v.expiresAt)
	key, ok := v.keys[kid]
	v.mu.RUnlock()

	if expired || !ok {
		if err := v.refresh(ctx); err != nil {
			return nil, err
		}
		v.mu.RLock()
		key, ok = v.keys[kid]
		v.mu.RUnlock()
	}
	if !ok {
		return nil, fmt.Errorf("authnz: signing key kid=%q not found in JWKS", kid)
	}
	return key, nil
}

// VerifyAccessToken validates an EdDSA JWT signature, expiry, and token type.
func (v *JWKSVerifier) VerifyAccessToken(ctx context.Context, token string) (*Claims, error) {
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		return nil, errors.New("authnz: malformed jwt")
	}
	hdrBytes, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil {
		return nil, err
	}
	var hdr struct {
		Alg string `json:"alg"`
		Kid string `json:"kid"`
	}
	if err := json.Unmarshal(hdrBytes, &hdr); err != nil {
		return nil, err
	}
	if hdr.Alg != "EdDSA" {
		return nil, fmt.Errorf("authnz: unsupported alg %q (expected EdDSA)", hdr.Alg)
	}
	pub, err := v.lookupKey(ctx, hdr.Kid)
	if err != nil {
		return nil, err
	}
	sig, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil {
		return nil, err
	}
	signingInput := []byte(parts[0] + "." + parts[1])
	if !ed25519.Verify(pub, signingInput, sig) {
		return nil, errors.New("authnz: invalid jwt signature")
	}

	payloadBytes, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return nil, err
	}
	var claims Claims
	if err := json.Unmarshal(payloadBytes, &claims); err != nil {
		return nil, err
	}
	if time.Now().Unix() >= claims.Exp {
		return nil, errors.New("authnz: token expired")
	}
	if claims.Type != "access" {
		return nil, fmt.Errorf("authnz: invalid token type %q", claims.Type)
	}
	return &claims, nil
}

// Client interacts with Auth N&Z RFC 7662 introspection and authorization APIs.
type Client struct {
	BaseURL      string
	ClientID     string
	ClientSecret string
	HTTPClient   *http.Client
}

// IntrospectResult mirrors the RFC 7662 /oauth/introspect JSON payload.
type IntrospectResult struct {
	Active      bool     `json:"active"`
	Sub         string   `json:"sub,omitempty"`
	Jti         string   `json:"jti,omitempty"`
	Roles       []string `json:"roles,omitempty"`
	WorkspaceID string   `json:"workspace_id,omitempty"`
}

func (c *Client) httpClient() *http.Client {
	if c.HTTPClient != nil {
		return c.HTTPClient
	}
	return &http.Client{Timeout: 5 * time.Second}
}

// Introspect calls POST /oauth/introspect (RFC 7662) to check real-time revocation status.
func (c *Client) Introspect(ctx context.Context, token string) (*IntrospectResult, error) {
	form := url.Values{}
	form.Set("token", token)
	endpoint := strings.TrimRight(c.BaseURL, "/") + "/oauth/introspect"
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, strings.NewReader(form.Encode()))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	if c.ClientID != "" && c.ClientSecret != "" {
		req.SetBasicAuth(c.ClientID, c.ClientSecret)
	}
	resp, err := c.httpClient().Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("authnz: introspect returned HTTP %d", resp.StatusCode)
	}
	var out IntrospectResult
	if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
		return nil, err
	}
	return &out, nil
}

// CheckPermission queries POST /authz/check for fine-grained RBAC/ABAC/OPA policy evaluation.
func (c *Client) CheckPermission(ctx context.Context, accessToken, action, resourceType, resourceID string, attrs map[string]any) (bool, error) {
	body, err := json.Marshal(map[string]any{
		"action":              action,
		"resource_type":       resourceType,
		"resource_id":         resourceID,
		"resource_attributes": attrs,
	})
	if err != nil {
		return false, err
	}
	endpoint := strings.TrimRight(c.BaseURL, "/") + "/authz/check"
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(body))
	if err != nil {
		return false, err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+accessToken)
	resp, err := c.httpClient().Do(req)
	if err != nil {
		return false, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return false, fmt.Errorf("authnz: /authz/check returned HTTP %d", resp.StatusCode)
	}
	var res struct {
		Allowed bool `json:"allowed"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&res); err != nil {
		return false, err
	}
	return res.Allowed, nil
}

// VerifyStandardWebhook verifies Standard Webhooks HMAC-SHA256 headers in constant time.
func VerifyStandardWebhook(secret, msgID string, timestamp int64, payload []byte, sigHeader string, toleranceSecs int64, nowUnix int64) bool {
	if nowUnix == 0 {
		nowUnix = time.Now().Unix()
	}
	diff := nowUnix - timestamp
	if diff < 0 {
		diff = -diff
	}
	if toleranceSecs > 0 && diff > toleranceSecs {
		return false
	}

	var key []byte
	if strings.HasPrefix(secret, "whsec_") {
		dec, err := base64.StdEncoding.DecodeString(strings.TrimPrefix(secret, "whsec_"))
		if err != nil {
			return false
		}
		key = dec
	} else {
		key = []byte(secret)
	}

	mac := hmac.New(sha256.New, key)
	mac.Write([]byte(fmt.Sprintf("%s.%d.", msgID, timestamp)))
	mac.Write(payload)
	expected := base64.StdEncoding.EncodeToString(mac.Sum(nil))

	for _, part := range strings.Fields(sigHeader) {
		if strings.HasPrefix(part, "v1,") {
			candidate := strings.TrimPrefix(part, "v1,")
			if len(candidate) == len(expected) && subtle.ConstantTimeCompare([]byte(candidate), []byte(expected)) == 1 {
				return true
			}
		}
	}
	return false
}

type claimsCtxKey struct{}

// ClaimsFromContext retrieves verified Claims attached by RequireAuth middleware.
func ClaimsFromContext(ctx context.Context) (*Claims, bool) {
	c, ok := ctx.Value(claimsCtxKey{}).(*Claims)
	return c, ok
}

var roleHierarchy = map[string]int{
	"superadmin": 5,
	"admin":      4,
	"developer":  3,
	"editor":     2,
	"viewer":     1,
}

func hasRole(roles []string, required string) bool {
	reqLevel := roleHierarchy[strings.ToLower(required)]
	for _, r := range roles {
		if roleHierarchy[strings.ToLower(r)] >= reqLevel {
			return true
		}
	}
	return false
}

func writeProblem(w http.ResponseWriter, status int, code, title, detail string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(map[string]any{
		"type":   "https://errors.authnz.dev/" + strings.ReplaceAll(strings.ToLower(code), "_", "-"),
		"title":  title,
		"status": status,
		"detail": detail,
		"code":   code,
	})
}

func extractToken(r *http.Request) string {
	auth := r.Header.Get("Authorization")
	if strings.HasPrefix(strings.ToLower(auth), "bearer ") {
		return strings.TrimSpace(auth[7:])
	}
	if cookie, err := r.Cookie("access_token"); err == nil && cookie.Value != "" {
		return cookie.Value
	}
	return ""
}

// RequireAuth returns a standard net/http middleware verifying EdDSA tokens (and optional minimum role).
func RequireAuth(verifier *JWKSVerifier, requiredRole string) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			tok := extractToken(r)
			if tok == "" {
				writeProblem(w, http.StatusUnauthorized, "UNAUTHORIZED", "Unauthorized", "Missing access token.")
				return
			}
			claims, err := verifier.VerifyAccessToken(r.Context(), tok)
			if err != nil {
				writeProblem(w, http.StatusUnauthorized, "INVALID_TOKEN", "Unauthorized", err.Error())
				return
			}
			if requiredRole != "" && !hasRole(claims.Roles, requiredRole) {
				writeProblem(w, http.StatusForbidden, "FORBIDDEN", "Forbidden", "Missing required role: "+requiredRole)
				return
			}
			ctx := context.WithValue(r.Context(), claimsCtxKey{}, claims)
			next.ServeHTTP(w, r.WithContext(ctx))
		})
	}
}
