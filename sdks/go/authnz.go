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
	Sub           string          `json:"sub"`
	Iat           int64           `json:"iat"`
	Exp           int64           `json:"exp"`
	Jti           string          `json:"jti"`
	Type          string          `json:"type"`
	Iss           string          `json:"iss,omitempty"`
	Aud           json.RawMessage `json:"aud,omitempty"`
	FamilyID      string          `json:"family_id,omitempty"`
	Roles         []string        `json:"roles,omitempty"`
	WorkspaceID   string          `json:"workspace_id,omitempty"`
	WorkspaceRole string          `json:"workspace_role,omitempty"`
}

// Audiences returns all audience strings parsed from the JWT `aud` claim (string or array).
func (c *Claims) Audiences() []string {
	if c == nil || len(c.Aud) == 0 {
		return nil
	}
	var single string
	if err := json.Unmarshal(c.Aud, &single); err == nil {
		if single != "" {
			return []string{single}
		}
		return nil
	}
	var multi []string
	if err := json.Unmarshal(c.Aud, &multi); err == nil {
		return multi
	}
	return nil
}

func validateBaseURL(baseURL string, allowInsecureHTTP bool) (string, error) {
	cleaned := strings.TrimRight(strings.TrimSpace(baseURL), "/")
	u, err := url.Parse(cleaned)
	if err != nil || u.Scheme == "" || u.Host == "" {
		return "", fmt.Errorf("authnz: invalid base URL %q", baseURL)
	}
	scheme := strings.ToLower(u.Scheme)
	if scheme == "https" {
		return cleaned, nil
	}
	if scheme == "http" {
		host := strings.ToLower(u.Hostname())
		if allowInsecureHTTP || host == "localhost" || host == "127.0.0.1" || host == "::1" {
			return cleaned, nil
		}
		return "", fmt.Errorf("authnz: insecure http base URL %q rejected for non-loopback host (use https or set AllowInsecureHTTP)", baseURL)
	}
	return "", fmt.Errorf("authnz: unsupported URL scheme %q (expected https)", u.Scheme)
}

func newSafeHTTPClient() *http.Client {
	return &http.Client{
		Timeout: 5 * time.Second,
		CheckRedirect: func(_ *http.Request, _ []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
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

type refreshFlight struct {
	done chan struct{}
	err  error
}

// JWKSVerifierOptions configures a JWKSVerifier.
type JWKSVerifierOptions struct {
	CacheTTL           time.Duration
	MinRefreshInterval time.Duration
	Issuer             string
	Audience           string
	AllowInsecureHTTP  bool
	HTTPClient         *http.Client
}

// JWKSVerifier caches public Ed25519 keys from /.well-known/jwks.json and verifies access tokens locally.
//
// Includes single-flight JWKS refresh coalescing, unknown-kid cooldown + negative caching,
// HTTPS enforcement (loopback allowed by default), and optional iss/aud validation.
type JWKSVerifier struct {
	baseURL            string
	jwksURL            string
	cacheTTL           time.Duration
	minRefreshInterval time.Duration
	expectedIssuer     string
	expectedAudience   string
	allowInsecureHTTP  bool
	httpClient         *http.Client

	mu          sync.RWMutex
	keys        map[string]ed25519.PublicKey
	unknownKids map[string]time.Time
	expiresAt   time.Time
	lastRefresh time.Time

	flightMu sync.Mutex
	inFlight *refreshFlight
}

// NewJWKSVerifier creates a JWKS verifier targeting baseURL (e.g. "https://auth.example.com").
func NewJWKSVerifier(baseURL string, cacheTTL time.Duration) *JWKSVerifier {
	if cacheTTL <= 0 {
		cacheTTL = 5 * time.Minute
	}
	cleaned := strings.TrimRight(strings.TrimSpace(baseURL), "/")
	return &JWKSVerifier{
		baseURL:            cleaned,
		jwksURL:            cleaned + "/.well-known/jwks.json",
		cacheTTL:           cacheTTL,
		minRefreshInterval: 30 * time.Second,
		httpClient:         newSafeHTTPClient(),
		keys:               make(map[string]ed25519.PublicKey),
		unknownKids:        make(map[string]time.Time),
	}
}

// NewJWKSVerifierWithOptions creates a JWKS verifier with explicit issuer/audience/TLS/cooldown options.
func NewJWKSVerifierWithOptions(baseURL string, opts JWKSVerifierOptions) (*JWKSVerifier, error) {
	cleaned, err := validateBaseURL(baseURL, opts.AllowInsecureHTTP)
	if err != nil {
		return nil, err
	}
	ttl := opts.CacheTTL
	if ttl <= 0 {
		ttl = 5 * time.Minute
	}
	minInterval := opts.MinRefreshInterval
	if minInterval <= 0 {
		minInterval = 30 * time.Second
	}
	client := opts.HTTPClient
	if client == nil {
		client = newSafeHTTPClient()
	}
	return &JWKSVerifier{
		baseURL:            cleaned,
		jwksURL:            cleaned + "/.well-known/jwks.json",
		cacheTTL:           ttl,
		minRefreshInterval: minInterval,
		expectedIssuer:     strings.TrimRight(strings.TrimSpace(opts.Issuer), "/"),
		expectedAudience:   strings.TrimSpace(opts.Audience),
		allowInsecureHTTP:  opts.AllowInsecureHTTP,
		httpClient:         client,
		keys:               make(map[string]ed25519.PublicKey),
		unknownKids:        make(map[string]time.Time),
	}, nil
}

func (v *JWKSVerifier) refreshSingleFlight(ctx context.Context) error {
	if _, err := validateBaseURL(v.baseURL, v.allowInsecureHTTP); err != nil {
		return err
	}

	v.flightMu.Lock()
	if f := v.inFlight; f != nil {
		v.flightMu.Unlock()
		select {
		case <-f.done:
			return f.err
		case <-ctx.Done():
			return ctx.Err()
		}
	}
	f := &refreshFlight{done: make(chan struct{})}
	v.inFlight = f
	v.flightMu.Unlock()

	err := v.doRefresh(ctx)

	v.flightMu.Lock()
	f.err = err
	close(f.done)
	v.inFlight = nil
	v.flightMu.Unlock()
	return err
}

func (v *JWKSVerifier) doRefresh(ctx context.Context) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, v.jwksURL, nil)
	if err != nil {
		return err
	}
	req.Header.Set("Accept", "application/json")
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
		if k.Kty == "OKP" && k.Crv == "Ed25519" && (k.Alg == "" || k.Alg == "EdDSA") && k.X != "" && k.Kid != "" {
			raw, err := base64.RawURLEncoding.DecodeString(k.X)
			if err == nil && len(raw) == ed25519.PublicKeySize {
				next[k.Kid] = ed25519.PublicKey(raw)
			}
		}
	}
	now := time.Now()
	v.mu.Lock()
	v.keys = next
	v.unknownKids = make(map[string]time.Time)
	v.lastRefresh = now
	v.expiresAt = now.Add(v.cacheTTL)
	v.mu.Unlock()
	return nil
}

func (v *JWKSVerifier) recordUnknownKid(kid string) {
	if kid == "" {
		return
	}
	now := time.Now()
	v.mu.Lock()
	if len(v.unknownKids) >= 1000 {
		for k, exp := range v.unknownKids {
			if now.After(exp) {
				delete(v.unknownKids, k)
			}
		}
		if len(v.unknownKids) >= 1000 {
			v.unknownKids = make(map[string]time.Time)
		}
	}
	ttl := v.minRefreshInterval
	if ttl < time.Second {
		ttl = time.Second
	}
	v.unknownKids[kid] = now.Add(ttl)
	v.mu.Unlock()
}

func (v *JWKSVerifier) lookupKey(ctx context.Context, kid string) (ed25519.PublicKey, error) {
	now := time.Now()
	v.mu.RLock()
	expired := v.lastRefresh.IsZero() || now.After(v.expiresAt)
	key, ok := v.keys[kid]
	negExp, negHit := v.unknownKids[kid]
	cooldownElapsed := v.lastRefresh.IsZero() || now.Sub(v.lastRefresh) >= v.minRefreshInterval
	v.mu.RUnlock()

	if !expired && ok {
		return key, nil
	}
	if !expired && negHit && now.Before(negExp) {
		return nil, fmt.Errorf("authnz: signing key kid=%q not found in JWKS", kid)
	}

	if expired || cooldownElapsed {
		if err := v.refreshSingleFlight(ctx); err != nil {
			return nil, err
		}
		v.mu.RLock()
		key, ok = v.keys[kid]
		v.mu.RUnlock()
	}

	if !ok {
		v.recordUnknownKid(kid)
		return nil, fmt.Errorf("authnz: signing key kid=%q not found in JWKS", kid)
	}
	return key, nil
}

// VerifyAccessToken validates an EdDSA JWT signature, required claims, expiry, token type, and optional iss/aud.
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
	if strings.TrimSpace(claims.Sub) == "" || strings.TrimSpace(claims.Jti) == "" || claims.Iat <= 0 || claims.Exp <= 0 {
		return nil, errors.New("authnz: jwt missing required claims (sub, jti, iat, exp)")
	}
	if time.Now().Unix() >= claims.Exp {
		return nil, errors.New("authnz: token expired")
	}
	if claims.Type != "access" {
		return nil, fmt.Errorf("authnz: invalid token type %q", claims.Type)
	}
	if v.expectedIssuer != "" {
		actualIss := strings.TrimRight(strings.TrimSpace(claims.Iss), "/")
		if actualIss != v.expectedIssuer {
			return nil, fmt.Errorf("authnz: issuer mismatch: expected %q, got %q", v.expectedIssuer, actualIss)
		}
	}
	if v.expectedAudience != "" {
		matched := false
		for _, a := range claims.Audiences() {
			if a == v.expectedAudience {
				matched = true
				break
			}
		}
		if !matched {
			return nil, fmt.Errorf("authnz: audience mismatch: expected %q", v.expectedAudience)
		}
	}
	return &claims, nil
}

// Client interacts with Auth N&Z RFC 7662 introspection and authorization APIs.
type Client struct {
	BaseURL           string
	ClientID          string
	ClientSecret      string
	AllowInsecureHTTP bool
	HTTPClient        *http.Client
}

// IntrospectResult mirrors the RFC 7662 /oauth/introspect JSON payload.
type IntrospectResult struct {
	Active        bool     `json:"active"`
	Sub           string   `json:"sub,omitempty"`
	Jti           string   `json:"jti,omitempty"`
	Iss           string   `json:"iss,omitempty"`
	Roles         []string `json:"roles,omitempty"`
	WorkspaceID   string   `json:"workspace_id,omitempty"`
	WorkspaceRole string   `json:"workspace_role,omitempty"`
}

func (c *Client) httpClient() *http.Client {
	if c.HTTPClient != nil {
		return c.HTTPClient
	}
	return newSafeHTTPClient()
}

// Introspect calls POST /oauth/introspect (RFC 7662) to check real-time revocation status.
func (c *Client) Introspect(ctx context.Context, token string) (*IntrospectResult, error) {
	base, err := validateBaseURL(c.BaseURL, c.AllowInsecureHTTP)
	if err != nil {
		return nil, err
	}
	form := url.Values{}
	form.Set("token", token)
	endpoint := base + "/oauth/introspect"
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
	base, err := validateBaseURL(c.BaseURL, c.AllowInsecureHTTP)
	if err != nil {
		return false, err
	}
	body, err := json.Marshal(map[string]any{
		"action":              action,
		"resource_type":       resourceType,
		"resource_id":         resourceID,
		"resource_attributes": attrs,
	})
	if err != nil {
		return false, err
	}
	endpoint := base + "/authz/check"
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

// WebhookReplayCache provides bounded in-memory deduplication for `webhook-id` headers.
type WebhookReplayCache struct {
	mu         sync.Mutex
	seen       map[string]int64
	maxEntries int
}

// NewWebhookReplayCache creates a bounded webhook-id replay cache.
func NewWebhookReplayCache(maxEntries int) *WebhookReplayCache {
	if maxEntries < 16 {
		maxEntries = 10000
	}
	return &WebhookReplayCache{
		seen:       make(map[string]int64),
		maxEntries: maxEntries,
	}
}

// CheckAndRecord returns true if msgID has not been seen within ttlSecs (and records it), or false if replayed.
func (rc *WebhookReplayCache) CheckAndRecord(msgID string, ttlSecs, nowUnix int64) bool {
	if rc == nil || msgID == "" {
		return true
	}
	if nowUnix <= 0 {
		nowUnix = time.Now().Unix()
	}
	if ttlSecs <= 0 {
		ttlSecs = 300
	}
	rc.mu.Lock()
	defer rc.mu.Unlock()
	if len(rc.seen) >= rc.maxEntries {
		for k, exp := range rc.seen {
			if exp <= nowUnix {
				delete(rc.seen, k)
			}
		}
		if len(rc.seen) >= rc.maxEntries {
			rc.seen = make(map[string]int64)
		}
	}
	if exp, exists := rc.seen[msgID]; exists && exp > nowUnix {
		return false
	}
	rc.seen[msgID] = nowUnix + ttlSecs
	return true
}

// VerifyStandardWebhook verifies Standard Webhooks HMAC-SHA256 headers in constant time.
// Passing toleranceSecs <= 0 defaults to 300 seconds (never disables the replay window).
func VerifyStandardWebhook(secret, msgID string, timestamp int64, payload []byte, sigHeader string, toleranceSecs int64, nowUnix int64) bool {
	return VerifyStandardWebhookWithReplay(secret, msgID, timestamp, payload, sigHeader, toleranceSecs, nowUnix, nil)
}

// VerifyStandardWebhookWithReplay verifies Standard Webhooks signatures and optionally deduplicates msgID.
func VerifyStandardWebhookWithReplay(secret, msgID string, timestamp int64, payload []byte, sigHeader string, toleranceSecs int64, nowUnix int64, replayCache *WebhookReplayCache) bool {
	if nowUnix == 0 {
		nowUnix = time.Now().Unix()
	}
	if toleranceSecs <= 0 {
		toleranceSecs = 300
	}
	diff := nowUnix - timestamp
	if diff < 0 {
		diff = -diff
	}
	if diff > toleranceSecs {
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

	valid := false
	for _, part := range strings.Fields(sigHeader) {
		if strings.HasPrefix(part, "v1,") {
			candidate := strings.TrimPrefix(part, "v1,")
			if len(candidate) == len(expected) && subtle.ConstantTimeCompare([]byte(candidate), []byte(expected)) == 1 {
				valid = true
				break
			}
		}
	}
	if !valid {
		return false
	}
	return replayCache.CheckAndRecord(msgID, toleranceSecs, nowUnix)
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

var workspaceRoleHierarchy = map[string]int{
	"admin":  3,
	"editor": 2,
	"viewer": 1,
}

func hasRole(roles []string, required string) bool {
	reqLevel, ok := roleHierarchy[strings.ToLower(strings.TrimSpace(required))]
	if !ok {
		return false
	}
	for _, r := range roles {
		if lvl, valid := roleHierarchy[strings.ToLower(strings.TrimSpace(r))]; valid && lvl >= reqLevel {
			return true
		}
	}
	return false
}

// HasRole evaluates fail-closed global role hierarchy membership on Claims.
func (c *Claims) HasRole(required string) bool {
	if c == nil {
		return false
	}
	return hasRole(c.Roles, required)
}

// HasWorkspaceRole evaluates fail-closed workspace role membership against workspace_id + workspace_role.
func (c *Claims) HasWorkspaceRole(workspaceID, required string) bool {
	if c == nil || strings.TrimSpace(workspaceID) == "" {
		return false
	}
	reqLevel, ok := workspaceRoleHierarchy[strings.ToLower(strings.TrimSpace(required))]
	if !ok {
		return false
	}
	if hasRole(c.Roles, "superadmin") {
		return true
	}
	if c.WorkspaceID != workspaceID {
		return false
	}
	lvl, valid := workspaceRoleHierarchy[strings.ToLower(strings.TrimSpace(c.WorkspaceRole))]
	return valid && lvl >= reqLevel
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

// MiddlewareOptions configures RequireAuthWithOptions (supporting real-time introspection and error callbacks).
type MiddlewareOptions struct {
	Verifier              *JWKSVerifier
	Client                *Client
	Introspect            bool
	RequiredRole          string
	RequiredWorkspaceRole string
	WorkspaceIDExtractor  func(*http.Request) string
	// OnError receives internal verification/introspection errors for structured server-side logging
	// while clients always receive a sanitized error message.
	OnError func(r *http.Request, err error)
}

// RequireAuthWithOptions returns a net/http middleware supporting optional RFC 7662 introspection,
// global/workspace role guards, and sanitized error responses.
func RequireAuthWithOptions(opts MiddlewareOptions) func(http.Handler) http.Handler {
	if opts.Verifier == nil {
		panic("authnz: MiddlewareOptions.Verifier is required")
	}
	if opts.Introspect && opts.Client == nil {
		panic("authnz: MiddlewareOptions.Introspect requires a non-nil Client")
	}
	if opts.RequiredRole != "" {
		if _, ok := roleHierarchy[strings.ToLower(strings.TrimSpace(opts.RequiredRole))]; !ok {
			panic(fmt.Sprintf("authnz: unknown requiredRole %q", opts.RequiredRole))
		}
	}
	if opts.RequiredWorkspaceRole != "" {
		if _, ok := workspaceRoleHierarchy[strings.ToLower(strings.TrimSpace(opts.RequiredWorkspaceRole))]; !ok {
			panic(fmt.Sprintf("authnz: unknown workspace requiredRole %q", opts.RequiredWorkspaceRole))
		}
	}
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			tok := extractToken(r)
			if tok == "" {
				writeProblem(w, http.StatusUnauthorized, "UNAUTHORIZED", "Unauthorized", "Missing access token.")
				return
			}
			claims, err := opts.Verifier.VerifyAccessToken(r.Context(), tok)
			if err != nil {
				if opts.OnError != nil {
					opts.OnError(r, err)
				}
				writeProblem(w, http.StatusUnauthorized, "INVALID_TOKEN", "Unauthorized", "Invalid or expired token.")
				return
			}
			if opts.Client != nil {
				intro, err := opts.Client.Introspect(r.Context(), tok)
				if err != nil {
					if opts.OnError != nil {
						opts.OnError(r, err)
					}
					writeProblem(w, http.StatusServiceUnavailable, "INTROSPECT_FAILED", "Service Unavailable", "Token verification service unavailable.")
					return
				}
				if !intro.Active {
					writeProblem(w, http.StatusUnauthorized, "TOKEN_REVOKED", "Unauthorized", "Token has been revoked.")
					return
				}
			}
			if opts.RequiredRole != "" && !claims.HasRole(opts.RequiredRole) {
				writeProblem(w, http.StatusForbidden, "FORBIDDEN", "Forbidden", "Missing required role: "+opts.RequiredRole)
				return
			}
			if opts.RequiredWorkspaceRole != "" {
				wsID := ""
				if opts.WorkspaceIDExtractor != nil {
					wsID = opts.WorkspaceIDExtractor(r)
				}
				if !claims.HasWorkspaceRole(wsID, opts.RequiredWorkspaceRole) {
					writeProblem(w, http.StatusForbidden, "FORBIDDEN", "Forbidden", "Missing required workspace role: "+opts.RequiredWorkspaceRole)
					return
				}
			}
			ctx := context.WithValue(r.Context(), claimsCtxKey{}, claims)
			next.ServeHTTP(w, r.WithContext(ctx))
		})
	}
}

// RequireAuth returns a standard net/http middleware verifying EdDSA tokens (and optional minimum global role).
// Panics at middleware construction time if a non-empty requiredRole is not in the known role hierarchy.
func RequireAuth(verifier *JWKSVerifier, requiredRole string) func(http.Handler) http.Handler {
	return RequireAuthWithOptions(MiddlewareOptions{
		Verifier:     verifier,
		RequiredRole: requiredRole,
	})
}

// RequireWorkspaceRole returns a standard net/http middleware enforcing workspace membership and role
// against `workspace_id` and `workspace_role` claims (with global `superadmin` override).
// Panics at middleware construction time if requiredRole is not a valid workspace role.
func RequireWorkspaceRole(
	verifier *JWKSVerifier,
	workspaceIDExtractor func(*http.Request) string,
	requiredRole string,
) func(http.Handler) http.Handler {
	return RequireAuthWithOptions(MiddlewareOptions{
		Verifier:              verifier,
		RequiredWorkspaceRole: requiredRole,
		WorkspaceIDExtractor:  workspaceIDExtractor,
	})
}
