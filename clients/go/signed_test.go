package tinysesam

import (
	"crypto/ed25519"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"reflect"
	"sync/atomic"
	"testing"
)

// Signed header mode (spec section 4a, ADR-21). Key B is the identity key of these tests, key A the gate key, X the
// attacker's.

func mintTyp(t testing.TB, name, typ string, claims map[string]any) string {
	t.Helper()
	priv := testPrivateKey(t, name)
	return mintHead(t, priv, map[string]any{"alg": "EdDSA", "typ": typ, "kid": KeyID(priv.Public().(ed25519.PublicKey))}, claims)
}

func mintHead(t testing.TB, priv ed25519.PrivateKey, head, claims map[string]any) string {
	t.Helper()
	enc := func(v any) string {
		b, err := json.Marshal(v)
		if err != nil {
			t.Fatal(err)
		}
		return base64.RawURLEncoding.EncodeToString(b)
	}
	input := enc(head) + "." + enc(claims)
	return input + "." + base64.RawURLEncoding.EncodeToString(ed25519.Sign(priv, []byte(input)))
}

// apiKeyClaims are the claims TinySesam signs for a request with an API key at testNow (identity_token_ttl_sec 60).
func apiKeyClaims() map[string]any {
	return map[string]any{
		"iss": testIssuer, "aud": testAudience, "sub": "7", "iat": testNow, "nbf": testNow, "exp": testNow + 60,
		"jti": "id-test", "ts_user": "ci-bot", "ts_name": "CI bot", "ts_email": "", "ts_groups": "editors",
		"ts_id": "7", "ts_auth": "apikey", "ts_kind": "service", "ts_perms": "docs.read",
	}
}

// headersOf are the Remote-* headers the proxy sets for claims — empty values left out, as the templates do.
func headersOf(claims map[string]any) http.Header {
	h := http.Header{}
	names := DefaultHeaderNames
	for i, name := range append(names.list(), names.Tenant) {
		if v, _ := claims[slotClaims[i]].(string); v != "" {
			h.Set(name, v)
		}
	}
	return h
}

func signedGate(t testing.TB, mod func(*Config)) *Gate {
	t.Helper()
	cfg := Config{Mode: SignedHeaderMode, Issuer: testIssuer, Audience: testAudience,
		IdentityKeys: []string{testGateKey(t, "B")}}
	if mod != nil {
		mod(&cfg)
	}
	g, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	g.now = func() int64 { return testNow }
	return g
}

func signedRequest(token string, h http.Header) *http.Request {
	r := httptest.NewRequest(http.MethodGet, "https://app.example.com/", nil)
	for k, vs := range h {
		for _, v := range vs {
			r.Header.Add(k, v)
		}
	}
	if token != "" {
		r.Header.Set(DefaultIdentityHeader, token)
	}
	return r
}

func wantClass(t *testing.T, what string, err error, class ErrorClass) {
	t.Helper()
	if err == nil {
		t.Fatalf("%s: accepted, want %s", what, class)
	}
	if got := ClassOf(err); got != class {
		t.Fatalf("%s: class %s, want %s (%v)", what, got, class, err)
	}
}

func TestSignedConfig(t *testing.T) {
	b := testGateKey(t, "B")
	signed := func(c Config) Config {
		c.Mode = SignedHeaderMode
		if c.Issuer == "" {
			c.Issuer = testIssuer
		}
		if c.Audience == "" {
			c.Audience = testAudience
		}
		return c
	}
	bad := map[string]Config{
		"no key":                 signed(Config{}),
		"keys and JWKS":          signed(Config{IdentityKeys: []string{b}, IdentityJWKSURL: "https://auth.example.com/auth/identity/jwks.json"}),
		"gate key set":           signed(Config{IdentityJWKSURL: "https://auth.example.com/auth/gate/jwks.json"}),
		"approval key set":       signed(Config{IdentityJWKSURL: "https://auth.example.com/auth/approvals/jwks.json/"}),
		"http to a public host":  signed(Config{IdentityJWKSURL: "http://auth.example.com/auth/identity/jwks.json"}),
		"gate keys given":        signed(Config{IdentityKeys: []string{b}, GateKeys: []string{b}}),
		"gate JWKS given":        signed(Config{IdentityKeys: []string{b}, JWKSURL: "https://auth.example.com/auth/gate/jwks.json"}),
		"token header given":     signed(Config{IdentityKeys: []string{b}, TokenHeader: "X-TinySesam-Gate-Token"}),
		"cookie given":           signed(Config{IdentityKeys: []string{b}, CookieName: "c"}),
		"token hosts given":      signed(Config{IdentityKeys: []string{b}, TokenHosts: map[string]TokenHost{}}),
		"no issuer":              {Mode: SignedHeaderMode, Audience: testAudience, IdentityKeys: []string{b}},
		"no audience":            {Mode: SignedHeaderMode, Issuer: testIssuer, IdentityKeys: []string{b}},
		"leeway 61":              signed(Config{IdentityKeys: []string{b}, LeewaySeconds: 61}),
		"short key":              signed(Config{IdentityKeys: []string{"AAAA"}}),
		"HTTP client, fixed key": signed(Config{IdentityKeys: []string{b}, HTTPClient: &http.Client{}}),
		"identity header = user": signed(Config{IdentityKeys: []string{b}, IdentityHeader: "remote-user"}),
		"bad identity header":    signed(Config{IdentityKeys: []string{b}, IdentityHeader: "X Identity"}),
		"identity keys, header":  {Mode: HeaderMode, IdentityKeys: []string{b}},
		"identity JWKS, token":   {Mode: TokenMode, Issuer: testIssuer, Audience: testAudience, GateKeys: []string{b}, IdentityJWKSURL: "https://auth.example.com/auth/identity/jwks.json"},
		"identity header, token": {Mode: TokenMode, Issuer: testIssuer, Audience: testAudience, GateKeys: []string{b}, IdentityHeader: "X-I"},
		"token mode, identity set": {Mode: TokenMode, Issuer: testIssuer, Audience: testAudience,
			JWKSURL: "https://auth.example.com/auth/identity/jwks.json"},
	}
	for name, cfg := range bad {
		if _, err := New(cfg); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	good := map[string]Config{
		"fixed key":     signed(Config{IdentityKeys: []string{b}}),
		"JWKS":          signed(Config{IdentityJWKSURL: "https://auth.example.com/auth/identity/jwks.json"}),
		"JWKS loopback": signed(Config{IdentityJWKSURL: "http://127.0.0.1:8080/auth/identity/jwks.json", HTTPClient: &http.Client{}}),
		"with peers":    signed(Config{IdentityKeys: []string{b}, TrustedProxies: []netip.Prefix{netip.MustParsePrefix("192.0.2.1/32")}}),
		"own header":    signed(Config{IdentityKeys: []string{b}, IdentityHeader: "X-Identity"}),
		"tenants":       signed(Config{IdentityKeys: []string{b}, Tenants: map[string]string{"app.example.com": "acme"}}),
	}
	for name, cfg := range good {
		if _, err := New(cfg); err != nil {
			t.Errorf("%s: refused: %v", name, err)
		}
	}
}

func TestSignedEveryKindOfSignIn(t *testing.T) {
	g := signedGate(t, nil)
	for _, auth := range []string{"session", "apikey", "oauth", "app-password"} {
		c := apiKeyClaims()
		c["ts_auth"], c["ts_kind"] = auth, "user"
		id, err := g.Identify(signedRequest(mintTyp(t, "B", identityTokenType, c), headersOf(c)))
		if err != nil {
			t.Fatalf("%s: %v", auth, err)
		}
		if id.User != "ci-bot" || id.ID != "7" || id.Auth != auth || !id.HasRole("editors") || !id.HasPermission("docs.read") {
			t.Fatalf("%s: identity %+v", auth, id)
		}
		if (id.Kind == KindSession) != (auth == "session") {
			t.Fatalf("%s: kind %s", auth, id.Kind)
		}
	}
	// A service account with an API key: the identity comes from the claims.
	c := apiKeyClaims()
	id, err := g.Identify(signedRequest(mintTyp(t, "B", identityTokenType, c), headersOf(c)))
	if err != nil || !id.IsService() || id.Email != "" {
		t.Fatalf("service account: %+v %v", id, err)
	}
	// An empty claim equals an empty header as well as an absent one.
	h := headersOf(c)
	h.Set("Remote-Email", "")
	if _, err := g.Identify(signedRequest(mintTyp(t, "B", identityTokenType, c), h)); err != nil {
		t.Fatalf("empty header for an empty claim: %v", err)
	}
	// UTF-8 names pass byte for byte (TinySesam sends UTF-8 through Latin-1-transparent headers).
	c["ts_name"] = "Jürgen Иван"
	if id, err := g.Identify(signedRequest(mintTyp(t, "B", identityTokenType, c), headersOf(c))); err != nil || id.Name != "Jürgen Иван" {
		t.Fatalf("UTF-8 name: %+v %v", id, err)
	}
}

func TestSignedHeaderTripwire(t *testing.T) {
	g := signedGate(t, nil)
	c := apiKeyClaims()
	tok := mintTyp(t, "B", identityTokenType, c)

	h := headersOf(c)
	h.Set("Remote-Groups", "editors,admin")
	_, err := g.Identify(signedRequest(tok, h))
	wantClass(t, "a group added in the header", err, ClassHeaderMismatch)

	h = headersOf(c)
	h.Set("Remote-User", "boss")
	_, err = g.Identify(signedRequest(tok, h))
	wantClass(t, "another user in the header", err, ClassHeaderMismatch)

	h = headersOf(c)
	h.Set("Remote-Tenant", "acme")
	_, err = g.Identify(signedRequest(tok, h))
	wantClass(t, "a header without a claim", err, ClassHeaderMismatch)

	h = headersOf(c)
	h.Del("Remote-Permissions")
	_, err = g.Identify(signedRequest(tok, h))
	wantClass(t, "a claim without its header", err, ClassHeaderMismatch)

	h = headersOf(c)
	h.Add("Remote-Groups", "editors")
	_, err = g.Identify(signedRequest(tok, h))
	wantClass(t, "a header twice", err, ClassHeaderMismatch)

	h = headersOf(c)
	h["remote-groups"] = []string{"admin"} // a second spelling as a second key of a hand-built header
	_, err = g.Identify(signedRequest(tok, h))
	wantClass(t, "a header in a second spelling", err, ClassHeaderMismatch)

	// Twice where the claim is empty: both copies empty is no proof — r.Header.Get would read the forged one.
	h = headersOf(c)
	h.Del("Remote-Email")
	h.Add("Remote-Email", "")
	h.Add("Remote-Email", "boss@example.com")
	_, err = g.Identify(signedRequest(tok, h))
	wantClass(t, "a header twice where the claim is empty", err, ClassHeaderMismatch)

	// Remote-* without an identity token: refused, never read as in header mode (no silent way back).
	_, err = g.Identify(signedRequest("", headersOf(c)))
	wantClass(t, "Remote-* without a token", err, ClassHeaderMismatch)
	h = http.Header{}
	h.Set("Remote-Groups", "admin")
	_, err = g.Identify(signedRequest("", h))
	wantClass(t, "Remote-Groups alone without a token", err, ClassHeaderMismatch)
	// Nothing at all: anonymous.
	_, err = g.Identify(signedRequest("", nil))
	wantClass(t, "no token, no header", err, ClassUnauthenticated)

	r := signedRequest(tok, headersOf(c))
	r.Header.Add(DefaultIdentityHeader, tok)
	_, err = g.Identify(r)
	wantClass(t, "two identity headers", err, ClassMalformed)

	// Renamed headers: the tripwire follows HeaderNames.
	gr := signedGate(t, func(cfg *Config) { cfg.HeaderNames = HeaderNames{User: "X-User"} })
	h = headersOf(c)
	h.Set("X-User", h.Get("Remote-User"))
	h.Del("Remote-User")
	if _, err := gr.Identify(signedRequest(tok, h)); err != nil {
		t.Fatalf("renamed user header: %v", err)
	}
	h.Set("X-User", "boss")
	_, err = gr.Identify(signedRequest(tok, h))
	wantClass(t, "renamed header with another user", err, ClassHeaderMismatch)
}

func TestSignedTokenAttacks(t *testing.T) {
	g := signedGate(t, nil)
	c := apiKeyClaims()
	h := headersOf(c)
	try := func(what, tok string, class ErrorClass) {
		t.Helper()
		_, err := g.Identify(signedRequest(tok, h))
		wantClass(t, what, err, class)
	}
	// A gate token (its own type) in the identity header, signed with the identity key or the gate key.
	try("gate token, identity key", mintTyp(t, "B", "tinysesam-gate+jwt", c), ClassHeader)
	try("gate token, gate key", mintTyp(t, "A", "tinysesam-gate+jwt", c), ClassHeader)
	try("approval type", mintTyp(t, "B", "tinysesam-approval+jwt", c), ClassHeader)
	// An identity token signed with another key: the gate key A, the attacker's X.
	try("signed with the gate key", mintTyp(t, "A", identityTokenType, c), ClassKid)
	try("signed with a foreign key", mintTyp(t, "X", identityTokenType, c), ClassKid)
	// kid swap: the attacker's signature under the kid of the identity key.
	x := testPrivateKey(t, "X")
	bKid := KeyID(testPrivateKey(t, "B").Public().(ed25519.PublicKey))
	try("kid of B, signature of X", mintHead(t, x, map[string]any{"alg": "EdDSA", "typ": identityTokenType, "kid": bKid}, c),
		ClassSignature)
	// alg none and the HS256 confusion with the public key as the secret.
	enc := func(v any) string { b, _ := json.Marshal(v); return base64.RawURLEncoding.EncodeToString(b) }
	try("alg none", enc(map[string]any{"alg": "none", "typ": identityTokenType, "kid": bKid})+"."+enc(c)+".", ClassHeader)
	hsInput := enc(map[string]any{"alg": "HS256", "typ": identityTokenType, "kid": bKid}) + "." + enc(c)
	mac := hmac.New(sha256.New, testPrivateKey(t, "B").Public().(ed25519.PublicKey))
	mac.Write([]byte(hsInput))
	try("HS256 with the public key", hsInput+"."+base64.RawURLEncoding.EncodeToString(mac.Sum(nil)), ClassHeader)
	// A changed claim breaks the signature.
	tok := mintTyp(t, "B", identityTokenType, c)
	parts := splitToken(tok)
	payload, _ := base64.RawURLEncoding.DecodeString(parts[1])
	forged := parts[0] + "." + base64.RawURLEncoding.EncodeToString(replaceOnce(payload, `"editors"`, `"admin"`)) + "." + parts[2]
	h2 := headersOf(c)
	h2.Set("Remote-Groups", "admin")
	if _, err := g.Identify(signedRequest(forged, h2)); ClassOf(err) != ClassSignature {
		t.Fatalf("forged groups: %v", err)
	}

	mod := func(f func(map[string]any)) string {
		m := apiKeyClaims()
		f(m)
		return mintTyp(t, "B", identityTokenType, m)
	}
	try("expired", mod(func(m map[string]any) { m["nbf"], m["iat"], m["exp"] = testNow-100, testNow-100, testNow-40 }), ClassExpired)
	try("lifetime above 300", mod(func(m map[string]any) { m["exp"] = testNow + 301 }), ClassLifetime)
	try("other host", mod(func(m map[string]any) { m["aud"] = "other.example.com" }), ClassAudience)
	try("audience with roles", mod(func(m map[string]any) { m["aud"] = testAudience + "|roles=admin" }), ClassAudience)
	try("other issuer", mod(func(m map[string]any) { m["iss"] = "https://evil.example.com" }), ClassIssuer)
	try("nbf beyond the leeway", mod(func(m map[string]any) { m["nbf"], m["iat"], m["exp"] = testNow+11, testNow+11, testNow+60 }),
		ClassNotYetValid)
	// The default leeway of 10 s: a client clock five seconds behind still takes a fresh token.
	ahead := mod(func(m map[string]any) { m["nbf"], m["iat"], m["exp"] = testNow+5, testNow+5, testNow+65 })
	if _, err := g.Identify(signedRequest(ahead, h)); err != nil {
		t.Fatalf("five seconds ahead: %v", err)
	}
	strict := signedGate(t, func(cfg *Config) { cfg.LeewaySeconds = 1 })
	if _, err := strict.Identify(signedRequest(ahead, h)); ClassOf(err) != ClassNotYetValid {
		t.Fatalf("leeway 1: %v", err)
	}
	try("no ts_kind", mod(func(m map[string]any) { delete(m, "ts_kind") }), ClassClaims)
}

func TestSignedPeerAndTenant(t *testing.T) {
	c := apiKeyClaims()
	tok := mintTyp(t, "B", identityTokenType, c)
	g := signedGate(t, func(cfg *Config) { cfg.TrustedProxies = []netip.Prefix{netip.MustParsePrefix("192.0.2.1/32")} })
	r := signedRequest(tok, headersOf(c))
	r.RemoteAddr = "198.51.100.7:4000"
	_, err := g.Identify(r)
	wantClass(t, "untrusted peer", err, ClassUntrustedPeer)
	r.RemoteAddr = "192.0.2.1:4000"
	if _, err := g.Identify(r); err != nil {
		t.Fatalf("trusted peer: %v", err)
	}

	gt := signedGate(t, func(cfg *Config) {
		cfg.Tenants = map[string]string{"app.example.com": "acme", "beta.example.com": "beta"}
	})
	ct := apiKeyClaims()
	ct["ts_tenant"] = "acme"
	tokT := mintTyp(t, "B", identityTokenType, ct)
	id, err := gt.Identify(signedRequest(tokT, headersOf(ct)))
	if err != nil || id.Tenant != "acme" {
		t.Fatalf("tenant: %+v %v", id, err)
	}
	r = signedRequest(tokT, headersOf(ct))
	r.Host = "beta.example.com"
	_, err = gt.Identify(r)
	wantClass(t, "token of another tenant's host", err, ClassTenant)
	_, err = gt.Identify(signedRequest(tok, headersOf(c)))
	wantClass(t, "no tenant in the token", err, ClassTenant)
}

func TestSignedJWKSThroughTheClient(t *testing.T) {
	pub := testPrivateKey(t, "B").Public().(ed25519.PublicKey)
	doc, _ := json.Marshal(map[string]any{"keys": []any{map[string]any{"kty": "OKP", "crv": "Ed25519",
		"x": base64.RawURLEncoding.EncodeToString(pub), "kid": KeyID(pub), "alg": "EdDSA", "use": "sig"}}})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write(doc)
	}))
	defer srv.Close()
	var used atomic.Int32
	client := &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
		used.Add(1)
		return http.DefaultTransport.RoundTrip(r)
	})}
	g := signedGate(t, func(cfg *Config) {
		cfg.IdentityKeys = nil
		cfg.IdentityJWKSURL = srv.URL + "/auth/identity/jwks.json"
		cfg.HTTPClient = client
	})
	c := apiKeyClaims()
	if _, err := g.Identify(signedRequest(mintTyp(t, "B", identityTokenType, c), headersOf(c))); err != nil {
		t.Fatalf("JWKS: %v", err)
	}
	if used.Load() == 0 {
		t.Fatal("the key set was fetched without the configured HTTPClient")
	}
	if _, err := g.Identify(signedRequest(mintTyp(t, "A", identityTokenType, c), headersOf(c))); !errors.Is(err, ErrKid) {
		t.Fatalf("gate key against the identity set: %v", err)
	}
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

// TestIdentityVectors runs spec/vectors/identity.json: the tokens and headers there come from TinySesam's own
// /auth/forward (scripts/_identity_vectors.py), so this is the check that the Go client reads what the server signs.
func TestIdentityVectors(t *testing.T) {
	doc := loadVectors(t, "identity.json")
	vectors := doc["vectors"].([]any)
	if len(vectors) < 20 {
		t.Fatalf("only %d identity vectors", len(vectors))
	}
	for _, raw := range vectors {
		v := raw.(map[string]any)
		id := v["id"].(string)
		in := v["input"].(map[string]any)
		want := v["expect"].(map[string]any)
		jwks, err := json.Marshal(in["jwks"])
		if err != nil {
			t.Fatal(err)
		}
		set, err := ParseJWKS(jwks)
		if err != nil {
			t.Fatalf("%s: %v", id, err)
		}
		var keys []string
		for _, kid := range set.Kids() {
			keys = append(keys, base64.StdEncoding.EncodeToString(set.lookup(kid)))
		}
		g, err := New(Config{Mode: SignedHeaderMode, Issuer: in["issuer"].(string), Audience: in["audience"].(string),
			IdentityKeys: keys, LeewaySeconds: int(num(t, in["leeway"]))})
		if err != nil {
			t.Fatalf("%s: %v", id, err)
		}
		now := num(t, in["now"])
		g.now = func() int64 { return now }
		h := http.Header{}
		for name, vals := range in["headers"].(map[string]any) {
			for _, val := range vals.([]any) {
				h.Add(name, val.(string))
			}
		}
		tok, _ := in["identity_header"].(string)
		got, err := g.Identify(signedRequest(tok, h))
		if want["ok"] != true {
			if err == nil {
				t.Errorf("%s: accepted, want %v", id, want["error"])
			} else if c := ClassOf(err); string(c) != want["error"] {
				t.Errorf("%s: class %q, want %q", id, c, want["error"])
			}
			continue
		}
		if err != nil {
			t.Errorf("%s: refused (%v), want ok", id, err)
			continue
		}
		have := normalize(t, got).(map[string]any)
		delete(have, "tenant")
		if !reflect.DeepEqual(have, want["identity"]) {
			t.Errorf("%s: identity %v, want %v", id, have, want["identity"])
		}
	}
	t.Logf("%d identity vectors", len(vectors))
}

// One Gate for many tenant hosts (TokenHosts, spec section 3.5): TinySesam signs every tenant with the instance's one
// identity key, iss the tenant's base URL, aud the host — the host alone selects issuer and audience.
func TestSignedTokenHosts(t *testing.T) {
	tenants := map[string]string{"acme.example.com": "acme", "beta.example.com": "beta"}
	hosts := map[string]TokenHost{
		"acme.example.com": {Issuer: "https://acme.example.com", Audience: "acme.example.com"},
		"beta.example.com": {Issuer: "https://beta.example.com", Audience: "beta.example.com"},
	}
	cfg := Config{Mode: SignedHeaderMode, IdentityKeys: []string{testGateKey(t, "B")}, Tenants: tenants,
		TokenHosts: hosts}
	g, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	g.now = func() int64 { return testNow }
	claimsFor := func(tenant string) map[string]any {
		c := apiKeyClaims()
		c["iss"], c["aud"], c["ts_tenant"] = "https://"+tenant+".example.com", tenant+".example.com", tenant
		return c
	}
	at := func(host string, c map[string]any) (*Identity, error) {
		r := signedRequest(mintTyp(t, "B", identityTokenType, c), headersOf(c))
		r.Host = host
		return g.Identify(r)
	}
	for _, tenant := range []string{"acme", "beta"} {
		id, err := at(tenant+".example.com", claimsFor(tenant))
		if err != nil || id.Tenant != tenant {
			t.Fatalf("%s on its own host: %+v %v", tenant, id, err)
		}
	}
	_, err = at("beta.example.com", claimsFor("acme"))
	wantClass(t, "acme's token on beta's host", err, ClassIssuer)
	c := claimsFor("acme")
	c["iss"] = "https://beta.example.com"
	_, err = at("beta.example.com", c)
	wantClass(t, "beta's issuer for acme's audience", err, ClassAudience)
	_, err = at("other.example.com", claimsFor("acme"))
	wantClass(t, "a host outside TokenHosts", err, ClassTenant)

	bad := cfg
	bad.Issuer = "https://acme.example.com"
	if _, err := New(bad); err == nil {
		t.Fatal("TokenHosts together with Issuer accepted")
	}
	bad = cfg
	bad.Tenants = nil
	if _, err := New(bad); err == nil {
		t.Fatal("TokenHosts without Tenants accepted")
	}
}
