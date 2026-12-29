package tinysesam

import (
	"crypto/ed25519"
	"net/http"
	"net/url"
	"strings"
)

// Signed header mode (spec section 4a, ADR-21): the Remote-* headers count only together with an identity token
// that TinySesam issued for this very check, and only when every header equals its signed claim.
const (
	// DefaultIdentityHeader is the request header that carries the identity token (TinySesam's answer header of
	// /auth/forward, passed on by the proxy).
	DefaultIdentityHeader = "X-TinySesam-Identity"
	// MaxIdentityLifetime is the largest exp - nbf of an identity token in seconds (identity_token_ttl_sec ≤ 300).
	MaxIdentityLifetime = 300
	// DefaultIdentityLeeway is the clock leeway of signed header mode when LeewaySeconds is 0: nbf is the moment of
	// the check, so a client clock one second behind TinySesam's would otherwise refuse every request.
	DefaultIdentityLeeway = 10

	identityTokenType = "tinysesam-identity+jwt"
)

// slotClaims pairs each header of HeaderNames with the claim that signs it, in the order of HeaderNames.list plus
// the tenant.
var slotClaims = []string{"ts_user", "ts_name", "ts_email", "ts_groups", "ts_id", "ts_auth", "ts_kind", "ts_perms",
	"ts_tenant"}

// newSigned checks the settings of signed header mode (called by New).
func (g *Gate) newSigned(cfg Config) error {
	if len(cfg.GateKeys) > 0 || cfg.JWKSURL != "" || cfg.CookieName != "" || cfg.TokenHeader != "" {
		return configError("signed header mode takes IdentityKeys or IdentityJWKSURL, not the gate token settings")
	}
	if cfg.TokenHosts != nil {
		// One Gate for many tenant hosts (spec section 3.5, as in token mode): TinySesam signs each tenant's identity
		// token with the instance's one identity key, iss its base URL, aud the host.
		if cfg.Issuer != "" || cfg.Audience != "" {
			return configError("TokenHosts replaces Issuer and Audience: set one or the other")
		}
		hosts, err := checkTokenHosts(cfg.TokenHosts, g.tenants)
		if err != nil {
			return err
		}
		g.tokenHosts = hosts
	} else if cfg.Issuer == "" || cfg.Audience == "" {
		return configError("signed header mode needs Issuer and Audience")
	}
	if cfg.LeewaySeconds < 0 || cfg.LeewaySeconds > MaxLeeway {
		return configError("LeewaySeconds must be 0 to 60")
	}
	leeway := int64(cfg.LeewaySeconds)
	if leeway == 0 {
		leeway = DefaultIdentityLeeway
	}
	g.rules = tokenRules{issuer: cfg.Issuer, audience: cfg.Audience, leeway: leeway, maxLifetime: MaxIdentityLifetime}
	names, err := checkHeaderSettings(cfg)
	if err != nil {
		return err
	}
	g.names = names
	g.identityHeader = DefaultIdentityHeader
	if cfg.IdentityHeader != "" {
		if !validFieldName(cfg.IdentityHeader) {
			return configError("invalid IdentityHeader")
		}
		for _, n := range append(names.list(), names.Tenant) {
			if strings.EqualFold(n, cfg.IdentityHeader) {
				return configError("IdentityHeader equals a Remote-* header name")
			}
		}
		g.identityHeader = cfg.IdentityHeader
	}
	switch {
	case len(cfg.IdentityKeys) > 0 && cfg.IdentityJWKSURL != "":
		return configError("give either IdentityKeys or IdentityJWKSURL, not both")
	case len(cfg.IdentityKeys) > 0:
		if cfg.HTTPClient != nil {
			return configError("HTTPClient without IdentityJWKSURL")
		}
		ks, err := NewStaticKeySet(cfg.IdentityKeys...)
		if err != nil {
			return configError("an identity key is not 32 bytes in standard Base64")
		}
		g.static = ks
	case cfg.IdentityJWKSURL != "":
		if err := checkJWKSURL(cfg.IdentityJWKSURL); err != nil {
			return err
		}
		u, _ := url.Parse(cfg.IdentityJWKSURL)
		path := strings.TrimRight(u.Path, "/")
		if strings.HasSuffix(path, "/approvals/jwks.json") || strings.HasSuffix(path, "/gate/jwks.json") {
			// The gate keys sign the credential the proxy accepts, the approval keys one-time confirmations: neither
			// may vouch for an identity here (https://<auth host>/auth/identity/jwks.json is the set).
			return configError("IdentityJWKSURL is the gate or approval key set; identity tokens have their own " +
				"(https://<auth host>/auth/identity/jwks.json)")
		}
		g.jwks = newJWKSCache(httpFetcher(cfg.HTTPClient, cfg.IdentityJWKSURL))
	default:
		return configError("signed header mode needs IdentityKeys or IdentityJWKSURL")
	}
	return nil
}

// checkHeaderSettings checks TrustedProxies and HeaderNames, shared by header mode and signed header mode.
func checkHeaderSettings(cfg Config) (HeaderNames, error) {
	names := cfg.HeaderNames.withDefaults()
	seen := map[string]bool{}
	for _, n := range append(names.list(), names.Tenant) {
		if !validFieldName(n) {
			return names, configError("invalid header name")
		}
		if seen[strings.ToLower(n)] {
			return names, configError("two header names are equal")
		}
		seen[strings.ToLower(n)] = true
	}
	for _, p := range cfg.TrustedProxies {
		if !p.IsValid() {
			return names, configError("invalid trusted proxy prefix")
		}
	}
	return names, nil
}

// headerValues returns every value of the field name in h, whatever the spelling of the key (a hand-built
// http.Header can hold two spellings as two keys).
func headerValues(h http.Header, name string) []string {
	var found []string
	for key, vs := range h {
		if asciiEqualFoldBoth(key, name) {
			found = append(found, vs...)
		}
	}
	return found
}

// identifySigned is Identify in signed header mode.
func (g *Gate) identifySigned(r *http.Request) (*Identity, error) {
	if len(g.proxies) > 0 && !g.trustedPeer(r.RemoteAddr) {
		return nil, refuse(ClassUntrustedPeer, "")
	}
	slots := append(g.names.list(), g.names.Tenant)
	tokens := headerValues(r.Header, g.identityHeader)
	if len(tokens) > 1 {
		return nil, refuse(ClassMalformed, "more than one identity header")
	}
	if len(tokens) == 0 || tokens[0] == "" {
		// Remote-* without a signature are refused, never read as in header mode: a missing token must not turn the
		// application back to the trust by network address it left.
		for _, name := range slots {
			if len(headerValues(r.Header, name)) > 0 {
				return nil, refuse(ClassHeaderMismatch, "Remote-* headers without an identity token")
			}
		}
		return nil, refuse(ClassUnauthenticated, "no identity token")
	}
	rules := g.rules
	if g.tokenHosts != nil {
		// The request's host alone selects issuer and audience, before the token is read (T-199).
		th, ok := g.tokenHosts[RequestHost(r.Host)]
		if !ok {
			return nil, refuse(ClassTenant, "the request's host is not in TokenHosts")
		}
		rules.issuer, rules.audience = th.Issuer, th.Audience
	}
	p, err := parseJWS(tokens[0], identityTokenType)
	if err != nil {
		return nil, err
	}
	now := g.now()
	var key ed25519.PublicKey
	if g.jwks != nil {
		key, err = g.jwks.lookup(r.Context(), p.kid, now)
		if err != nil {
			return nil, err
		}
	} else {
		key = g.static.lookup(p.kid)
		if key == nil {
			return nil, refuseKid(ClassKid, p.kid, "kid not in the key set")
		}
	}
	c, err := finishToken(p, key, rules, now)
	if err != nil {
		return nil, err
	}
	// The tripwire: every header the application could read must say exactly what the token says. An absent header
	// equals an absent or empty claim (the templates leave empty headers out).
	for i, name := range slots {
		vals := headerValues(r.Header, name)
		if len(vals) > 1 {
			return nil, refuseKid(ClassHeaderMismatch, p.kid, "a header occurs more than once")
		}
		header := ""
		if len(vals) == 1 {
			header = vals[0]
		}
		claim, _ := c.Raw[slotClaims[i]].(string)
		if header != claim {
			return nil, refuseKid(ClassHeaderMismatch, p.kid, "a header differs from its signed claim")
		}
	}
	id := identityFromClaims(c)
	if id.User == "" {
		return nil, refuseKid(ClassClaims, p.kid, "no ts_user")
	}
	if g.tenants != nil {
		value, terr := tenantFromClaims(c)
		if terr == nil {
			id.Tenant, terr = checkTenant(value, r.Host, g.tenants)
		}
		if terr != nil {
			if e, ok := terr.(*Error); ok {
				e.Kid = p.kid
			}
			return nil, terr
		}
	}
	return id, nil
}
