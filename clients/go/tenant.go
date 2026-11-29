package tinysesam

import (
	"net/http"
	"regexp"
	"strings"
	"unicode/utf8"
)

// Tenants (spec section 3.5, T-176). A TinySesam with tenants names the tenant of every successful check in the header
// Remote-Tenant and the claim ts_tenant. A Gate with Config.Tenants (host name → tenant ID) checks that it is the
// tenant of the request's host and reports it as Identity.Tenant; without a mapping it never reads either.

// DefaultTenantHeader is the name TinySesam sends the tenant under unless forward_headers renames the slot tenant.
const DefaultTenantHeader = "Remote-Tenant"

var tenantID = regexp.MustCompile(`^[a-z0-9](?:[a-z0-9-]{0,30}[a-z0-9])?$`)

// RequestHost normalizes a Host value the way the tenant mapping compares it: without a port, in ASCII lower case,
// without a trailing dot — "" when there is none or it is not printable ASCII.
func RequestHost(raw string) string {
	text := strings.TrimSpace(raw)
	if strings.HasPrefix(text, "[") {
		end := strings.IndexByte(text, ']')
		if end < 0 {
			return ""
		}
		text = text[:end+1]
	} else if strings.Count(text, ":") == 1 {
		name, port, _ := strings.Cut(text, ":")
		for i := 0; i < len(port); i++ {
			if port[i] < '0' || port[i] > '9' {
				return ""
			}
		}
		text = name
	}
	for i := 0; i < len(text); i++ {
		if text[i] <= ' ' || text[i] >= 0x7f {
			return ""
		}
	}
	return strings.TrimRight(strings.ToLower(text), ".")
}

// checkTenantMap validates Config.Tenants: at least one entry, every key a host name, no host twice, every value a
// tenant ID. Nil means no mapping.
func checkTenantMap(m map[string]string) (map[string]string, error) {
	if m == nil {
		return nil, nil
	}
	if len(m) == 0 {
		return nil, configError("Tenants is empty — leave it nil for no tenant mapping")
	}
	out := make(map[string]string, len(m))
	for host, tenant := range m {
		key := RequestHost(host)
		if key == "" {
			return nil, configError("Tenants: a key is no host name")
		}
		if _, dup := out[key]; dup {
			return nil, configError("Tenants: a host twice")
		}
		if !tenantID.MatchString(tenant) {
			return nil, configError("Tenants: a value is no tenant ID")
		}
		out[key] = tenant
	}
	return out, nil
}

// checkTenant is the last rule of both modes: the value must be exactly the mapping's tenant of the request's host.
func checkTenant(value, host string, m map[string]string) (string, error) {
	want, ok := m[RequestHost(host)]
	if !ok {
		return "", refuse(ClassTenant, "the request's host is not in the tenant mapping")
	}
	if value != want {
		return "", refuse(ClassTenant, "Remote-Tenant/ts_tenant missing or another tenant than the host's")
	}
	return want, nil
}

// tenantFromHeaders reads the tenant header with the rules of the other headers (spec section 2.2 rules 1–3).
func tenantFromHeaders(h http.Header, name string) (string, error) {
	var found []string
	for key, vs := range h {
		if asciiEqualFoldBoth(key, name) {
			found = append(found, vs...)
		}
	}
	if len(found) == 0 {
		return "", nil
	}
	if len(found) > 1 {
		return "", refuse(ClassHeader, "a header occurs more than once")
	}
	if !utf8.ValidString(found[0]) {
		return "", refuse(ClassHeader, "a header is not UTF-8")
	}
	if hasControl(found[0]) {
		return "", refuse(ClassHeader, "control character in a header")
	}
	return found[0], nil
}

// tenantFromClaims reads ts_tenant: present, it must be a string without control characters (step 9, claims).
func tenantFromClaims(c *Claims) (string, error) {
	raw, present := c.Raw["ts_tenant"]
	if !present {
		return "", nil
	}
	s, ok := raw.(string)
	if !ok || hasControl(s) {
		return "", refuse(ClassClaims, "ts_tenant")
	}
	return s, nil
}
