// Tenants (spec section 3.5, T-176). A TinySesam with tenants names the tenant of every successful check in the
// header Remote-Tenant and the claim ts_tenant. A gate with `tenants` (host name → tenant ID) checks that it is the
// tenant of the request's host and reports it as `identity.tenant`; without a mapping it never reads either.

import { ConfigError, GateError } from './errors.ts';
import { decodeUtf8, hasControl, octetsToBytes } from './strict.ts';

/** The name TinySesam sends the tenant under unless forward_headers renames the slot `tenant`. */
export const DEFAULT_TENANT_HEADER = 'Remote-Tenant';

const TENANT_ID = /^[a-z0-9](?:[a-z0-9-]{0,30}[a-z0-9])?$/;

/**
 * A Host value the way the tenant mapping compares it: without a port, in ASCII lower case, without a trailing dot —
 * '' when there is none or it is not printable ASCII.
 */
export function requestHost(raw: string | null | undefined): string {
  if (typeof raw !== 'string') {
    return '';
  }
  let text = raw.trim();
  if (text.startsWith('[')) {
    const end = text.indexOf(']');
    if (end < 0) {
      return '';
    }
    text = text.slice(0, end + 1);
  } else if (text.split(':').length === 2) {
    const [name = '', port = ''] = text.split(':');
    if (!/^[0-9]*$/.test(port)) {
      return '';
    }
    text = name;
  }
  for (let i = 0; i < text.length; i++) {
    const c = text.charCodeAt(i);
    if (c <= 0x20 || c >= 0x7f) {
      return '';
    }
  }
  return text.replace(/[A-Z]/g, (ch) => ch.toLowerCase()).replace(/\.+$/, '');
}

/** Checks a tenant mapping: at least one entry, every key a host name, no host twice, every value a tenant ID. */
export function resolveTenants(tenants: unknown): ReadonlyMap<string, string> | null {
  if (tenants === undefined) {
    return null;
  }
  if (typeof tenants !== 'object' || tenants === null || Array.isArray(tenants)) {
    throw new ConfigError('tenants must be an object host name → tenant ID');
  }
  const out = new Map<string, string>();
  for (const [host, tenant] of Object.entries(tenants)) {
    const key = requestHost(host);
    if (key === '') {
      throw new ConfigError('tenants: a key is no host name');
    }
    if (out.has(key)) {
      throw new ConfigError('tenants: a host twice');
    }
    if (typeof tenant !== 'string' || !TENANT_ID.test(tenant)) {
      throw new ConfigError('tenants: a value is no tenant ID');
    }
    out.set(key, tenant);
  }
  if (out.size === 0) {
    throw new ConfigError('tenants is empty — leave it out for no tenant mapping');
  }
  return out;
}

/** One entry of `tokenHosts` (T-199): the issuer and audience a token on that host must carry. */
export interface TokenHost {
  readonly issuer: string;
  readonly audience: string;
}

/**
 * Checks `tokenHosts` (spec section 3.5, T-199) against the tenant mapping: at least one entry, every key a host name,
 * no host twice, exactly issuer and audience (non-empty strings) per host, and the hosts of the mapping exactly. The
 * messages name the host, never anything else.
 */
export function resolveTokenHosts(
  tokenHosts: unknown,
  tenants: ReadonlyMap<string, string> | null,
): ReadonlyMap<string, TokenHost> {
  if (tenants === null) {
    throw new ConfigError('tokenHosts needs tenants with the same hosts');
  }
  if (typeof tokenHosts !== 'object' || tokenHosts === null || Array.isArray(tokenHosts)) {
    throw new ConfigError('tokenHosts must be an object host name → { issuer, audience }');
  }
  const out = new Map<string, TokenHost>();
  for (const [host, entry] of Object.entries(tokenHosts)) {
    const key = requestHost(host);
    if (key === '') {
      throw new ConfigError(`tokenHosts: ${JSON.stringify(host)} is no host name`);
    }
    if (out.has(key)) {
      throw new ConfigError(`tokenHosts: the host ${JSON.stringify(key)} twice`);
    }
    const e = entry as Record<string, unknown> | null;
    const members = typeof e === 'object' && e !== null && !Array.isArray(e) ? Object.keys(e).sort() : [];
    if (members.join() !== 'audience,issuer') {
      throw new ConfigError(`tokenHosts[${JSON.stringify(key)}]: exactly issuer and audience`);
    }
    const { issuer, audience } = e as Record<string, unknown>;
    if (typeof issuer !== 'string' || issuer === '' || typeof audience !== 'string' || audience === '') {
      throw new ConfigError(`tokenHosts[${JSON.stringify(key)}]: issuer and audience must be non-empty strings`);
    }
    out.set(key, { issuer, audience });
  }
  if (out.size === 0) {
    throw new ConfigError('tokenHosts is empty — leave it out and set issuer and audience');
  }
  for (const key of [...out.keys(), ...tenants.keys()]) {
    if (!out.has(key) || !tenants.has(key)) {
      throw new ConfigError(`tokenHosts and tenants name different hosts: ${JSON.stringify(key)}`);
    }
  }
  return out;
}

/** The issuer and audience of the request's host — the host alone selects them; outside the mapping → `tenant`. */
export function selectTokenHost(host: string | null | undefined, hosts: ReadonlyMap<string, TokenHost>): TokenHost {
  const found = hosts.get(requestHost(host));
  if (found === undefined) {
    throw new GateError('tenant', "the request's host is not in tokenHosts");
  }
  return found;
}

/** The last rule of both modes: the value must be exactly the mapping's tenant of the request's host. */
export function checkTenant(
  value: string,
  host: string | null | undefined,
  tenants: ReadonlyMap<string, string>,
): string {
  const want = tenants.get(requestHost(host));
  if (want === undefined) {
    throw new GateError('tenant', "the request's host is not in the tenant mapping");
  }
  if (value !== want) {
    throw new GateError('tenant', "Remote-Tenant/ts_tenant missing or another tenant than the host's");
  }
  return want;
}

/** The tenant header, read with the rules of the other headers (spec section 2.2 rules 1–3); '' when missing. */
export function tenantFromHeaderValues(found: readonly string[]): string {
  if (found.length === 0) {
    return '';
  }
  if (found.length > 1) {
    throw new GateError('header', 'a header occurs more than once');
  }
  const bytes = octetsToBytes(found[0] ?? '');
  const value = bytes === null ? null : decodeUtf8(bytes);
  if (value === null) {
    throw new GateError('header', 'a header is not UTF-8');
  }
  if (hasControl(value)) {
    throw new GateError('header', 'control character in a header');
  }
  return value;
}

/** ts_tenant: present, it must be a string without control characters (step 9, claims); '' when missing. */
export function tenantFromClaim(raw: Record<string, unknown>): string {
  if (!Object.hasOwn(raw, 'ts_tenant')) {
    return '';
  }
  const v = raw.ts_tenant;
  if (typeof v !== 'string' || hasControl(v)) {
    throw new GateError('claims', 'ts_tenant');
  }
  return v;
}
