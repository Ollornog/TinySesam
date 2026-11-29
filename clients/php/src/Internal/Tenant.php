<?php

declare(strict_types=1);

namespace TinySesam\Gate\Internal;

use TinySesam\Gate\ConfigError;
use TinySesam\Gate\ErrorClass;
use TinySesam\Gate\GateError;

/**
 * Tenants (spec section 3.5, T-176). A TinySesam with tenants names the tenant of every successful check in the header
 * Remote-Tenant and the claim ts_tenant. A gate with a tenant map (host name => tenant ID) checks that it is the tenant
 * of the request's host; without a map it never reads either.
 *
 * @internal
 */
final class Tenant
{
    private function __construct()
    {
    }

    /**
     * A Host value the way the tenant map compares it: without a port, in ASCII lower case, without a trailing dot —
     * '' when there is none or it is not printable ASCII.
     */
    public static function host(?string $raw): string
    {
        $text = trim($raw ?? '', " \t");
        if (str_starts_with($text, '[')) {
            $end = strpos($text, ']');
            if ($end === false) {
                return '';
            }
            $text = substr($text, 0, $end + 1);
        } elseif (substr_count($text, ':') === 1) {
            [$name, $port] = explode(':', $text, 2);
            if (preg_match('/\A[0-9]*\z/', $port) !== 1) {
                return '';
            }
            $text = $name;
        }
        if (preg_match('/[\x00-\x20\x7F-\xFF]/', $text) === 1) {
            return '';
        }

        return rtrim(strtolower($text), '.');
    }

    /**
     * Checks a tenant map: at least one entry, every key a host name, no host twice, every value a tenant ID.
     *
     * @param ?array<array-key, mixed> $tenants
     *
     * @return ?array<string, string>
     *
     * @throws ConfigError
     */
    public static function map(?array $tenants): ?array
    {
        if ($tenants === null) {
            return null;
        }
        if ($tenants === []) {
            throw new ConfigError('tenants is empty — leave it out (null) for no tenant mapping');
        }
        $out = [];
        foreach ($tenants as $host => $tenant) {
            $key = \is_string($host) ? self::host($host) : '';
            if ($key === '') {
                throw new ConfigError('tenants: a key is no host name');
            }
            if (isset($out[$key])) {
                throw new ConfigError('tenants: a host twice');
            }
            if (!\is_string($tenant) || preg_match('/\A[a-z0-9](?:[a-z0-9-]{0,30}[a-z0-9])?\z/', $tenant) !== 1) {
                throw new ConfigError('tenants: a value is no tenant ID');
            }
            $out[$key] = $tenant;
        }

        return $out;
    }

    /**
     * The last rule of both modes: $value must be exactly the map's tenant of the request's host.
     *
     * @param array<string, string> $tenants
     *
     * @throws GateError of the class `tenant`
     */
    public static function check(string $value, ?string $host, array $tenants): string
    {
        $want = $tenants[self::host($host)] ?? null;
        if ($want === null) {
            throw new GateError(ErrorClass::Tenant, "the request's host is not in the tenant mapping");
        }
        if ($value !== $want) {
            throw new GateError(ErrorClass::Tenant, "Remote-Tenant/ts_tenant missing or another tenant's");
        }

        return $want;
    }

    /**
     * The tenant header, read with the rules of the other headers (spec section 2.2 rules 1–3); '' when missing.
     *
     * @param list<string> $found
     *
     * @throws GateError of the class `header`
     */
    public static function fromHeaderValues(array $found): string
    {
        if ($found === []) {
            return '';
        }
        if (\count($found) > 1) {
            throw new GateError(ErrorClass::Header, 'a header occurs more than once');
        }
        if (!Strict::isUtf8($found[0])) {
            throw new GateError(ErrorClass::Header, 'a header is not UTF-8');
        }
        if (Strict::hasControl($found[0])) {
            throw new GateError(ErrorClass::Header, 'control character in a header');
        }

        return $found[0];
    }

    /**
     * ts_tenant: present, it must be a string without control characters (step 9, claims); '' when missing.
     *
     * @param array<array-key, mixed> $raw
     *
     * @throws GateError of the class `claims`
     */
    public static function fromClaims(array $raw): string
    {
        if (!\array_key_exists('ts_tenant', $raw)) {
            return '';
        }
        $v = $raw['ts_tenant'];
        if (!\is_string($v) || Strict::hasControl($v)) {
            throw new GateError(ErrorClass::Claims, 'ts_tenant');
        }

        return $v;
    }
}
