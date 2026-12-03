"""The building block `startup` of `TinySesam`: what the constructor does after the keys and stores are set up —
the clients of the sign-in methods a configuration switches on, and the start checks of existing data (T-201).

Methods of `TinySesam`, loaded on first use (the index `manager._PART_METHODS`); each takes the instance as
`self`, exactly as it did inside the class (T-112). The constructor calls both, so the block loads with every instance.
"""

from __future__ import annotations

from . import security
from .errors import ConfigError
from .store import name_invalid, role_invalid

#: What the start warning of a missing extra says follows (T-160) — kept true to the behaviour by
#: `tests/test_core_install.py`. OIDC, SAML and LDAP: the router builds, a client can still be set, sign-in fails.
_MISSING_EXTRA_SIGN_IN_FAILS = "Unless the client is set separately, sign-in via this method will fail."
#: Passkeys: no client to replace — building the router stops with `MissingExtra`, the server does not start.
_MISSING_EXTRA_ROUTER_STOPS = (
    "Building the router (auth.router()) stops with MissingExtra — the server does not "
    "start; install the extra or set the switch to false."
)
#: Services (T-60): the router builds; pairing and token requests answer server_error (fail-closed).
_MISSING_EXTRA_SERVICES_FAIL = "Pairing and token requests of services answer server_error until it is installed."


def _start_clients(self, config) -> None:
    """Build the clients of LDAP, SAML, OIDC and passkeys the configuration switches on; warn about a missing extra."""

    # A missing extra here is an operational error and not a subtlety: the setup
    # fails with the name of the package instead of a ModuleNotFoundError from the depths
    # or — worse — only at the first sign-in attempt as a 500.
    #
    # Checked here and not in the constructor head, on the condition "is the method
    # COMPLETELY configured": whoever sets `oidc_enabled=True` but no
    # `issuer` obviously wants to bring the client themselves (`auth.oidc = …`) — four
    # own suites work that way. A guard that triggers on the switch already forbids
    # that route. That a half-configured method gets noticed is done by config_check.
    # `find_spec` instead of an import attempt: the extras are imported LAZILY everywhere
    # (only on connect, on token exchange, when checking an assertion). A missing
    # package therefore did not show at setup but at the first sign-in attempt — as a
    # 500 from inside the library.
    # Warn, do not raise. A client can be replaced (`auth.ldap = own_client`),
    # and four own suites work exactly that way — a guard that aborts here forbids
    # that. Raising happens at the place where it can never be wrong: at the lazy import
    # in the respective module. The operator thus sees it at startup in the log and, if they
    # overlook that, at the first sign-in attempt as a readable `MissingExtra` instead of a 500.
    # The warning names what follows (T-160): passkeys have no client to replace — their routes import `webauthn`,
    # so building the router stops with `MissingExtra` (router.py) and the server does not start.
    def _demand(module, switch, extra, consequence=_MISSING_EXTRA_SIGN_IN_FAILS):
        import importlib.util as _ilu

        try:
            da = _ilu.find_spec(module) is not None
        except (ImportError, ValueError):
            da = False
        if not da:
            security.seclog.warning(
                "%s=True, but the extra [%s] is not installed (pip install "
                "'tinysesam[%s]') — the module '%s' is missing. %s",
                switch,
                extra,
                extra,
                module,
                consequence,
            )

    if config.ldap_enabled and config.ldap_url:
        _demand("ldap3", "ldap_enabled", "ldap")
        from .ldap_ import LDAPClient

        self.ldap = LDAPClient(config)
    if config.saml_enabled and config.saml_idp_sso_url and config.saml_idp_x509cert:
        _demand("onelogin", "saml_enabled", "saml")
        from .saml_ import SAMLClient

        self.saml = SAMLClient(config, store=self.store)  # store: replay protection (H1)
    if config.oauth_enabled and config.oauth_service_clients:
        # Services (T-60): every token request is a signed assertion — without the library nothing can be
        # checked, and pairing and token requests answer `server_error` (fail-closed). Warned like every extra.
        _demand("joserfc", "oauth_service_clients", "services", _MISSING_EXTRA_SERVICES_FAIL)
    if config.oidc_enabled and config.oidc_issuer and config.oidc_client_id:
        _demand("joserfc", "oidc_enabled", "oidc")
        from .oidc import OIDCClients, DEFAULT_CLIENT

        # `self.oidc` stays the single client and with it the public surface of 0.18.0
        # (tests and foreign code access it). `self.oidc_clients` is the mapping
        # host → client; without `cfg.oidc_clients` it contains exactly this one (T-14).
        self.oidc_clients = OIDCClients(config)
        self.oidc = self.oidc_clients[DEFAULT_CLIENT]
    if config.passkey_enabled:
        # Passkey has no incomplete configuration: whoever flips the switch means it.
        _demand("webauthn", "passkey_enabled", "passkey", _MISSING_EXTRA_ROUTER_STOPS)
        from . import webauthn_ as wa

        self.webauthn = wa


def _start_checks(self, config) -> None:
    """Demo mode, and the start notices about existing data: role names, identifier collisions, account names,
    binding by name, permissions, the first-admin claim."""
    if config.demo_mode and not self.store.get_setting("demo_users") and self.store.user_count() > 0:
        # The one technical barrier a genuine demo never hits (B3-8): a demo
        # starts on an EMPTY database — there it creates its accounts and remembers them
        # (`demo_users`), every later start recognises them, even with visitors registered
        # in the meantime. Whoever switches `demo_mode` on for the first time on a database
        # that already has accounts, switches it on for existing data — i.e. in
        # production. Before, that silently created an admin account with a known password.
        raise ConfigError(
            "demo_mode=True on a database that already has accounts and was never a demo "
            f"({config.db_path!r}). The demo creates an admin account with a known password — "
            "on existing data that is a backdoor. For a demo use a separate, empty "
            "database (db_path)."
        )
    if config.demo_mode:
        security.seclog.warning(
            "DEMO MODE active: example accounts %s with a known password. DO NOT run in production.",
            ", ".join(self._DEMO_USERS),
        )
        self._seed_demo()
    elif self.store.get_setting("demo_users"):
        n = self._purge_demo()  # demo mode switched off → accounts are gone
        if n:
            security.seclog.warning("Demo mode off: %d example account(s) deleted.", n)
    # Forward auth across several hosts, but without cookie_domain: the session cookie is
    # host-only, so there is NO shared SSO — every host demands its own sign-in.
    # The login URL is built per host (see forward_login_url), so that at least no silent
    # redirect loop results. This is provable in advance, without guessing about the outside
    # world: the hosts are in our own configuration.
    # With the code exchange (T-26) host-only is exactly what is wanted: the app hosts get a
    # connection, not their own sign-in — the warning would be a false alarm there.
    if (
        config.forward_auth_enabled
        and config.base_url
        and not config.cookie_domain
        and not getattr(config, "gate_link_enabled", False)
    ):
        # By host name, not the raw entry: a cookie does not separate by port (RFC 6265, 8.5), so
        # `auth.example.com:8443` shares the host-only cookie of `https://auth.example.com`.
        own = security.host_name(config.base_url)
        foreign = sorted({security.host_name(h) for h in (config.trusted_redirect_hosts or [])} - {own, ""})
        if foreign:
            security.seclog.warning(
                "Forward auth without cookie_domain: the session cookie is host-only on %s, "
                "not on %s. Each of these hosts demands its own sign-in (the login page "
                "is built there). For shared SSO across subdomains set cookie_domain, "
                "e.g. '.%s'.",
                own or "?",
                ", ".join(foreign),
                ".".join(own.split(".")[-2:]) if own.count(".") >= 1 else "example.com",
            )
    # Roles in accounts, but no list of known roles: the admin panel offers a free-text field for roles, and a
    # typo there silently creates a role nothing checks. The group maps are reported by config_check; this is the
    # database side.
    # Roles stored by an older version or a raw write that cannot travel as one role (T-85): named once at start,
    # never rewritten silently. The forward check refuses such an account until an administrator removes the role.
    broken = [r for r in self.store.roles_in_use() if role_invalid(r)]
    if broken:
        security.seclog.warning(
            "Accounts carry role names with a comma, a control character or surrounding spaces: %s. Forward auth "
            "refuses these accounts (403) until the role is removed in the admin panel.",
            security.for_log(", ".join(repr(r) for r in broken)),
        )
    if config.admin_enabled and not self.known_roles():
        stored = self.store.roles_in_use()
        if stored:
            security.seclog.warning(
                "Accounts carry the roles %s, but available_roles and the role catalog are empty: the admin panel "
                "offers a free-text field instead of checkboxes. List the roles in available_roles or add them "
                "to the catalog (admin panel, Roles).",
                security.for_log(", ".join(stored)),
            )
    self._check_role_catalog()
    # The account API (`apps`): an application whose service account is missing or is a person stays shut — the
    # API checks the key's account on every request (fail-closed); here it is said once, at start.
    self._check_app_accounts()
    self._check_orphaned_app_accounts()
    # Collisions in the identifier space from existing data: the database has prevented new ones
    # since 2026-09-26 (trigger over the counting buckets, `Store._trigger_sql`), but one from an
    # older version, from a raw UPDATE or from a row of a foreign writer
    # is still in there. It is not harmless: `find_user` then resolves the identifier ambiguously,
    # the rightful owner may be locked out, and two accounts share the
    # lockout threshold. Cleanup is by hand (which account keeps the name cannot be decided by
    # any library) — it is said at startup, and completely: until then the
    # message only saw "name = foreign address" via NOCASE, not `Alice`/`alice` or two
    # spellings of the same address (`bucket_collisions`).
    collisions = self.store.bucket_collisions()
    if collisions:
        examples = "; ".join(
            f"identifier '{security.for_log(z['identifier'])}': " + ", ".join(f"user_id={i}" for i in z["ids"])
            for z in collisions[:5]
        )
        security.seclog.warning(
            "%d identifier collision(s) in existing data: username and email are ONE "
            "identifier space (find_user searches both columns, namesakes like Alice/alice "
            "share the lockout threshold). The database prevents new ones; these date from "
            "the time before and stay until one of the identifiers is changed. Signing in "
            "with this identifier is ambiguous, the rightful owner may be locked "
            "out. Affected: %s%s. One of the identifiers has to change. The username: in the "
            'admin panel ("Rename", POST <admin_path>/api/users/<id>/username), with '
            "tinysesam rename --db <file> '#<user_id>' <new-name>, the owner themselves on "
            "the account page, or from the embedding service "
            "auth.change_username(user_id, new_username, by_operator=True) — all check both "
            "namespaces (in login_identifier='email' mode the name follows the address). The "
            "email from the embedding service via "
            "store.set_email(user_id, address) (raises sqlite3.IntegrityError if the new "
            "address is already the identifier of another account). Note on the email: "
            "store.set_email() stores the new address as UNCONFIRMED by default "
            "(users.email_verified=0) — the evidence for the old address does not carry over to a "
            "different one. Whoever has evidence for the new one passes verified=True.",
            len(collisions),
            examples,
            " (more follow)" if len(collisions) > 5 else "",
        )
    # Account names with control/format characters (no longer creatable since 2026-09-24) in existing data:
    # forward auth rejects those whose characters the header sanitising would remove (otherwise
    # `Remote-User` would be a foreign name). It is said at startup, not only per request.
    conspicuous = [z for z in self.store._all("SELECT id, username FROM users") if name_invalid(z["username"])]
    if conspicuous:
        security.seclog.warning(
            "%d account name(s) with control or format characters in existing data (user_id %s). "
            "TinySesam no longer creates new ones; names with C0 control characters get no "
            "approval at forward auth (Remote-User would be a different name). Rename: in the "
            "admin panel (\"Rename\"), with tinysesam rename --db <file> '#<user_id>' "
            "<new-name>, the owner themselves on the account page, or from the embedding "
            "service auth.change_username(user_id, new_username, by_operator=True) — all check "
            "that the new name is free among usernames AND addresses.",
            len(conspicuous),
            ", ".join(str(z["id"]) for z in conspicuous[:10]),
        )
    # Binding by name (G1): the grace period starts per source at the first start at which it is
    # switched on — for existing data thus with the update — and exactly once (the marker
    # stays, see `Store.federation_since`). After that, one line per source for as long as there are
    # accounts that would bind via the name and the door is still open.
    for _source, _an in (("ldap", config.ldap_enabled), ("saml", config.saml_enabled)):
        if _an:
            self._report_name_binding_inventory(_source, self._federation_since(_source))
    # Permissions (T-100): the configuration's manifests — and an empty one where configured ones are gone.
    if any(
        isinstance(e, dict) and "permissions" in e for e in (config.apps or {}).values()
    ) or self.store.permission_apps("config"):
        self._register_config_permissions()
    # B-19: assignments of a role that left the configuration and the catalog are suspended and named.
    if self.store.has_role_permissions():
        self._suspend_removed_role_permissions()
    tok = self.admin_claim_token()
    if tok:
        self._admin_claim_announce(tok)
    else:
        self._claim_file_away()  # a leftover from a run without admin (T-17)
