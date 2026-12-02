"""The store part `trust`: trusted browsers (T-209) — the rows behind "trust this browser".

Methods of `Store`, loaded on first use (`Store.__getattr__`, the index `store._PART_METHODS`). Each takes the
store as `self` (T-112). A row holds the peppered digest of the browser's token (`token_digest(…, "trusted")`), never
the token. Every end of trust deletes rows: `Store.end_trust` (password, PIN, TOTP, sessions, lock), the cascade of
the account, `trust_revoke` (the account page, the panel) and `gc_trust` (expired).
"""

from . import store as _store


def trust_add(self, user_id, digest: str, expires_at: int, label: str, public_key: str = "") -> int:
    """A new trusted browser of `user_id`; returns its id."""
    return int(self._exec("INSERT INTO trusted_browser(user_id, token_hash, created_at, expires_at, label, public_key) "
                          "VALUES (?,?,?,?,?,?)", (int(user_id), digest, _store._now(), int(expires_at),
                                                   str(label or "")[:80], str(public_key or ""))).lastrowid)


def trust_by_digest(self, digest: str):
    """The row of a digest that has not expired, or None."""
    return self._one("SELECT * FROM trusted_browser WHERE token_hash=? AND expires_at > ?", (digest, _store._now()))


def trust_list(self, user_id) -> list:
    """The trusted browsers of an account that have not expired, newest first."""
    return self._all("SELECT id, created_at, expires_at, last_used, label, token_hash, public_key FROM trusted_browser "
                     "WHERE user_id=? AND expires_at > ? ORDER BY created_at DESC, id DESC",
                     (int(user_id), _store._now()))


def trust_revoke(self, user_id, trust_id=None) -> int:
    """Revoke one trusted browser of the account (`trust_id`) or all of them (None); returns how many ended."""
    if trust_id is None:
        return self.end_trust(user_id)
    return self._exec("DELETE FROM trusted_browser WHERE user_id=? AND id=?", (int(user_id), int(trust_id))).rowcount


def trust_touch(self, trust_id) -> None:
    self._exec("UPDATE trusted_browser SET last_used=? WHERE id=?", (_store._now(), int(trust_id)))


def remembered_browsers_before(self, when: int, now: int) -> int:
    """Trusted browsers made up to `when` that have not expired — what a pepper retired at `when` ends: their digest
    was made with it and never moves to a newer one, so after the retirement they ask for the code again (T-214)."""
    return int(self._one("SELECT COUNT(*) AS n FROM trusted_browser WHERE created_at <= ? AND expires_at > ?",
                         (int(when), int(now)))["n"])


def gc_trust(self) -> int:
    return self._exec("DELETE FROM trusted_browser WHERE expires_at <= ?", (_store._now(),)).rowcount
