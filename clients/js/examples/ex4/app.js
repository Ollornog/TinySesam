// Example Ex4 (T-105): the settings page of the application, drawn in the browser — surface "headless".
//
// It reads the account's state from /.tinysesam/account.json on this host (spec section 8a) and writes nothing: every
// change is a link to one of TinySesam's action pages (section 8c) with `return` (this page) and `state` (a value
// this page issued and keeps in localStorage). Back here, `ts_action`, `ts_result` and `state` say what happened — a
// hint for a message, never a proof: the page reads account.json again. No password, code or key ever reaches it.
// For a person who administers accounts in this application's area, account.json names TinySesam's administration
// data (`admin.accounts`, spec section 8b, T-106): the page reads it the same way, page by page (`links.next`, T-167),
// and draws its administration section from it — every account with the links TinySesam offers for it.
//
// Everything it reads goes through the gate client's own functions (T-168), imported by the server in front of this
// script from the client's build: parseAccount (account.json), parseAdminAccounts (the administration data) and
// parseActionReturn (the way back). They give every member, text as text and every href checked or null — this page
// normalizes nothing itself. This file is the body of a module script; the imports stand in examples/ex4/main.ts.
const TITLES = {
  username: 'User name',
  email: 'Email address',
  password: 'Password',
  pin: 'PIN',
  totp: 'Authenticator app',
  recovery_codes: 'Recovery codes',
  passkeys: 'Passkeys',
  api_keys: 'API keys',
  app_passwords: 'App passwords',
  sessions: 'Other sessions',
  session_end: 'Session',
  trusted_browsers: 'Trusted browsers',
  programs: 'Connected programs',
  services: 'Services',
  admin_lock: 'Lock an account',
  admin_unlock: 'Unlock an account',
  admin_roles: 'Roles of an account',
  admin_totp_reset: 'Reset an authenticator app',
  admin_key_revoke: 'Revoke an API key',
  admin_program_revoke: 'Disconnect a program',
  admin_session_end: 'End a session of an account',
  admin_signin_link: 'Sign-in link',
};
// The administration actions (spec section 8c, scope admin): links to TinySesam's pages, ready-made per account in
// the administration data. The page asks for a confirmation of every single action; nothing of it passes through
// this page.
const ADMIN = [
  ['admin_lock', 'Lock'],
  ['admin_unlock', 'Unlock'],
  ['admin_roles', 'Roles'],
  ['admin_totp_reset', 'Reset authenticator'],
  ['admin_key_revoke', 'Revoke a key'],
  ['admin_program_revoke', 'Disconnect a program'],
  ['admin_session_end', 'End a session'],
  ['admin_signin_link', 'Sign-in link'],
];
const RESULTS = { done: 'done', cancelled: 'nothing changed', unavailable: 'not offered here' };
const KEY = 'ex4.states';

function issued() {
  try {
    const list = JSON.parse(localStorage.getItem(KEY) || '[]');
    return Array.isArray(list) ? list : [];
  } catch {
    return [];
  }
}

// localStorage, not sessionStorage (T-156): a round through a provider on another site moves the tab to a new
// browsing context group, and Chrome hands it a copy of sessionStorage that can be older than the state written just
// before the page was left — the way back then looked foreign. The list holds states only, never a secret.
function remember(list) {
  try {
    localStorage.setItem(KEY, JSON.stringify(list.slice(-20)));
  } catch {
    // A page without storage still works; it then cannot tell its own results from others.
  }
}

/** The address of an action page with the way back to this page and a fresh state of its own. */
function leave(href) {
  const state = Array.from(crypto.getRandomValues(new Uint8Array(12)), (b) => b.toString(16).padStart(2, '0')).join('');
  remember([...issued(), state]);
  const u = new URL(href, location.origin);
  u.searchParams.set('return', `${location.origin}/settings`);
  u.searchParams.set('state', state);
  return u.href;
}

function el(tag, attrs, text) {
  const node = document.createElement(tag);
  for (const [k, v] of Object.entries(attrs || {})) {
    node.setAttribute(k, v);
  }
  if (text !== undefined) {
    node.textContent = text;
  }
  return node;
}

function when(ts) {
  return typeof ts === 'number' ? new Date(ts * 1000).toISOString().slice(0, 16).replace('T', ' ') : '—';
}

/** One row: a text and, where TinySesam offers the action, a link to its page (an href the client checked). */
function row(id, text, href, label) {
  const li = el('li', { id: `row-${id}` });
  li.append(el('span', {}, text));
  if (href) {
    li.append(el('a', { class: 'act', href, 'data-act': id }, label));
  }
  return li;
}

function section(title, rows) {
  const box = el('section', {});
  box.append(el('h2', {}, title));
  const list = el('ul', {});
  for (const r of rows) {
    list.append(r);
  }
  box.append(list);
  return box;
}

/** The settings from the normalized account (parseAccount): every member is there, null where the server has none. */
function draw(data) {
  const out = document.getElementById('settings');
  out.replaceChildren();
  const a = data.actions;
  const sign = data.sign_in;
  const progs = data.programs;
  const acc = [row('username', `User name: ${data.account.username ?? '?'}`, a.username, 'Change')];
  if (a.email) {
    acc.push(row('email', 'Email address', a.email, 'Change'));
  }
  out.append(section('Account', acc));
  const sec = [];
  if (sign.password !== null) {
    sec.push(row('password', `Password: ${sign.password}`, a.password, 'Change'));
  }
  if (sign.totp) {
    sec.push(row('totp', `Authenticator app: ${sign.totp.enabled ? 'on' : 'off'}`, a.totp, 'Manage'));
    if (a.recovery_codes) {
      sec.push(row('recovery_codes', `Recovery codes left: ${sign.totp.recovery_left}`, a.recovery_codes, 'New codes'));
    }
  }
  if (sign.passkeys) {
    sec.push(row('passkeys', `Passkeys: ${sign.passkeys.count}`, a.passkeys, 'Manage'));
  }
  if (sign.pin !== null) {
    sec.push(row('pin', `PIN: ${sign.pin ? 'set' : 'not set'}`, a.pin, 'Manage'));
  }
  // T-212: the browsers that skip the authenticator code — label and times only; revoking happens on TinySesam's page.
  if (sign.trusted_browsers) {
    const items = sign.trusted_browsers.items;
    sec.push(row('trusted_browsers', `Trusted browsers: ${items.length}`, a.trusted_browsers, 'Manage'));
    for (const [i, b] of items.entries()) {
      const here = b.current === true ? ' (this browser)' : '';
      sec.push(row(`trusted-${i}`, `${b.label || '—'} · until ${when(b.expires_at)}${here}`, null, ''));
    }
  }
  out.append(section('Signing in', sec));
  const items = data.sessions.items;
  const sess = items.map((s, i) =>
    row(
      `session-${i}`,
      `${s.device || 'unknown device'} · ${s.method} · since ${when(s.created_at)}${s.current ? ' (this one)' : ''}`,
      s.current ? null : s.end,
      'End',
    ),
  );
  sess.push(row('sessions', `${items.length} session(s)`, a.sessions, 'End the others'));
  out.append(section('Sessions', sess));
  const keys = [];
  if (progs.api_keys_active !== null) {
    keys.push(row('api_keys', `API keys: ${progs.api_keys_active}`, a.api_keys, 'Manage'));
    // T-106: the keys themselves — names and times only; the key is shown once on TinySesam's page, never here.
    for (const [i, k] of (progs.api_keys ?? []).entries()) {
      const used = k.last_used !== null ? `used ${when(k.last_used)}` : 'never used';
      keys.push(row(`api_key-${i}`, `Key ${k.name || '—'} · ${k.kind} · ${used}`, null, ''));
    }
  }
  if (progs.app_passwords) {
    keys.push(row('app_passwords', `App passwords: ${progs.app_passwords.length}`, a.app_passwords, 'Manage'));
  }
  if (progs.oauth) {
    keys.push(row('programs', `Connected programs: ${progs.oauth.length}`, a.programs, 'Manage'));
  }
  if (progs.services) {
    keys.push(row('services', `Services: ${progs.services.length}`, a.services, 'Manage'));
  }
  out.append(section('Programs and keys', keys));
  // T-106: the account's own events — "was that me?" (TinySesam's event names, shown as text).
  const evs = data.events
    .slice(0, 10)
    .map(({ at, event, by_admin }, i) =>
      row(`event-${i}`, `${when(at)} · ${event}${by_admin ? ' · by an administrator' : ''}`, null, ''),
    );
  if (!evs.length) {
    evs.push(row('event-none', 'No events yet.', null, ''));
  }
  out.append(section('Recent activity', evs));
}

/** The administration section (T-106): TinySesam's administration data — every account this person may administer in
 * this application's area, its state and the links of the administration action pages TinySesam offers for it
 * (null: not offered now). Drawn only from that answer; the application keeps no list of its own. */
function drawAdmin(accounts) {
  const rows = [];
  for (const acc of accounts) {
    if (acc.id === null || acc.username === null) {
      continue;
    }
    const li = el('li', { id: `admin-${acc.id}` });
    const roles = acc.roles.length ? acc.roles.join(', ') : 'no roles';
    const state = acc.disabled === true ? ' · locked' : '';
    li.append(
      el(
        'span',
        { 'data-state': acc.disabled === true ? 'locked' : 'active' },
        `${acc.display_name || acc.username} (${acc.username}) · ${roles}${state}`,
      ),
    );
    for (const [name, label] of ADMIN) {
      const href = acc.actions[name];
      if (href) {
        li.append(el('a', { class: 'act', href, 'data-act': `${name}-${acc.username}` }, label));
      }
    }
    rows.push(li);
  }
  const box = section('Administration', rows);
  box.id = 'admin';
  document.getElementById('settings').append(box);
}

/** Back from an action page: a message for a result this page asked for, and the address without the three. */
function result() {
  // The gate client's parser (parseActionReturn) reads the way back:
  // only the 22 action names and three results of the register, the state compared in constant time. A value from
  // the address becomes a key of this page's own tables, never text of its own.
  const read = (state) => {
    try {
      return { back: parseActionReturn(location.search, state) };
    } catch (err) {
      return { refused: err.reason === 'state' ? 'state' : 'invalid' };
    }
  };
  const probe = read(null);
  if (probe.back === null) {
    return;
  }
  let back = null;
  if (probe.refused !== 'invalid') {
    // This page issues one state per link: the way back must carry one of them.
    const list = issued();
    const state = list.find((s) => read(s).back);
    if (state !== undefined) {
      back = read(state).back;
      remember(list.filter((s) => s !== state));
    }
  }
  const notice = document.getElementById('notice');
  if (back) {
    notice.textContent = `${TITLES[back.action] || back.action}: ${RESULTS[back.result]}`;
    notice.dataset.result = back.result;
    notice.dataset.action = back.action;
  } else if (probe.refused === 'invalid') {
    notice.textContent = 'An address came back that no action page gives — ignored.';
    notice.dataset.result = 'invalid';
    notice.dataset.action = 'unknown';
  } else {
    notice.textContent = 'A result came back that this page did not ask for — ignored.';
    notice.dataset.result = 'foreign';
    notice.dataset.action = 'unknown';
  }
  notice.hidden = false;
  history.replaceState(null, '', location.pathname);
}

/** The administration data, page by page (spec section 8b, `links.next`): only addresses of that data on this host. */
async function adminAccounts(first) {
  const all = [];
  let path = first;
  for (let page = 0; path?.startsWith('/.tinysesam/admin/accounts.json') && page < 50; page++) {
    const r = await fetch(path, { cache: 'no-store', credentials: 'same-origin' });
    if (!r.ok) {
      break;
    }
    const data = parseAdminAccounts(await r.text());
    all.push(...data.accounts);
    path = data.links.next;
  }
  return all;
}

async function load() {
  const out = document.getElementById('settings');
  try {
    const r = await fetch('/.tinysesam/account.json', { cache: 'no-store', credentials: 'same-origin' });
    const data = parseAccount(r.ok ? await r.text() : '');
    if (!data.signed_in) {
      out.replaceChildren(el('p', { id: 'signed-out' }, 'Signed out.'));
      return;
    }
    draw(data);
    // Only for whom account.json names the administration data: nobody else asks (and gets a refusal).
    if (data.admin?.accounts.startsWith('/.tinysesam/')) {
      drawAdmin(await adminAccounts(data.admin.accounts));
    }
    out.dataset.loaded = '1';
  } catch {
    out.replaceChildren(el('p', { id: 'failed' }, 'The settings could not be read.'));
  }
}

// The state goes on as the link is followed, so every visit to an action page carries a value of its own.
document.addEventListener('click', (e) => {
  const a = e.target instanceof Element ? e.target.closest('a.act') : null;
  if (a) {
    a.href = leave(a.getAttribute('href'));
  }
});
result();
load();
