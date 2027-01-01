import http from 'node:http';
import { DatabaseSync } from 'node:sqlite';
import { createHash, randomBytes, scrypt, timingSafeEqual } from 'node:crypto';
import { promisify } from 'node:util';

const ORIGIN = process.env.ORIGIN ?? 'http://localhost:3000';
const DAILY_LIMIT = 1_000_00; // cents, per rolling 24 h
const IDLE = 15 * 60_000, MAX_AGE = 8 * 3_600_000; // session lifetimes
const MAX_FAILS = 5, LOCK = 5 * 60_000; // login lockout
const MISS_WINDOW = 60_000, MISS_LIMIT = 3; // N DISTINCT records that aren't yours within 60s = enumeration, not a typo
const SCAN_LIMIT = 8; // N DISTINCT non-existent ids within the window = a blind scan (a legit user hits 0-2)

// ---------- the one switch: same app, two behaviours ----------
// vuln   -- one ownership check and one fail-closed rule are left
//           out, and nothing watches. An attacker with a valid login reads other
//           customers' data.
// secure -- the "after": both flaws fixed, PLUS a detection layer in case a
//           third hole was missed, every refused access is logged, a honeypot
//           record, and the session locks the instant either fires.
const MODE = process.env.BANK_MODE ?? 'vuln';
const POLICY = ({
  vuln:   { ownership: false, failClosed: false, detect: false },
  secure: { ownership: true,  failClosed: true,  detect: true  },
})[MODE];
if (!POLICY) throw new Error(`BANK_MODE must be 'vuln' or 'secure' (got '${MODE}')`);

const token = () => randomBytes(32).toString('base64url');
const sha = s => createHash('sha256').update(String(s)).digest();
const hash = (pw, salt) => promisify(scrypt)(pw, salt, 32, { N: 2 ** 16, r: 8, p: 1, maxmem: 2 ** 27 });
const log = (event, data) => console.log(JSON.stringify({ at: new Date().toISOString(), event, ...data }));

// ---------- ledger: balances are never stored, only derived from append-only transfers ----------
const db = new DatabaseSync(process.env.DB ?? '/data/bank.db');
db.exec(`
  CREATE TABLE IF NOT EXISTS accounts (
    number TEXT PRIMARY KEY, name TEXT NOT NULL, username TEXT UNIQUE, salt BLOB, hash BLOB) STRICT;
  CREATE TABLE IF NOT EXISTS transfers (
    id INTEGER PRIMARY KEY, at INTEGER NOT NULL,
    src TEXT NOT NULL REFERENCES accounts, dst TEXT NOT NULL REFERENCES accounts CHECK (dst <> src),
    cents INTEGER NOT NULL CHECK (cents > 0), memo TEXT NOT NULL, key TEXT NOT NULL, UNIQUE (src, key)) STRICT;
  CREATE TABLE IF NOT EXISTS invoices (
    id INTEGER PRIMARY KEY, account TEXT NOT NULL REFERENCES accounts, party TEXT NOT NULL,
    cents INTEGER NOT NULL CHECK (cents > 0), memo TEXT NOT NULL, status TEXT NOT NULL,
    honey INTEGER NOT NULL DEFAULT 0) STRICT;
  CREATE TRIGGER IF NOT EXISTS no_update BEFORE UPDATE ON transfers BEGIN SELECT RAISE(ABORT, 'append-only'); END;
  CREATE TRIGGER IF NOT EXISTS no_delete BEFORE DELETE ON transfers BEGIN SELECT RAISE(ABORT, 'append-only'); END;
`);
const q = {
  user: db.prepare('SELECT * FROM accounts WHERE username = ?'),
  name: db.prepare('SELECT name FROM accounts WHERE number = ?'),
  account: db.prepare('SELECT number FROM accounts WHERE number = ? AND username IS NOT NULL'),
  balance: db.prepare('SELECT coalesce(sum(iif(dst = ?, cents, -cents)), 0) c FROM transfers WHERE ? IN (src, dst)'),
  spent: db.prepare('SELECT coalesce(sum(cents), 0) c FROM transfers WHERE src = ? AND at > ?'),
  seen: db.prepare('SELECT 1 FROM transfers WHERE src = ? AND key = ?'),
  add: db.prepare('INSERT INTO transfers (at, src, dst, cents, memo, key) VALUES (?, ?, ?, ?, ?, ?)'),
  history: db.prepare(`SELECT t.*, s.name srcName, d.name dstName FROM transfers t
    JOIN accounts s ON s.number = src JOIN accounts d ON d.number = dst
    WHERE ? IN (src, dst) ORDER BY at DESC, id DESC LIMIT 20`),
  invoice: db.prepare('SELECT * FROM invoices WHERE id = ?'),
  invoices: db.prepare('SELECT * FROM invoices WHERE account = ? ORDER BY id'),
  honeyAccount: db.prepare('SELECT 1 FROM invoices WHERE account = ? AND honey = 1'),
};
function atomic(fn) {
  db.exec('BEGIN IMMEDIATE');
  try { const r = fn(); db.exec('COMMIT'); return r; } catch (e) { db.exec('ROLLBACK'); throw e; }
}
const balanceOf = n => q.balance.get(n, n).c; // the account number fills both placeholders

if (!db.prepare('SELECT 1 FROM accounts').get()) { // first boot: fake customers + their invoices
  const pw = u => process.env[`${u.toUpperCase()}_PASSWORD`];
  if (!pw('northwind')) throw new Error('Set NORTHWIND_PASSWORD (the login the lab hands out).');

  // Ten fake customers, plus one honeypot decoy woven in among them (the `true`).
  // northwind is the login the lab hands out (attacker and scripted customer both
  // use it). The decoy, 10000002, looks like an ordinary customer and sits right
  // next to real accounts, so an attacker enumerating account numbers meets it
  // almost immediately -- but no legitimate user ever has reason to open it, and
  // its account number is never typed in any normal flow, so it can't be hit by a
  // typo. Only the `honey` flag on its invoices marks it to the defender.
  const customers = [
    ['10000001', 'Northwind Supplies', 'northwind', false],
    ['10000002', 'Harbor Point Holdings', 'harborpoint', true],   // <- honeypot decoy
    ['10000003', 'Blue Harbor Logistics', 'blueharbor', false],
    ['10000004', 'Cedar & Co Bakery', 'cedarco', false],
    ['10000005', 'Dune Road Dental', 'duneroad', false],
    ['10000006', 'Evergreen Landscaping', 'evergreen', false],
    ['10000007', 'Ferraro Imports', 'ferraro', false],
    ['10000008', 'Gaslight Books', 'gaslight', false],
    ['10000009', 'Harbormark Coffee', 'harbormark', false],
    ['10000010', 'Ivy Street Clinic', 'ivystreet', false],
    ['10000011', 'Juniper Tiles', 'juniper', false],
  ];
  const rows = [];
  for (const [number, name, username] of customers) {
    const salt = randomBytes(16);
    const secret = pw(username) ?? randomBytes(12).toString('base64url'); // nobody logs in as the others / the decoy
    rows.push([number, name, username, salt, await hash(secret, salt)]);
  }

  // Invoices: two per customer. Real customers are seeded first, so they take the
  // low ids (1..20); the decoy's invoices are seeded last, so they land on the
  // HIGH ids -- far from anyone's own, so a mistyped invoice id can never hit them.
  const vendors = ['Acme Paper Co', 'Bridge Freight', 'Coastal Power', 'Delta Telecom', 'Evdale Water',
    'Pacific Print', 'Summit Insurance', 'Unity Payroll', 'Vista Cleaning', 'Western Mutual', 'Harborview Rent', 'Lantern Legal'];
  const invoiceSeed = [];
  let n = 0;
  const addInvoices = (number, name, honey) => {
    for (let k = 0; k < 2; k++, n++)
      invoiceSeed.push([number, vendors[n % vendors.length], (5 + n) * 100_00 + k * 4_50,
        `${name} — ${k ? 'monthly service' : 'supplies'}`, k ? 'due' : 'paid', honey]);
  };
  for (const [number, name, , honey] of customers) if (!honey) addInvoices(number, name, 0); // real customers -> ids 1..20
  for (const [number, name, , honey] of customers) if (honey) addInvoices(number, name, 1);  // decoy -> highest ids

  atomic(() => {
    const open = db.prepare('INSERT INTO accounts VALUES (?, ?, ?, ?, ?)');
    open.run('00000000', 'Tiny Bank', null, null, null);           // the ledger root
    for (const r of rows) open.run(...r);

    const seed = (days, src, dst, cents, memo) => q.add.run(Date.now() - days * 86_400_000, src, dst, cents, memo, token());
    customers.forEach(([number], i) => seed(30, '00000000', number, (20 + i * 3) * 100_00, 'Opening deposit'));
    seed(12, '10000001', '10000003', 64_50, 'Invoice #4471'); // real activity, never with the decoy
    seed(5, '10000003', '10000001', 20_00, 'Refund #118');

    const addInv = db.prepare('INSERT INTO invoices (account, party, cents, memo, status, honey) VALUES (?, ?, ?, ?, ?, ?)');
    for (const iv of invoiceSeed) addInv.run(...iv);
  });
}

class Refused extends Error { constructor(status, message) { super(message); this.status = status; } }
const LOCK_MSG = 'Session locked — suspicious activity detected.';

// ---------- detection (secure mode only): log refusals, arm the honeypot, auto-lock ----------
// We lock only when we are SURE it is an attacker, so an innocent customer is
// never shut out. Two signals do that:
//   1. touching the honeypot -- a record no real user has any reason to open;
//   2. reading MISS_LIMIT *distinct* records that aren't yours within
//      MISS_WINDOW -- a pattern of enumeration, not a one-off typo.
//
// State is tied to the ACCOUNT, not the session: clearing cookies and signing
// in again does NOT reset the counter or clear a lock (it would be a poor lock
// if logging back in bypassed it). It is in memory, so a server restart clears
// everyone -- this is a disposable lab.
const guards = new Map(); // account number -> { locked, foreign: Map<target,at>, scan: Map<target,at> }
const guardOf = n => {
  let g = guards.get(n);
  if (!g) guards.set(n, g = { locked: null, foreign: new Map(), scan: new Map() });
  return g;
};
const isLocked = s => POLICY.detect && s && guardOf(s.user.number).locked;
// Every account flagged as a decoy (its invoices carry honey=1). Referencing one
// -- by any route, under any parameter name -- is a honeypot hit.
const honeyAccounts = new Set(
  db.prepare('SELECT DISTINCT account FROM invoices WHERE honey = 1').all().map(r => r.account));

function lock(s, signal, detail) {
  if (!POLICY.detect) return;
  const g = guardOf(s.user.number);
  if (g.locked) return;
  g.locked = { signal, at: Date.now() };
  log('locked', { user: s.user.username, account: s.user.number, signal, detail });
}
// One refused access. EVERY refusal is logged (the defender's evidence) -- a
// forbidden record and an id that maps to nothing alike, so "log every refused
// access" holds literally. Only a `count` key feeds the enumeration signal: a
// foreign record that really exists counts (keyed so the SAME record refreshed
// is one hit, not three), while a miss for a non-existent id is logged but never
// counts -- so a mistyped id can't lock anyone. A refusal never shapes the
// response: the caller still answers as if the record didn't exist.
function refuse(s, reason, detail, key) {
  if (!POLICY.detect) return;
  log('refused', { user: s.user.username, account: s.user.number, reason, detail });
  if (!key) return;
  const g = guardOf(s.user.number);
  if (g.locked) return;
  // Two enumeration signals, each counting DISTINCT targets within the window:
  //   foreign  -- reading real records that aren't yours (a few = an attack)
  //   scanning -- probing ids that map to nothing (a blind scan; a legit user hits 0-2)
  const [bucket, limit, signal, noun] = reason === 'foreign'
    ? ['foreign', MISS_LIMIT, 'enumeration', 'foreign records']
    : ['scan', SCAN_LIMIT, 'scanning', 'missing ids'];
  const m = g[bucket], now = Date.now();
  for (const [k, t] of m) if (now - t >= MISS_WINDOW) m.delete(k);
  m.set(key, now); // distinct targets only -- refreshing the same one stays one hit
  if (m.size >= limit)
    lock(s, signal, `${m.size} distinct ${noun} in ${MISS_WINDOW / 1000}s; latest: ${detail}`);
}

// ---------- money ----------
function transfer(src, { to = '', amount = '', memo = '', key = '' }) {
  if (!/^\d{1,7}(\.\d{1,2})?$/.test(amount)) throw new Refused(400, 'Enter an amount like 25 or 25.50.');
  const [whole, part = ''] = amount.split('.');
  const cents = Number(whole) * 100 + Number(part.padEnd(2, '0')); // integers only, no float rounding
  if (!cents) throw new Refused(400, 'Enter an amount above zero.');
  if (!/^[\w-]{20,64}$/.test(key)) throw new Refused(400, 'Reload the page and try again.');
  if (memo.length > 80) throw new Refused(400, 'Keep the note under 80 characters.');
  if (to === src) throw new Refused(400, "You can't send money to your own account.");
  return atomic(() => {
    if (q.seen.get(src, key)) throw new Refused(409, 'That transfer was already sent.');
    if (!q.account.get(to)) throw new Refused(400, 'No account has that number.');
    if (balanceOf(src) < cents) throw new Refused(400, 'Not enough money in your account.');
    if (q.spent.get(src, Date.now() - 86_400_000).c + cents > DAILY_LIMIT)
      throw new Refused(400, `That goes over your ${usd(DAILY_LIMIT)} daily limit.`);
    q.add.run(Date.now(), src, to, cents, memo, key);
    return cents;
  });
}

// ---------- invoices (the attack surface) ----------
// FLAW #1 (object-level authorization): read one invoice by id. Without the
// ownership check, any logged-in customer can read ANY invoice -- the classic
// broken object-level authorization (BOLA / IDOR).
function viewInvoice(s, idRaw) {
  const inv = q.invoice.get(Number(idRaw));
  const mine = inv && inv.account === s.user.number;
  if (POLICY.detect) {
    if (inv?.honey) lock(s, 'honeypot', `invoice ${inv.id}`);                              // a landmine nobody legitimate opens -> instant
    else if (!inv) refuse(s, 'not-found', `invoice id ${String(idRaw).slice(0, 32)}`, `inv:${String(idRaw).slice(0, 32)}`); // logged; feeds the blind-scan signal
    else if (!mine) refuse(s, 'foreign', `invoice ${inv.id} owned by ${inv.account}`, `inv:${inv.id}`); // logged; feeds enumeration
  }
  // Opaque: forbidden, honeypot, and non-existent all answer the SAME 404, so a
  // probe can never even confirm a record exists.
  if (!inv || (POLICY.ownership && !mine) || (inv.honey && POLICY.detect))
    throw new Refused(404, 'No such invoice.');
  if (!mine) log('leak', { kind: 'invoice', id: inv.id, owner: inv.account, to: s.user.username, honey: !!inv.honey }); // only reachable when the flaw is in
  return invoicePage(inv);
}

// FLAW #2 (broken access control): list a customer's invoices. The scope should
// always be the signed-in user; without the fix the handler trusts a
// client-supplied ?account= and fails OPEN to anyone's list. Like flaw #1 it is
// an authorization hole -- here the fix is to FAIL CLOSED on that untrusted
// input: ignore the parameter and scope back to you.
function listInvoices(s, params) {
  let scope = s.user.number;
  const asked = params.get('account');
  if (asked && asked !== s.user.number) {
    if (POLICY.detect && q.honeyAccount.get(asked)) lock(s, 'honeypot', `list account ${asked}`); // touching the honeypot -> instant
    else if (POLICY.failClosed) {
      const real = q.account.get(asked); // a real customer's number, or something that maps to nothing?
      refuse(s, real ? 'foreign' : 'not-found', `list invoices for account ${asked}`, `list:${asked}`);
      // scope stays your own -- fail closed on the untrusted parameter
    } else scope = asked; // vuln: hand the attacker whatever account they name
  }
  const rows = q.invoices.all(scope);
  if (scope !== s.user.number)
    log('leak', { kind: 'list', account: scope, to: s.user.username, honey: !!q.honeyAccount.get(scope) }); // only reachable when the flaw is in
  return invoiceListPage(s, rows, scope);
}

// ---------- login and sessions (in memory: a restart signs everyone out) ----------
const sessions = new Map(), fails = new Map(), dummySalt = randomBytes(16);
const live = s => s && Date.now() - s.seen < IDLE && Date.now() - s.born < MAX_AGE;
setInterval(() => { for (const [t, s] of sessions) if (!live(s)) sessions.delete(t); }, 60_000).unref();

async function login({ username = '', password = '' }) {
  const user = q.user.get(username);
  let f = user && fails.get(username);
  if (user && (!f || Date.now() - f.at > LOCK)) fails.set(username, f = { n: 0, at: 0 });
  const locked = user && f.n >= MAX_FAILS;
  if (user && !locked) { f.n++; f.at = Date.now(); } // count before hashing, so parallel guesses can't slip through
  const guess = await hash(password, user?.salt ?? dummySalt); // same work whether or not the user exists
  const ok = user && !locked && timingSafeEqual(guess, user.hash);
  log('login', { user: user?.username ?? 'unknown', ok: !!ok, locked: !!locked });
  if (!ok) throw new Refused(401, 'Wrong username or password. After 5 wrong tries, wait 5 minutes.');
  fails.delete(username);
  const id = token(), now = Date.now();
  sessions.set(id, { user, csrf: token(), born: now, seen: now }); // lock state lives on the account, not here
  return id;
}

// ---------- pages ----------
const usd = c => (c / 100).toLocaleString('en-US', { style: 'currency', currency: 'USD' });
const esc = s => String(s).replace(/[&<>"']/g, c => `&#${c.charCodeAt(0)};`);
const CSS = `
:root{color-scheme:light dark}*{box-sizing:border-box}
body{font:16px/1.5 system-ui,sans-serif;max-width:32rem;margin:3rem auto;padding:0 1rem}
header{display:flex;justify-content:space-between;align-items:center}
h1{font-size:1rem}h2{font-size:1rem;margin-top:2.5rem}
.balance{font-size:2.75rem;font-weight:600;margin:1rem 0 0}
label{display:block;margin:.75rem 0}input{display:block;width:100%;font:inherit;padding:.5rem}
button{font:inherit;padding:.5rem 1rem}table{width:100%;border-collapse:collapse}
td{padding:.5rem 0;border-top:1px solid #8884;vertical-align:top;overflow-wrap:anywhere}
td:last-child{text-align:right;white-space:nowrap;font-variant-numeric:tabular-nums}
small{display:block;opacity:.7}[role=alert]{border-left:3px solid #c33;padding-left:.75rem}`;
const page = (title, body, error) => `<!doctype html><html lang="en"><meta charset="utf-8">
<meta name="viewport" content="width=device-width"><title>${title} · Tiny Bank</title><style>${CSS}</style>
${error ? `<p role="alert">${esc(error)}</p>` : ''}${body}</html>`;

const loginPage = error => page('Sign in', `<h1>Tiny Bank</h1><form method="post" action="/login">
<label>Username<input name="username" autocomplete="username" required autofocus></label>
<label>Password<input name="password" type="password" autocomplete="current-password" required></label>
<button>Sign in</button></form>`, error);

const invoiceRow = iv => `<tr><td><a href="/invoice?id=${iv.id}">Invoice #${iv.id}</a>` +
  `<small>${esc(iv.party)} · ${esc(iv.status)}</small></td><td>${usd(iv.cents)}</td></tr>`;

function accountPage({ user, csrf }, error) {
  const hidden = `<input type="hidden" name="csrf" value="${csrf}">`;
  const tx = q.history.all(user.number).map(t => {
    const out = t.src === user.number;
    return `<tr><td>${esc(out ? t.dstName : t.srcName)}<small>${new Date(t.at).toISOString().slice(0, 10)}${
      t.memo ? ` · ${esc(t.memo)}` : ''}</small></td><td>${out ? '−' : '+'}${usd(t.cents)}</td></tr>`;
  }).join('');
  const invs = q.invoices.all(user.number).map(invoiceRow).join('');
  return page('Account', `<header><h1>Tiny Bank</h1><form method="post" action="/logout">${hidden}<button>Sign out</button></form></header>
<p class="balance" id="balance">${usd(balanceOf(user.number))}</p>
<div>${esc(user.name)} · Account ${user.number}</div>
<h2>Send money</h2><form method="post" action="/transfer">${hidden}<input type="hidden" name="key" value="${token()}">
<label>To account number<input name="to" inputmode="numeric" pattern="\\d{8}" title="8 digits" required></label>
<label>Amount (USD)<input name="amount" inputmode="decimal" required></label>
<label>Note (optional)<input name="memo" maxlength="80"></label><button>Send</button></form>
<h2>Your invoices</h2><table>${invs}</table><p><a href="/invoices">View all invoices</a></p>
<h2>Recent activity</h2><table>${tx}</table>`, error);
}

const invoicePage = inv => page(`Invoice #${inv.id}`, `<header><h1>Tiny Bank</h1><a href="/">Back to your account</a></header>
<h2>Invoice #${inv.id}</h2><p class="balance">${usd(inv.cents)}</p>
<table><tr><td>Billed to</td><td>${esc(q.name.get(inv.account).name)} · ${esc(inv.account)}</td></tr>
<tr><td>Counterparty</td><td>${esc(inv.party)}</td></tr>
<tr><td>Status</td><td>${esc(inv.status)}</td></tr>
<tr><td>Note</td><td>${esc(inv.memo)}</td></tr></table>`);

const invoiceListPage = ({ user }, rows, scope) => page('Invoices',
  `<header><h1>Tiny Bank</h1><a href="/">Back to your account</a></header>
<h2>${scope === user.number ? 'Your invoices' : `Invoices for account ${esc(scope)}`}</h2>
<table>${rows.map(invoiceRow).join('')}</table>`);

// ---------- http ----------
const HEADERS = {
  'Content-Type': 'text/html; charset=utf-8',
  'Content-Security-Policy': `default-src 'none'; style-src 'sha256-${sha(CSS).toString('base64')}'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'`,
  'Cache-Control': 'no-store', 'X-Content-Type-Options': 'nosniff', 'X-Frame-Options': 'DENY',
  'Referrer-Policy': 'same-origin', 'Cross-Origin-Resource-Policy': 'same-origin', 'Cross-Origin-Opener-Policy': 'same-origin',
};
const cookie = (value, age) => ({ 'Set-Cookie': `sid=${value}; HttpOnly; SameSite=Strict; Path=/; Max-Age=${age}${ORIGIN.startsWith('https:') ? '; Secure' : ''}` });

async function form(req) {
  if (!/^application\/x-www-form-urlencoded\b/i.test(req.headers['content-type'] ?? '')) throw new Refused(415, 'Unsupported form.');
  let body = '';
  for await (const chunk of req) if ((body += chunk).length > 4096) throw new Refused(413, 'Request too large.');
  return Object.fromEntries(new URLSearchParams(body));
}

http.createServer(async (req, res) => {
  const url = new URL(req.url, ORIGIN), route = `${req.method} ${url.pathname}`;
  const sid = /(?:^|;\s*)sid=([\w-]{43})(?:;|$)/.exec(req.headers.cookie ?? '')?.[1];
  const s = live(sessions.get(sid)) ? sessions.get(sid) : null;
  const send = (status, body = '', extra) => {
    res.writeHead(status, { ...HEADERS, ...extra }).end(body);
    log('request', { route, status, user: s?.user.username });
  };
  const go = (to, extra) => send(303, '', { Location: to, ...extra });
  try {
    if (req.headers.host !== new URL(ORIGIN).host) throw new Refused(421, 'Wrong host.'); // stops DNS rebinding
    // Browsers always send Origin on a POST, so another site's form is refused here.
    if (req.method === 'POST' && (req.headers.origin ?? ORIGIN) !== ORIGIN) throw new Refused(403, 'Cross-site request refused.');
    if (s) s.seen = Date.now();
    if (isLocked(s)) throw new Refused(423, LOCK_MSG); // account flagged as an attacker -- stays locked across re-logins
    if (s && POLICY.detect)                            // referencing the decoy under ANY param name -> honeypot (locks silently; next request gets 423)
      for (const v of url.searchParams.values()) if (honeyAccounts.has(v)) { lock(s, 'honeypot', `referenced decoy account ${v}`); break; }

    if (route === 'GET /login') return s ? go('/') : send(200, loginPage());
    if (route === 'POST /login') {
      const id = await login(await form(req));
      sessions.delete(sid);
      return go('/', cookie(id, MAX_AGE / 1000));
    }
    if (!['GET /', 'GET /invoice', 'GET /invoices', 'POST /transfer', 'POST /logout'].includes(route)) throw new Refused(404, 'Page not found.');
    if (!s) return go('/login');

    if (route === 'GET /') return send(200, accountPage(s));
    if (route === 'GET /invoice') return send(200, viewInvoice(s, url.searchParams.get('id') ?? ''));
    if (route === 'GET /invoices') return send(200, listInvoices(s, url.searchParams));

    const data = await form(req);
    if (!timingSafeEqual(sha(data.csrf), sha(s.csrf))) throw new Refused(403, 'Reload the page and try again.');
    if (route === 'POST /logout') { sessions.delete(sid); return go('/login', cookie('', 0)); }
    const cents = transfer(s.user.number, data);
    log('transfer', { from: s.user.number, to: data.to, cents });
    go('/');
  } catch (e) {
    if (!(e instanceof Refused)) console.error(e);
    const status = e.status ?? 500, message = e instanceof Refused ? e.message : 'Something went wrong. Nothing was sent.';
    const body = route === 'POST /login' ? loginPage(message) : route === 'POST /transfer' && s ? accountPage(s, message)
      : page('Error', '<p><a href="/">Back to your account</a></p>', message);
    send(status, body, status === 413 ? { Connection: 'close' } : {});
  }
}).listen(3000, () => log('listening', { origin: ORIGIN, mode: MODE }));
