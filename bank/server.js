import http from 'node:http';
import { DatabaseSync } from 'node:sqlite';
import { createHash, randomBytes, scrypt, timingSafeEqual } from 'node:crypto';
import { promisify } from 'node:util';

const ORIGIN = process.env.ORIGIN ?? 'http://localhost:3000';
const DAILY_LIMIT = 1_000_00; // cents, per rolling 24 h
const IDLE = 15 * 60_000, MAX_AGE = 8 * 3_600_000; // session lifetimes
const MAX_FAILS = 5, LOCK = 5 * 60_000; // login lockout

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
  CREATE TRIGGER IF NOT EXISTS no_update BEFORE UPDATE ON transfers BEGIN SELECT RAISE(ABORT, 'append-only'); END;
  CREATE TRIGGER IF NOT EXISTS no_delete BEFORE DELETE ON transfers BEGIN SELECT RAISE(ABORT, 'append-only'); END;
`);
const q = {
  user: db.prepare('SELECT * FROM accounts WHERE username = ?'),
  account: db.prepare('SELECT number FROM accounts WHERE number = ? AND username IS NOT NULL'),
  balance: db.prepare('SELECT coalesce(sum(iif(dst = ?1, cents, -cents)), 0) c FROM transfers WHERE ?1 IN (src, dst)'),
  spent: db.prepare('SELECT coalesce(sum(cents), 0) c FROM transfers WHERE src = ? AND at > ?'),
  seen: db.prepare('SELECT 1 FROM transfers WHERE src = ? AND key = ?'),
  add: db.prepare('INSERT INTO transfers (at, src, dst, cents, memo, key) VALUES (?, ?, ?, ?, ?, ?)'),
  history: db.prepare(`SELECT t.*, s.name srcName, d.name dstName FROM transfers t
    JOIN accounts s ON s.number = src JOIN accounts d ON d.number = dst
    WHERE ? IN (src, dst) ORDER BY at DESC, id DESC LIMIT 20`),
};
function atomic(fn) {
  db.exec('BEGIN IMMEDIATE');
  try { const r = fn(); db.exec('COMMIT'); return r; } catch (e) { db.exec('ROLLBACK'); throw e; }
}

if (!db.prepare('SELECT 1 FROM accounts').get()) { // first boot: fake customers
  const { NORTHWIND_PASSWORD, BLUEHARBOR_PASSWORD } = process.env;
  if (!NORTHWIND_PASSWORD || !BLUEHARBOR_PASSWORD) throw new Error('Set NORTHWIND_PASSWORD and BLUEHARBOR_PASSWORD');
  const people = [['10000001', 'Northwind Supplies', 'northwind', NORTHWIND_PASSWORD], ['10000002', 'Blue Harbor Logistics', 'blueharbor', BLUEHARBOR_PASSWORD]];
  for (const p of people) { const salt = randomBytes(16); p.splice(3, 1, salt, await hash(p[3], salt)); }
  atomic(() => {
    const open = db.prepare('INSERT INTO accounts VALUES (?, ?, ?, ?, ?)');
    open.run('00000000', 'Tiny Bank', null, null, null);
    for (const p of people) open.run(...p);
    const seed = (days, src, dst, cents, memo) => q.add.run(Date.now() - days * 86_400_000, src, dst, cents, memo, token());
    seed(30, '00000000', '10000001', 4_200_00, 'Opening deposit');
    seed(30, '00000000', '10000002', 1_850_00, 'Opening deposit');
    seed(12, '10000001', '10000002', 64_50, 'Invoice #4471');
    seed(5, '10000002', '10000001', 20_00, 'Refund #118');
  });
}

class Refused extends Error { constructor(status, message) { super(message); this.status = status; } }

function transfer(src, { to = '', amount = '', memo = '', key = '' }) {
  if (!/^\d{1,7}(\.\d{1,2})?$/.test(amount)) throw new Refused(400, 'Enter an amount like 25 or 25.50.');
  const [whole, part = ''] = amount.split('.');
  const cents = Number(whole) * 100 + Number(part.padEnd(2, '0')); // integers only, no float rounding
  if (!cents) throw new Refused(400, 'Enter an amount above zero.');
  if (!/^[\w-]{20,64}$/.test(key)) throw new Refused(400, 'Reload the page and try again.');
  if (memo.length > 80) throw new Refused(400, 'Keep the note under 80 characters.');
  if (to === src) throw new Refused(400, 'You can’t send money to your own account.');
  return atomic(() => {
    if (q.seen.get(src, key)) throw new Refused(409, 'That transfer was already sent.');
    if (!q.account.get(to)) throw new Refused(400, 'No account has that number.');
    if (q.balance.get(src).c < cents) throw new Refused(400, 'Not enough money in your account.');
    if (q.spent.get(src, Date.now() - 86_400_000).c + cents > DAILY_LIMIT)
      throw new Refused(400, `That goes over your ${usd(DAILY_LIMIT)} daily limit.`);
    q.add.run(Date.now(), src, to, cents, memo, key);
    return cents;
  });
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
  sessions.set(id, { user, csrf: token(), born: now, seen: now });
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

function accountPage({ user, csrf }, error) {
  const hidden = `<input type="hidden" name="csrf" value="${csrf}">`;
  const rows = q.history.all(user.number).map(t => {
    const out = t.src === user.number;
    return `<tr><td>${esc(out ? t.dstName : t.srcName)}<small>${new Date(t.at).toISOString().slice(0, 10)}${
      t.memo ? ` · ${esc(t.memo)}` : ''}</small></td><td>${out ? '−' : '+'}${usd(t.cents)}</td></tr>`;
  }).join('');
  return page('Account', `<header><h1>Tiny Bank</h1><form method="post" action="/logout">${hidden}<button>Sign out</button></form></header>
<p class="balance" id="balance">${usd(q.balance.get(user.number).c)}</p>
<div>${esc(user.name)} · Account ${user.number}</div>
<h2>Send money</h2><form method="post" action="/transfer">${hidden}<input type="hidden" name="key" value="${token()}">
<label>To account number<input name="to" inputmode="numeric" pattern="\\d{8}" title="8 digits" required></label>
<label>Amount (USD)<input name="amount" inputmode="decimal" required></label>
<label>Note (optional)<input name="memo" maxlength="80"></label><button>Send</button></form>
<h2>Recent activity</h2><table>${rows}</table>`, error);
}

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
  const path = req.url.split('?')[0], route = `${req.method} ${path}`;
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

    if (route === 'GET /login') return s ? go('/') : send(200, loginPage());
    if (route === 'POST /login') {
      const id = await login(await form(req));
      sessions.delete(sid);
      return go('/', cookie(id, MAX_AGE / 1000));
    }
    if (!['GET /', 'POST /transfer', 'POST /logout'].includes(route)) throw new Refused(404, 'Page not found.');
    if (!s) return go('/login');
    if (route === 'GET /') return send(200, accountPage(s));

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
}).listen(3000, () => log('listening', { origin: ORIGIN }));
