const express = require('express');
const session = require('express-session');
const PgStore = require('connect-pg-simple')(session);
const bcrypt = require('bcryptjs');
const { Pool } = require('pg');
const path = require('path');

const isProd = process.env.NODE_ENV === 'production';
if (isProd && !process.env.SESSION_SECRET) throw new Error('SESSION_SECRET is required');

const pool = new Pool({
  connectionString: process.env.DATABASE_URL,
  ssl: process.env.DATABASE_SSL === 'true' ? { rejectUnauthorized: false } : false
});

const app = express();
app.set('trust proxy', 1);
app.use(express.json({ limit: '100kb' }));
app.use((req, res, next) => {
  res.set({ 'X-Content-Type-Options': 'nosniff', 'X-Frame-Options': 'DENY', 'Referrer-Policy': 'same-origin' });
  next();
});
app.use(session({
  store: new PgStore({ pool, createTableIfMissing: true }),
  secret: process.env.SESSION_SECRET || 'dev-only-secret',
  resave: false,
  saveUninitialized: false,
  cookie: { httpOnly: true, sameSite: 'lax', secure: isProd, maxAge: 8 * 3600 * 1000 }
}));

const wrap = fn => (req, res, next) => Promise.resolve(fn(req, res, next)).catch(next);
const need = role => (req, res, next) => {
  const u = req.session.user;
  if (!u) return res.status(401).json({ error: 'יש להתחבר' });
  if (role && u.role !== role) return res.status(403).json({ error: 'אין הרשאה' });
  next();
};

// הגבלת ניסיונות כניסה: 10 ניסיונות כושלים ל-15 דקות לכל כתובת
const fails = new Map();
const blocked = ip => {
  const now = Date.now();
  const list = (fails.get(ip) || []).filter(t => now - t < 15 * 60 * 1000);
  fails.set(ip, list);
  return list.length >= 10;
};

app.get('/healthz', (req, res) => res.send('ok'));

app.post('/api/login', wrap(async (req, res) => {
  if (blocked(req.ip)) return res.status(429).json({ error: 'יותר מדי ניסיונות. נסו שוב בעוד כמה דקות.' });
  const email = String(req.body.email || '').trim().toLowerCase();
  const password = String(req.body.password || '');
  const { rows } = await pool.query('SELECT * FROM users WHERE email = $1', [email]);
  const u = rows[0];
  const ok = u && await bcrypt.compare(password, u.password_hash);
  if (!ok) {
    fails.get(req.ip).push(Date.now());
    return res.status(401).json({ error: 'דוא״ל או סיסמה שגויים' });
  }
  req.session.regenerate(err => {
    if (err) return res.status(500).json({ error: 'שגיאת שרת' });
    req.session.user = { id: u.id, name: u.name, email: u.email, role: u.role };
    res.json({ ok: true });
  });
}));

app.post('/api/logout', (req, res) => req.session.destroy(() => res.json({ ok: true })));
app.get('/api/me', need(), (req, res) => res.json(req.session.user));

app.get('/api/users', need('admin'), wrap(async (req, res) => {
  const { rows } = await pool.query('SELECT id, name, email, role FROM users ORDER BY id');
  res.json(rows);
}));

app.post('/api/users', need('admin'), wrap(async (req, res) => {
  const name = String(req.body.name || '').trim();
  const email = String(req.body.email || '').trim().toLowerCase();
  const password = String(req.body.password || '');
  const role = req.body.role === 'admin' ? 'admin' : 'teacher';
  if (!name || !/^\S+@\S+\.\S+$/.test(email)) return res.status(400).json({ error: 'מלאו שם ודוא״ל תקין' });
  if (password.length < 8) return res.status(400).json({ error: 'הסיסמה חייבת להכיל 8 תווים לפחות' });
  try {
    await pool.query('INSERT INTO users (name, email, password_hash, role) VALUES ($1,$2,$3,$4)',
      [name, email, await bcrypt.hash(password, 12), role]);
  } catch (e) {
    if (e.code === '23505') return res.status(409).json({ error: 'המשתמש כבר קיים' });
    throw e;
  }
  res.json({ ok: true });
}));

app.get('/app', (req, res) =>
  req.session.user ? res.sendFile(path.join(__dirname, 'views', 'app.html')) : res.redirect('/'));
app.use(express.static(path.join(__dirname, 'public')));

app.use((err, req, res, next) => {
  console.error(err);
  res.status(500).json({ error: 'שגיאת שרת' });
});

async function init() {
  await pool.query(`CREATE TABLE IF NOT EXISTS users (
    id SERIAL PRIMARY KEY,
    name TEXT NOT NULL,
    email TEXT UNIQUE NOT NULL,
    password_hash TEXT NOT NULL,
    role TEXT NOT NULL DEFAULT 'teacher' CHECK (role IN ('admin','teacher')),
    created_at TIMESTAMPTZ DEFAULT now()
  )`);
  const { rows } = await pool.query('SELECT count(*)::int AS n FROM users');
  if (rows[0].n === 0 && process.env.ADMIN_EMAIL && process.env.ADMIN_PASSWORD) {
    await pool.query('INSERT INTO users (name, email, password_hash, role) VALUES ($1,$2,$3,$4)',
      ['מנהל/ת המחלקה', process.env.ADMIN_EMAIL.trim().toLowerCase(), await bcrypt.hash(process.env.ADMIN_PASSWORD, 12), 'admin']);
    console.log('Admin user created');
  }
}

const PORT = process.env.PORT || 3000;
init().then(() => app.listen(PORT, () => console.log('Listening on ' + PORT)))
  .catch(e => { console.error(e); process.exit(1); });
