import 'dotenv/config';
import express from 'express';
import helmet from 'helmet';
import cors from 'cors';
import cookieParser from 'cookie-parser';
import bcrypt from 'bcryptjs';
import jwt from 'jsonwebtoken';
import pg from 'pg';
import { randomBytes } from 'node:crypto';
import { rateLimit } from 'express-rate-limit';

const app = express();
const { Pool } = pg;
const PORT = Number(process.env.PORT || 3000);

if (!process.env.DATABASE_URL || !process.env.JWT_SECRET) {
  console.error('ERRO: DATABASE_URL e JWT_SECRET são obrigatórios.');
  process.exit(1);
}

const pool = new Pool({
  connectionString: process.env.DATABASE_URL,
  ssl: process.env.DATABASE_SSL === 'true'
    ? { rejectUnauthorized: false }
    : undefined
});

app.set('trust proxy', 1);
app.use(helmet());
app.use(cors({
  origin: process.env.FRONTEND_ORIGIN || 'http://localhost:8080',
  credentials: true
}));
app.use(express.json({ limit: '20kb' }));
app.use(cookieParser());

const authLimit = rateLimit({
  windowMs: 15 * 60 * 1000,
  limit: 10,
  standardHeaders: true,
  legacyHeaders: false
});

async function setupDatabase() {
  await pool.query(`
    CREATE TABLE IF NOT EXISTS cahs_users (
      id BIGSERIAL PRIMARY KEY,
      username VARCHAR(30) NOT NULL UNIQUE,
      contact VARCHAR(120) NOT NULL,
      password_hash TEXT NOT NULL,
      role VARCHAR(10) NOT NULL DEFAULT 'player',
      balance_usd NUMERIC(14,2) NOT NULL DEFAULT 0 CHECK (balance_usd >= 0),
      xp INTEGER NOT NULL DEFAULT 0,
      level INTEGER NOT NULL DEFAULT 1,
      invite_code VARCHAR(20) UNIQUE NOT NULL,
      referred_by BIGINT REFERENCES cahs_users(id),
      invites_count INTEGER NOT NULL DEFAULT 0,
      created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
    );

    CREATE TABLE IF NOT EXISTS cahs_withdrawals (
      id BIGSERIAL PRIMARY KEY,
      user_id BIGINT NOT NULL REFERENCES cahs_users(id),
      amount_usd NUMERIC(14,2) NOT NULL CHECK (amount_usd > 0),
      currency VARCHAR(3) NOT NULL,
      destination TEXT NOT NULL,
      status VARCHAR(12) NOT NULL DEFAULT 'pending',
      created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
    );

    CREATE TABLE IF NOT EXISTS cahs_audit_logs (
      id BIGSERIAL PRIMARY KEY,
      actor_id BIGINT REFERENCES cahs_users(id),
      action VARCHAR(80) NOT NULL,
      details JSONB NOT NULL DEFAULT '{}',
      created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
    );
  `);

  if (process.env.OWNER_USERNAME && process.env.OWNER_PASSWORD) {
    const username = process.env.OWNER_USERNAME.trim().toLowerCase();
    const hash = await bcrypt.hash(process.env.OWNER_PASSWORD, 12);

    await pool.query(`
      INSERT INTO cahs_users
        (username, contact, password_hash, role, invite_code)
      VALUES ($1, 'owner', $2, 'owner', $3)
      ON CONFLICT (username) DO NOTHING
    `, [username, hash, 'OWNER-' + username]);
  }
}

function createToken(user) {
  return jwt.sign(
    { id: user.id, role: user.role },
    process.env.JWT_SECRET,
    { expiresIn: '7d' }
  );
}

function setAuthCookie(res, user) {
  res.cookie('cahs_session', createToken(user), {
    httpOnly: true,
    secure: process.env.NODE_ENV === 'production',
    sameSite: process.env.NODE_ENV === 'production' ? 'none' : 'lax',
    maxAge: 7 * 24 * 60 * 60 * 1000,
    path: '/'
  });
}

async function requireAuth(req, res, next) {
  try {
    const token = req.cookies.cahs_session;
    if (!token) return res.status(401).json({ error: 'Sessão não iniciada.' });

    const decoded = jwt.verify(token, process.env.JWT_SECRET);
    const result = await pool.query(
      'SELECT id, username, contact, role, balance_usd, xp, level, invite_code FROM cahs_users WHERE id = $1',
      [decoded.id]
    );

    if (!result.rows.length) {
      return res.status(401).json({ error: 'Conta não encontrada.' });
    }

    req.user = result.rows[0];
    next();
  } catch {
    return res.status(401).json({ error: 'Sessão inválida ou expirada.' });
  }
}

function requireOwner(req, res, next) {
  if (req.user.role !== 'owner') {
    return res.status(403).json({ error: 'Acesso reservado ao proprietário.' });
  }
  next();
}

app.get('/', (req, res) => {
  res.status(200).json({
    ok: true,
    name: 'CAHS COIN',
    service: 'CAHS COIN API',
    status: 'online',
    message: 'Backend operacional.',
    endpoints: {
      health: '/api/health',
      register: '/api/auth/register',
      login: '/api/auth/login',
      profile: '/api/auth/me'
    }
  });
});

app.get('/api/health', async (req, res) => {
  try {
    await pool.query('SELECT 1');
    res.json({ ok: true, service: 'CAHS COIN API', database: 'connected' });
  } catch {
    res.status(503).json({ ok: false, database: 'disconnected' });
  }
});

app.post('/api/auth/register', authLimit, async (req, res) => {
  const username = String(req.body.username || '').trim().toLowerCase();
  const contact = String(req.body.contact || '').trim();
  const password = String(req.body.password || '');
  const inviteCode = String(req.body.inviteCode || '').trim().toUpperCase();

  if (!/^[a-z0-9_]{3,30}$/.test(username)) {
    return res.status(400).json({ error: 'Nome: 3 a 30 caracteres, letras, números ou _.' });
  }
  if (!contact || contact.length > 120 || password.length < 8 || password.length > 100) {
    return res.status(400).json({ error: 'Contacto inválido ou senha inferior a 8 caracteres.' });
  }

  const client = await pool.connect();
  try {
    await client.query('BEGIN');

    let inviter = null;
    if (inviteCode) {
      const found = await client.query(
        'SELECT id FROM cahs_users WHERE invite_code = $1 AND role = $2 FOR UPDATE',
        [inviteCode, 'player']
      );
      if (!found.rows.length) {
        await client.query('ROLLBACK');
        return res.status(400).json({ error: 'Código de convite inválido.' });
      }
      inviter = found.rows[0];
    }

    const hash = await bcrypt.hash(password, 12);
    const code = 'CAHS-' + cryptoRandomCode();

    const inserted = await client.query(`
      INSERT INTO cahs_users
        (username, contact, password_hash, invite_code, referred_by)
      VALUES ($1, $2, $3, $4, $5)
      RETURNING id, username, contact, role, balance_usd, xp, level, invite_code
    `, [username, contact, hash, code, inviter?.id || null]);

    if (inviter) {
      await client.query(
        'UPDATE cahs_users SET balance_usd = balance_usd + 10, invites_count = invites_count + 1 WHERE id = $1',
        [inviter.id]
      );
    }

    await client.query('COMMIT');
    setAuthCookie(res, inserted.rows[0]);
    res.status(201).json({ ok: true, user: inserted.rows[0] });
  } catch (error) {
    await client.query('ROLLBACK');
    if (error.code === '23505') return res.status(409).json({ error: 'Nome de utilizador já existe.' });
    console.error(error);
    res.status(500).json({ error: 'Não foi possível criar a conta.' });
  } finally {
    client.release();
  }
});

function cryptoRandomCode() {
  return randomBytes(5).toString('hex').toUpperCase();
}

app.post('/api/auth/login', authLimit, async (req, res) => {
  const username = String(req.body.username || '').trim().toLowerCase();
  const password = String(req.body.password || '');

  try {
    const result = await pool.query(
      'SELECT * FROM cahs_users WHERE username = $1',
      [username]
    );
    const user = result.rows[0];

    if (!user || !(await bcrypt.compare(password, user.password_hash))) {
      return res.status(401).json({ error: 'Utilizador ou senha incorretos.' });
    }

    setAuthCookie(res, user);
    res.json({
      ok: true,
      user: {
        id: user.id,
        username: user.username,
        role: user.role,
        balance_usd: user.balance_usd,
        level: user.level
      }
    });
  } catch (error) {
    console.error(error);
    res.status(500).json({ error: 'Erro ao iniciar sessão.' });
  }
});

app.get('/api/auth/me', requireAuth, (req, res) => {
  res.json({ ok: true, user: req.user });
});

app.post('/api/auth/logout', (req, res) => {
  res.clearCookie('cahs_session', { path: '/' });
  res.json({ ok: true });
});

app.get('/api/owner/overview', requireAuth, requireOwner, async (req, res) => {
  try {
    const result = await pool.query(`
      SELECT
        (SELECT COUNT(*) FROM cahs_users WHERE role = 'player') AS players,
        (SELECT COALESCE(SUM(balance_usd), 0) FROM cahs_users WHERE role = 'player') AS total_balance,
        (SELECT COUNT(*) FROM cahs_withdrawals WHERE status = 'pending') AS pending_withdrawals
    `);
    res.json({ ok: true, overview: result.rows[0] });
  } catch {
    res.status(500).json({ error: 'Erro ao consultar painel.' });
  }
});

app.use((req, res) => res.status(404).json({ error: 'Rota não encontrada.' }));

setupDatabase()
  .then(() => {
    app.listen(PORT, '0.0.0.0', () => {
      console.log(`CAHS COIN API ativa na porta ${PORT}`);
    });
  })
  .catch(error => {
    console.error('Falha ao preparar PostgreSQL:', error.message);
    process.exit(1);
  });
