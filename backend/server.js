import path from 'node:path';
import { fileURLToPath } from 'node:url';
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

const __dirname = path.dirname(fileURLToPath(import.meta.url));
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


  await pool.query(`
    ALTER TABLE cahs_withdrawals
      ADD COLUMN IF NOT EXISTS converted_amount NUMERIC(18,2),
      ADD COLUMN IF NOT EXISTS payment_method VARCHAR(20) NOT NULL DEFAULT 'manual',
      ADD COLUMN IF NOT EXISTS paypal_email TEXT,
      ADD COLUMN IF NOT EXISTS paypal_batch_id TEXT,
      ADD COLUMN IF NOT EXISTS paypal_item_id TEXT,
      ADD COLUMN IF NOT EXISTS paypal_sender_batch_id TEXT,
      ADD COLUMN IF NOT EXISTS paypal_request_id TEXT,
      ADD COLUMN IF NOT EXISTS paypal_item_status VARCHAR(30),
      ADD COLUMN IF NOT EXISTS payment_error TEXT,
      ADD COLUMN IF NOT EXISTS paid_at TIMESTAMPTZ,
      ADD COLUMN IF NOT EXISTS fee_usd NUMERIC(14,2) NOT NULL DEFAULT 0,
      ADD COLUMN IF NOT EXISTS payout_amount_usd NUMERIC(14,2),
      ADD COLUMN IF NOT EXISTS usdt_txid TEXT,
      ADD COLUMN IF NOT EXISTS apirone_payment_id TEXT;

    ALTER TABLE cahs_withdrawals
      ALTER COLUMN status TYPE VARCHAR(20);

    CREATE UNIQUE INDEX IF NOT EXISTS cahs_withdrawals_paypal_batch_uidx
      ON cahs_withdrawals (paypal_batch_id)
      WHERE paypal_batch_id IS NOT NULL;

    CREATE UNIQUE INDEX IF NOT EXISTS cahs_withdrawals_paypal_sender_uidx
      ON cahs_withdrawals (paypal_sender_batch_id)
      WHERE paypal_sender_batch_id IS NOT NULL;

    CREATE TABLE IF NOT EXISTS cahs_settings (
      setting_key VARCHAR(50) PRIMARY KEY,
      setting_value NUMERIC(18,6) NOT NULL
    );

    INSERT INTO cahs_settings (setting_key, setting_value)
      VALUES ('rate_aoa', 917.15), ('rate_eur', 0.93)
      ON CONFLICT (setting_key) DO NOTHING;
  `);

  if (process.env.OWNER_USERNAME) {
    const username = process.env.OWNER_USERNAME.trim().toLowerCase();

    const result = await pool.query(
      `UPDATE cahs_users SET role = 'owner' WHERE username = $1`,
      [username]
    );

    console.log(
      result.rowCount
        ? 'Conta de proprietário configurada.'
        : 'AVISO: utilizador Owner não encontrado.'
    );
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
      'SELECT id, username, contact, role, balance_usd, xp, level, invite_code, invites_count FROM cahs_users WHERE id = $1',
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
  res.sendFile(path.resolve(__dirname, '../index.html'));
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


// CAHS_FINANCIAL_ROUTES_V1
async function getRates(db = pool) {
  const r = await db.query(
    "SELECT setting_key, setting_value FROM cahs_settings"
  );
  const values = Object.fromEntries(
    r.rows.map(x => [x.setting_key, Number(x.setting_value)])
  );
  return {
    AOA: values.rate_aoa ?? 917.15,
    EUR: values.rate_eur ?? 0.93
  };
}

app.get('/api/player/dashboard', requireAuth, async (req, res) => {
  try {
    if (!['player', 'owner'].includes(req.user.role))
      return res.status(403).json({ error: 'Área reservada aos jogadores.' });

    const [userResult, withdrawals, ranking, rates] = await Promise.all([
      pool.query(
        `SELECT id, username, contact, balance_usd, xp, level,
                invite_code, invites_count, created_at
         FROM cahs_users WHERE id = $1`,
        [req.user.id]
      ),
      pool.query(
        `SELECT id, amount_usd, currency, destination, status,
                converted_amount, payment_method, paypal_email,
                paypal_item_status, fee_usd, payout_amount_usd, created_at
         FROM cahs_withdrawals WHERE user_id = $1
         ORDER BY created_at DESC LIMIT 100`,
        [req.user.id]
      ),
      pool.query(
        `SELECT username, balance_usd, level
         FROM cahs_users WHERE role IN ('player', 'owner')
         ORDER BY balance_usd DESC LIMIT 20`
      ),
      getRates()
    ]);

    res.json({
      ok: true,
      user: userResult.rows[0],
      withdrawals: withdrawals.rows,
      ranking: ranking.rows,
      rates
    });
  } catch (error) {
    console.error('Player dashboard:', error);
    res.status(500).json({ error: 'Erro ao carregar a conta.' });
  }
});

app.post('/api/games/play', requireAuth, async (req, res) => {
  if (!['player', 'owner'].includes(req.user.role))
    return res.status(403).json({ error: 'Apenas jogadores podem jogar.' });

  const game = Number(req.body.gameType);
  if (![1, 2, 3, 4].includes(game))
    return res.status(400).json({ error: 'Jogo inválido.' });

  const rewards = { 1: 10, 2: 20, 3: 60 };
  const reward = game === 4
    ? [10, 30, 40, 50][Math.floor(Math.random() * 4)]
    : rewards[game];

  const client = await pool.connect();
  try {
    await client.query('BEGIN');

    const locked = await client.query(
      'SELECT id, balance_usd, xp, level FROM cahs_users WHERE id = $1 FOR UPDATE',
      [req.user.id]
    );
    if (!locked.rows.length) throw new Error('Conta não encontrada.');

    const player = locked.rows[0];
    if (game === 4 && Number(player.level) < 5) {
      await client.query('ROLLBACK');
      return res.status(403).json({ error: 'O Jogo VIP exige nível 5.' });
    }

    const updated = await client.query(`
      UPDATE cahs_users
      SET balance_usd = balance_usd + $2,
          level = level + FLOOR((xp + 25)::numeric / 50)::integer,
          xp = (xp + 25) % 50
      WHERE id = $1
      RETURNING id, username, balance_usd, xp, level
    `, [req.user.id, reward]);

    await client.query(
      `INSERT INTO cahs_audit_logs (actor_id, action, details)
       VALUES ($1, 'game_reward', $2::jsonb)`,
      [req.user.id, JSON.stringify({ game, reward, xp: 25 })]
    );

    await client.query('COMMIT');
    res.json({ ok: true, game, reward, xpEarned: 25, user: updated.rows[0] });
  } catch (error) {
    await client.query('ROLLBACK');
    console.error('Game:', error);
    res.status(500).json({ error: 'Não foi possível concluir a jogada.' });
  } finally {
    client.release();
  }
});


function paypalBaseUrl() {
  return process.env.PAYPAL_MODE === 'sandbox'
    ? 'https://api-m.sandbox.paypal.com'
    : 'https://api-m.paypal.com';
}

async function paypalAccessToken() {
  const id = process.env.PAYPAL_CLIENT_ID;
  const secret = process.env.PAYPAL_CLIENT_SECRET;
  if (!id || !secret) throw new Error('Credenciais PayPal não configuradas no servidor.');

  const response = await fetch(`${paypalBaseUrl()}/v1/oauth2/token`, {
    method: 'POST',
    headers: {
      Authorization: `Basic ${Buffer.from(`${id}:${secret}`).toString('base64')}`,
      'Content-Type': 'application/x-www-form-urlencoded'
    },
    body: 'grant_type=client_credentials',
    signal: AbortSignal.timeout(20000)
  });

  const data = await response.json().catch(() => ({}));

  if (response.ok && data.access_token) {
    const scopes = (data.scope || '').split(/\s+/);
    console.log('PayPal OAuth diagnóstico:', {
      appId: data.app_id || 'não informado',
      payoutsScope: scopes.includes('https://uri.paypal.com/payments/payouts')
    });
  }

  if (!response.ok || !data.access_token) {
    throw new Error(data.error_description || data.message || 'Não foi possível autenticar no PayPal.');
  }
  return data.access_token;
}

async function paypalRequest(path, options = {}) {
  const token = await paypalAccessToken();
  const response = await fetch(`${paypalBaseUrl()}${path}`, {
    ...options,
    headers: {
      Authorization: `Bearer ${token}`,
      'Content-Type': 'application/json',
      ...(options.headers || {})
    },
    signal: AbortSignal.timeout(25000)
  });
  const data = await response.json().catch(() => ({}));
  if (!response.ok) {
    const error = new Error(data.message || data.error_description || `PayPal respondeu HTTP ${response.status}.`);
    error.paypalStatus = response.status;
    throw error;
  }
  return data;
}

async function updatePaypalWithdrawal(withdrawal) {
  if (!withdrawal.paypal_batch_id) {
    const result = await paypalRequest('/v1/payments/payouts', {
      method: 'POST',
      headers: { 'PayPal-Request-Id': withdrawal.paypal_request_id },
      body: JSON.stringify({
        sender_batch_header: {
          sender_batch_id: withdrawal.paypal_sender_batch_id,
          email_subject: 'O seu levantamento CAHS COIN está a ser enviado'
        },
        items: [{
          recipient_type: 'EMAIL',
          amount: {
            value: Number(withdrawal.amount_usd).toFixed(2),
            currency: 'USD'
          },
          receiver: withdrawal.paypal_email,
          note: `Levantamento CAHS COIN #${withdrawal.id}`,
          sender_item_id: String(withdrawal.id)
        }]
      })
    });

    const batchId = result.batch_header?.payout_batch_id;
    if (!batchId) throw new Error('PayPal não devolveu o identificador do lote. O pedido ficou em processamento para verificação.');

    await pool.query(
      `UPDATE cahs_withdrawals
       SET paypal_batch_id = $1, paypal_item_status = $2
       WHERE id = $3`,
      [batchId, result.batch_header?.batch_status || 'PENDING', withdrawal.id]
    );
    withdrawal.paypal_batch_id = batchId;
  }

  const details = await paypalRequest(
    `/v1/payments/payouts/${encodeURIComponent(withdrawal.paypal_batch_id)}?page=1&page_size=100`,
    { method: 'GET' }
  );

  const items = details.items || [];
  const item = items.find(x =>
    String(x.payout_item?.sender_item_id || '') === String(withdrawal.id)
  );
  // Só o SUCCESS do item individual confirma o pagamento.
  // Sem o item, manter processing, mesmo que o lote indique SUCCESS.
  const itemStatus = item?.transaction_status || details.batch_header?.batch_status || 'PENDING';

  let status = 'processing';
  if (item?.transaction_status === 'SUCCESS') status = 'paid';
  else if (
    ['FAILED', 'BLOCKED', 'DENIED', 'CANCELED', 'RETURNED', 'REFUNDED', 'REVERSED'].includes(item?.transaction_status) ||
    (!item && details.batch_header?.batch_status === 'DENIED')
  ) status = 'failed';

  await pool.query(
    `UPDATE cahs_withdrawals
     SET status = $1,
         paypal_item_id = COALESCE($2, paypal_item_id),
         paypal_item_status = $3,
         paid_at = CASE WHEN $1 = 'paid' THEN COALESCE(paid_at, NOW()) ELSE paid_at END,
         payment_error = CASE WHEN $1 = 'failed' THEN $3 ELSE NULL END
     WHERE id = $4`,
    [status, item?.payout_item_id || null, itemStatus, withdrawal.id]
  );

  return { status, paypalStatus: itemStatus, batchId: withdrawal.paypal_batch_id };
}

app.post('/api/withdrawals', requireAuth, async (req, res) => {
  if (!['player', 'owner'].includes(req.user.role))
    return res.status(403).json({ error: 'Apenas jogadores podem levantar.' });

  const amount = Number(req.body.amount);
  const currency = String(req.body.currency || '').toUpperCase();
  const paymentMethod = String(req.body.paymentMethod || 'manual').toLowerCase();
  const destination = String(req.body.destination || '').trim();
  const paypalEmail = paymentMethod === 'paypal' ? destination.toLowerCase() : null;

  if (!['manual', 'paypal', 'usdttrc20'].includes(paymentMethod))
    return res.status(400).json({ error: 'Método de pagamento inválido.' });
  if (paymentMethod === 'usdttrc20' &&
      (currency !== 'USD' || !/^T[1-9A-HJ-NP-Za-km-z]{33}$/.test(destination)))
    return res.status(400).json({ error: 'Informe uma carteira USDT válida da rede TRON (TRC20) e selecione USD.' });
  if (paymentMethod === 'paypal' && (currency !== 'USD' ||
      !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(paypalEmail || '') || paypalEmail.length > 254))
    return res.status(400).json({ error: 'Para PayPal, selecione USD e informe um e-mail válido.' });

  if (!Number.isFinite(amount) || amount < 10 || amount > 10000000)
    return res.status(400).json({ error: 'Valor de levantamento inválido.' });
  if (!['AOA', 'EUR', 'USD'].includes(currency))
    return res.status(400).json({ error: 'Moeda inválida.' });
  if (!destination || destination.length > 300)
    return res.status(400).json({ error: 'Destino de pagamento inválido.' });

  const client = await pool.connect();
  try {
    await client.query('BEGIN');

    const locked = await client.query(
      'SELECT balance_usd FROM cahs_users WHERE id = $1 FOR UPDATE',
      [req.user.id]
    );
    if (!locked.rows.length) throw new Error('Conta não encontrada.');
    if (Number(locked.rows[0].balance_usd) < amount) {
      await client.query('ROLLBACK');
      return res.status(400).json({ error: 'Saldo insuficiente.' });
    }

    const rates = await getRates(client);
    const converted = currency === 'USD'
      ? amount
      : amount * rates[currency];

    await client.query(
      'UPDATE cahs_users SET balance_usd = balance_usd - $2 WHERE id = $1',
      [req.user.id, amount]
    );

    const feeUsd = paymentMethod === 'usdttrc20'
      ? Math.round(amount * 50) / 100
      : 0;
    const payoutAmountUsd = Math.round((amount - feeUsd) * 100) / 100;

    const inserted = await client.query(`
      INSERT INTO cahs_withdrawals
        (user_id, amount_usd, currency, destination, converted_amount,
         payment_method, paypal_email, fee_usd, payout_amount_usd)
      VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)
      RETURNING id, amount_usd, currency, destination, status,
                converted_amount, payment_method, paypal_email,
                fee_usd, payout_amount_usd, created_at
    `, [req.user.id, amount, currency, destination, converted,
        paymentMethod, paypalEmail, feeUsd, payoutAmountUsd]);

    await client.query(
      `INSERT INTO cahs_audit_logs (actor_id, action, details)
       VALUES ($1, 'withdrawal_requested', $2::jsonb)`,
      [req.user.id, JSON.stringify({ withdrawalId: inserted.rows[0].id, amount, currency })]
    );

    await client.query('COMMIT');
    res.status(201).json({ ok: true, withdrawal: inserted.rows[0] });
  } catch (error) {
    await client.query('ROLLBACK');
    console.error('Withdrawal:', error);
    res.status(500).json({ error: 'Não foi possível criar o levantamento.' });
  } finally {
    client.release();
  }
});

app.get('/api/owner/paypal-oauth-check', requireAuth, requireOwner, async (req, res) => {
  try {
    await paypalAccessToken();
    res.json({ ok: true, message: 'Autenticação OAuth PayPal concluída. Consulta os logs do Render.' });
  } catch (error) {
    console.error('PayPal OAuth check:', error.message);
    res.status(502).json({ ok: false, error: 'Falha na autenticação OAuth PayPal.' });
  }
});

app.get('/api/owner/apirone-account-check', requireAuth, requireOwner, async (req, res) => {
  try {
    const account = process.env.APIRONE_ACCOUNT_ID;
    if (!account) {
      return res.status(500).json({ ok: false, error: 'Conta Apirone não configurada.' });
    }

    const token = await apironeAccessToken();
    const url = new URL(
      `https://apirone.com/api/v2/accounts/${encodeURIComponent(account)}`
    );
    url.searchParams.set('currency', 'usdt@trx');

    const response = await fetch(url, {
      headers: { Authorization: `Bearer ${token}` },
      signal: AbortSignal.timeout(20000)
    });

    const data = await response.json().catch(() => ({}));

    if (!response.ok) {
      console.error('Apirone account check:', response.status, data);
      return res.status(502).json({
        ok: false,
        error: data.message || `Apirone respondeu HTTP ${response.status}.`
      });
    }

    const info = Array.isArray(data.info)
      ? data.info.find(item => item.currency === 'usdt@trx')
      : null;

    return res.json({
      ok: true,
      currencyFound: Boolean(info),
      currency: info?.currency || null,
      units: info?.units || null,
      fee: info?.fee || null,
      processingFeePolicy: info?.['processing-fee-policy'] || null,
      destinationsConfigured: Array.isArray(info?.destinations)
        && info.destinations.length > 0,
      destinationRulesConfigured: Array.isArray(info?.destination_rules)
        && info.destination_rules.length > 0
    });
  } catch (error) {
    console.error('Apirone account check:', error.message);
    return res.status(502).json({
      ok: false,
      error: 'Falha ao consultar a configuração da conta Apirone.'
    });
  }
});

app.get('/api/owner/dashboard', requireAuth, requireOwner, async (req, res) => {
  try {
    const [overview, users, withdrawals, ranking, self, rates] = await Promise.all([
      pool.query(`
        SELECT
          (SELECT COUNT(*) FROM cahs_users WHERE role = 'player') AS players,
          (SELECT COALESCE(SUM(balance_usd), 0) FROM cahs_users WHERE role = 'player') AS total_balance,
          (SELECT COUNT(*) FROM cahs_withdrawals WHERE status = 'pending') AS pending_withdrawals
      `),
      pool.query(`
        SELECT id, username, contact, role, balance_usd, xp, level,
               invite_code, invites_count, created_at
        FROM cahs_users WHERE role = 'player'
        ORDER BY created_at DESC LIMIT 500
      `),
      pool.query(`
        SELECT w.id, w.user_id, u.username, w.amount_usd,
               w.currency, w.destination, w.status,
               w.converted_amount, w.payment_method, w.paypal_email,
               w.paypal_item_status, w.paypal_batch_id,
               w.fee_usd, w.payout_amount_usd, w.usdt_txid, w.apirone_payment_id, w.created_at
        FROM cahs_withdrawals w
        JOIN cahs_users u ON u.id = w.user_id
        ORDER BY w.created_at DESC LIMIT 500
      `),
      pool.query(`
        SELECT username, balance_usd, level
        FROM cahs_users WHERE role IN ('player', 'owner')
        ORDER BY balance_usd DESC LIMIT 20
      `),
      pool.query(`
        SELECT id, username, balance_usd, xp, level, invite_code, invites_count
        FROM cahs_users WHERE id = $1
      `, [req.user.id]),
      getRates()
    ]);

    res.json({
      ok: true,
      overview: overview.rows[0],
      users: users.rows,
      withdrawals: withdrawals.rows,
      ranking: ranking.rows,
      self: self.rows[0],
      rates
    });
  } catch (error) {
    console.error('Owner dashboard:', error);
    res.status(500).json({ error: 'Erro ao carregar painel do proprietário.' });
  }
});



async function apironeAccessToken() {
  const account = process.env.APIRONE_ACCOUNT_ID;
  const transferKey = process.env.APIRONE_TRANSFER_KEY;

  if (!account || !transferKey) {
    throw new Error('Credenciais da Apirone não configuradas.');
  }

  const response = await fetch('https://apirone.com/api/v2/auth/login', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ login: account, password: transferKey }),
    signal: AbortSignal.timeout(20000)
  });

  const data = await response.json().catch(() => ({}));

  if (!response.ok || !data['access-token']) {
    throw new Error(data.message || 'Falha na autenticação Apirone.');
  }

  return data['access-token'];
}

async function apironeTransfer(withdrawal) {
  const account = process.env.APIRONE_ACCOUNT_ID;
  const transferKey = process.env.APIRONE_TRANSFER_KEY;

  if (!account || !transferKey) {
    throw new Error('Credenciais da Apirone não configuradas.');
  }

  const address = String(withdrawal.destination || '').trim();
  const amount = Number(withdrawal.payout_amount_usd);

  if (!/^T[1-9A-HJ-NP-Za-km-z]{33}$/.test(address)) {
    throw new Error('Endereço TRC20 inválido.');
  }

  if (!Number.isFinite(amount) || amount <= 0) {
    throw new Error('Montante USDT inválido.');
  }

  const token = await apironeAccessToken();
  const amountText = amount.toFixed(6);
  const base = `https://apirone.com/api/v2/accounts/${encodeURIComponent(account)}/transfer`;

  const params = new URLSearchParams({
    currency: 'usdt@trx',
    destinations: `${address}:${amountText}`,
    fee: 'normal',
    'subtract-fee-from-amount': 'false'
  });

  const estimateResponse = await fetch(`${base}?${params}`, {
    method: 'GET',
    headers: { Authorization: `Bearer ${token}` },
    signal: AbortSignal.timeout(20000)
  });

  const estimate = await estimateResponse.json().catch(() => ({}));

  if (!estimateResponse.ok) {
    console.error('Apirone estimate diagnostic:', {
      httpStatus: estimateResponse.status,
      response: estimate
    });
    const error = new Error(
      estimate.message || `Falha na estimativa Apirone (HTTP ${estimateResponse.status}).`
    );
    error.beforeTransfer = true;
    throw error;
  }

  const balanceUrl = new URL(
    `https://apirone.com/api/v2/accounts/${encodeURIComponent(account)}/balance`
  );
  balanceUrl.searchParams.set('currency', 'usdt@trx');

  const balanceResponse = await fetch(balanceUrl, {
    headers: { Authorization: `Bearer ${token}` },
    signal: AbortSignal.timeout(20000)
  });

  const balanceData = await balanceResponse.json().catch(() => ({}));
  const balanceItem = Array.isArray(balanceData.balance)
    ? balanceData.balance.find(item => item.currency === 'usdt@trx')
    : null;

  const available = Number(balanceItem?.available);
  const required = Number(estimate.total);

  if (
    !balanceResponse.ok ||
    !Number.isFinite(available) ||
    !Number.isFinite(required)
  ) {
    const error = new Error('Não foi possível verificar o saldo USDT da Apirone.');
    error.beforeTransfer = true;
    throw error;
  }

  if (available < required) {
    const error = new Error('Saldo USDT insuficiente na Apirone para pagar o levantamento e as taxas.');
    error.beforeTransfer = true;
    throw error;
  }

  const response = await fetch(base, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({
      'transfer-key': transferKey,
      currency: 'usdt@trx',
      destinations: [{ address, amount: amountText }],
      fee: 'normal',
      'subtract-fee-from-amount': false
    }),
    signal: AbortSignal.timeout(30000)
  });

  const data = await response.json().catch(() => ({}));

  if (!response.ok) {
    const error = new Error(
      data.message || `Apirone respondeu HTTP ${response.status}.`
    );
    throw error;
  }

  if (!data.id) {
    throw new Error('Apirone não devolveu o identificador do pagamento.');
  }

  const tx = Array.isArray(data.txs) ? data.txs[0] : null;
  const txid = typeof tx === 'string' ? tx : (tx?.txid || tx?.hash || null);

  return {
    paymentId: String(data.id),
    txid,
    response: data,
    estimate
  };
}


app.post('/api/owner/withdrawals/:id/approve', requireAuth, requireOwner, async (req, res) => {
  const client = await pool.connect();
  let withdrawal;
  let sendUsdt = false;

  try {
    await client.query('BEGIN');

    const found = await client.query(
      'SELECT * FROM cahs_withdrawals WHERE id = $1 FOR UPDATE',
      [req.params.id]
    );

    if (!found.rows.length) {
      await client.query('ROLLBACK');
      return res.status(404).json({ error: 'Levantamento não encontrado.' });
    }

    withdrawal = found.rows[0];

    if (withdrawal.status === 'paid') {
      await client.query('ROLLBACK');
      return res.json({ ok: true, status: 'paid', message: 'Este levantamento já foi pago.' });
    }

    if (withdrawal.payment_method === 'usdttrc20') {
      if (withdrawal.status === 'processing' && withdrawal.apirone_payment_id) {
        await client.query('ROLLBACK');
        return res.status(202).json({
          ok: true,
          status: 'processing',
          paymentId: withdrawal.apirone_payment_id,
          txid: withdrawal.usdt_txid,
          message: 'A transferência já foi submetida à Apirone. Não será repetida.'
        });
      }

      if (withdrawal.status !== 'pending') {
        await client.query('ROLLBACK');
        return res.status(409).json({
          error: 'Este pedido não está pendente. Verifica o estado antes de qualquer nova tentativa.',
          status: withdrawal.status
        });
      }

      const updated = await client.query(`
        UPDATE cahs_withdrawals
        SET status = 'processing', payment_error = NULL
        WHERE id = $1
        RETURNING *
      `, [withdrawal.id]);

      withdrawal = updated.rows[0];
      sendUsdt = true;

      await client.query(
        `INSERT INTO cahs_audit_logs (actor_id, action, details)
         VALUES ($1, 'apirone_payout_prepared', $2::jsonb)`,
        [req.user.id, JSON.stringify({ withdrawalId: withdrawal.id })]
      );

      await client.query('COMMIT');
    } else if (withdrawal.payment_method !== 'paypal') {
      if (withdrawal.status !== 'pending') {
        await client.query('ROLLBACK');
        return res.status(409).json({ error: 'Este pedido já foi processado.' });
      }

      await client.query(
        "UPDATE cahs_withdrawals SET status = 'approved' WHERE id = $1",
        [withdrawal.id]
      );

      await client.query(
        `INSERT INTO cahs_audit_logs (actor_id, action, details)
         VALUES ($1, 'withdrawal_approved', $2::jsonb)`,
        [req.user.id, JSON.stringify({ withdrawalId: withdrawal.id, manualPayment: true })]
      );

      await client.query('COMMIT');
      return res.json({
        ok: true,
        status: 'approved',
        message: 'Pedido aprovado. O pagamento continua manual.'
      });
    } else {
      if (!['pending', 'processing'].includes(withdrawal.status)) {
        await client.query('ROLLBACK');
        return res.status(409).json({ error: 'Este pedido não pode ser enviado neste estado.' });
      }

      if (!withdrawal.paypal_email) {
        await client.query('ROLLBACK');
        return res.status(400).json({ error: 'Este pedido não tem e-mail PayPal.' });
      }

      if (withdrawal.status === 'pending') {
        const senderBatchId = `CAHS-${withdrawal.id}-${randomBytes(10).toString('hex')}`;
        const requestId = `CAHS-${withdrawal.id}-${randomBytes(10).toString('hex')}`;

        const updated = await client.query(
          `UPDATE cahs_withdrawals
           SET status = 'processing',
               paypal_sender_batch_id = $1,
               paypal_request_id = $2
           WHERE id = $3
           RETURNING *`,
          [senderBatchId, requestId, withdrawal.id]
        );

        withdrawal = updated.rows[0];
      }

      await client.query('COMMIT');
    }
  } catch (error) {
    await client.query('ROLLBACK');
    console.error('Prepare payout:', error);
    return res.status(500).json({ error: 'Não foi possível preparar o pagamento.' });
  } finally {
    client.release();
  }

  if (sendUsdt) {
    try {
      const result = await apironeTransfer(withdrawal);

      const status = 'processing';

      await pool.query(`
        UPDATE cahs_withdrawals
        SET apirone_payment_id = $1,
            usdt_txid = COALESCE($2, usdt_txid),
            status = $3,
            paid_at = CASE WHEN $3 = 'paid' THEN NOW() ELSE paid_at END,
            payment_error = NULL
        WHERE id = $4
      `, [result.paymentId, result.txid, status, withdrawal.id]);

      await pool.query(
        `INSERT INTO cahs_audit_logs (actor_id, action, details)
         VALUES ($1, 'apirone_payout_submitted', $2::jsonb)`,
        [req.user.id, JSON.stringify({
          withdrawalId: withdrawal.id,
          paymentId: result.paymentId,
          txid: result.txid
        })]
      );

      return res.status(status === 'paid' ? 200 : 202).json({
        ok: true,
        status,
        paymentId: result.paymentId,
        txid: result.txid,
        message: 'Transferência submetida à Apirone. Aguarda a confirmação da rede.'
      });
    } catch (error) {
      console.error('Apirone payout:', error);

      if (error.beforeTransfer) {
        await pool.query(`
          UPDATE cahs_withdrawals
          SET status = 'pending', payment_error = $1
          WHERE id = $2 AND status = 'processing'
            AND apirone_payment_id IS NULL
        `, [error.message, withdrawal.id]);

        return res.status(502).json({
          ok: false,
          status: 'pending',
          error: error.message,
          message: 'A estimativa falhou antes do envio. O pedido voltou a pendente.'
        });
      }

      await pool.query(
        'UPDATE cahs_withdrawals SET payment_error = $1 WHERE id = $2',
        [error.message, withdrawal.id]
      );

      return res.status(202).json({
        ok: true,
        status: 'processing',
        message: 'Não foi possível confirmar a resposta da Apirone. O pedido permanece em processamento. Não voltes a aprovar nem repitas o envio.'
      });
    }
  }

  try {
    const result = await updatePaypalWithdrawal(withdrawal);

    await pool.query(
      `INSERT INTO cahs_audit_logs (actor_id, action, details)
       VALUES ($1, 'paypal_payout_checked', $2::jsonb)`,
      [req.user.id, JSON.stringify({
        withdrawalId: withdrawal.id,
        status: result.status,
        paypalStatus: result.paypalStatus
      })]
    );

    return res.status(result.status === 'paid' ? 200 : 202).json({
      ok: true,
      status: result.status,
      paypalStatus: result.paypalStatus,
      message: result.status === 'paid'
        ? 'PayPal confirmou o pagamento.'
        : result.status === 'failed'
          ? 'PayPal indicou falha. O saldo permanece reservado; verifica antes de qualquer reembolso.'
          : 'Transferência enviada ou em processamento. Verifica novamente o estado.'
    });
  } catch (error) {
    console.error('PayPal payout:', error);
    return res.status(202).json({
      ok: true,
      status: 'processing',
      message: 'Não foi possível confirmar a resposta do PayPal. O pedido permanece em processamento; não repitas com um novo identificador.'
    });
  }
});



app.post('/api/owner/withdrawals/:id/check-apirone', requireAuth, requireOwner, async (req, res) => {
  try {
    const found = await pool.query(
      `SELECT id, status, payment_method, apirone_payment_id,
              usdt_txid, destination, payout_amount_usd
       FROM cahs_withdrawals WHERE id = $1`,
      [req.params.id]
    );

    if (!found.rows.length) {
      return res.status(404).json({ error: 'Levantamento não encontrado.' });
    }

    const w = found.rows[0];

    if (w.payment_method !== 'usdttrc20' || !w.apirone_payment_id) {
      return res.status(409).json({ error: 'Este levantamento não tem pagamento Apirone associado.' });
    }

    if (w.status === 'paid') {
      return res.json({ ok: true, status: 'paid', txid: w.usdt_txid });
    }

    if (w.status !== 'processing') {
      return res.status(409).json({
        error: 'Este levantamento ainda não está em processamento na Apirone.'
      });
    }

    const account = process.env.APIRONE_ACCOUNT_ID;
    const token = await apironeAccessToken();

    const url = new URL(
      `https://apirone.com/api/v2/accounts/${encodeURIComponent(account)}/history`
    );
    url.searchParams.set('currency', 'usdt@trx');
    url.searchParams.set('limit', '100');
    url.searchParams.set('offset', '0');

    const response = await fetch(url, {
      headers: { Authorization: `Bearer ${token}` },
      signal: AbortSignal.timeout(20000)
    });

    const data = await response.json().catch(() => ({}));

    if (!response.ok) {
      return res.status(502).json({
        error: data.message || 'Não foi possível consultar o histórico Apirone.'
      });
    }

    const item = (data.items || []).find(
      entry => String(entry.id) === String(w.apirone_payment_id)
    );

    if (!item) {
      return res.status(202).json({
        ok: true,
        status: 'processing',
        message: 'Pagamento ainda não encontrado no histórico Apirone.'
      });
    }

    if (item.type !== 'payment') {
      return res.status(409).json({
        ok: false,
        status: 'processing',
        message: 'O registo encontrado não é um pagamento de saída.'
      });
    }

    const detailUrl = new URL(
      `https://apirone.com/api/v2/accounts/${encodeURIComponent(account)}/history/${encodeURIComponent(w.apirone_payment_id)}`
    );

    const detailResponse = await fetch(detailUrl, {
      headers: { Authorization: `Bearer ${token}` },
      signal: AbortSignal.timeout(20000)
    });

    const detail = await detailResponse.json().catch(() => ({}));

    if (!detailResponse.ok) {
      return res.status(502).json({
        error: detail.message || 'Não foi possível validar os detalhes do pagamento Apirone.'
      });
    }

    const destinations = Array.isArray(detail.destinations)
      ? detail.destinations
      : [];
    const destination = destinations.length === 1 ? destinations[0] : null;

    if (
      detail.type !== 'payment' ||
      detail.currency !== 'usdt@trx' ||
      !destination ||
      destination.address !== w.destination ||
      !Number.isFinite(Number(destination.amount)) ||
      Number(destination.amount) <= 0 ||
      !Number.isFinite(Number(w.payout_amount_usd)) ||
      Math.abs(
        Number(destination.amount) - Number(w.payout_amount_usd)
      ) > 0.0000005
    ) {
      return res.status(409).json({
        ok: false,
        status: 'processing',
        message: 'Os detalhes do pagamento não correspondem à carteira ou ao montante válido deste levantamento.'
      });
    }

    const firstTx = Array.isArray(detail.txs) ? detail.txs[0] : null;
    const txid = typeof firstTx === 'string'
      ? firstTx
      : (firstTx?.txid || firstTx?.hash || w.usdt_txid);

    if (item.is_confirmed !== true) {
      if (txid && txid !== w.usdt_txid) {
        await pool.query(
          `UPDATE cahs_withdrawals
           SET usdt_txid = $1
           WHERE id = $2 AND status = 'processing'`,
          [txid, w.id]
        );
      }

      return res.status(202).json({
        ok: true,
        status: 'processing',
        txid,
        message: 'A transação ainda aguarda confirmação da rede.'
      });
    }

    const updated = await pool.query(`
      UPDATE cahs_withdrawals
      SET status = 'paid',
          usdt_txid = COALESCE($1, usdt_txid),
          paid_at = NOW(),
          payment_error = NULL
      WHERE id = $2 AND status = 'processing'
      RETURNING id
    `, [txid, w.id]);

    if (!updated.rowCount) {
      return res.status(409).json({
        error: 'O estado do levantamento mudou. Atualiza o painel e verifica novamente.'
      });
    }

    await pool.query(
      `INSERT INTO cahs_audit_logs (actor_id, action, details)
       VALUES ($1, 'apirone_payout_confirmed', $2::jsonb)`,
      [req.user.id, JSON.stringify({
        withdrawalId: w.id,
        paymentId: w.apirone_payment_id,
        txid
      })]
    );

    return res.json({
      ok: true,
      status: 'paid',
      txid,
      message: 'Apirone confirmou a transferência na rede.'
    });
  } catch (error) {
    console.error('Apirone confirmation:', error);
    return res.status(502).json({
      error: 'Falha ao verificar a confirmação Apirone.'
    });
  }
});

app.post('/api/owner/withdrawals/:id/mark-usdt-paid', requireAuth, requireOwner, async (req, res) => {
  const txid = String(req.body.txid || '').trim();
  if (!/^[a-fA-F0-9]{64}$/.test(txid)) {
    return res.status(400).json({ error: 'TXID inválido. Informe o identificador de 64 caracteres da rede TRON.' });
  }

  const client = await pool.connect();
  try {
    await client.query('BEGIN');
    const found = await client.query(
      'SELECT id, status, payment_method, apirone_payment_id FROM cahs_withdrawals WHERE id = $1 FOR UPDATE',
      [req.params.id]
    );

    if (!found.rows.length) {
      await client.query('ROLLBACK');
      return res.status(404).json({ error: 'Levantamento não encontrado.' });
    }

    const w = found.rows[0];
    if (w.payment_method !== 'usdttrc20' || w.status !== 'approved' || w.apirone_payment_id) {
      await client.query('ROLLBACK');
      return res.status(409).json({ error: 'Só é possível marcar como pago um pedido USDT aprovado.' });
    }

    await client.query(
      "UPDATE cahs_withdrawals SET status = 'paid', usdt_txid = $1, paid_at = NOW() WHERE id = $2",
      [txid, w.id]
    );
    await client.query(
      `INSERT INTO cahs_audit_logs (actor_id, action, details)
       VALUES ($1, 'usdt_withdrawal_paid', $2::jsonb)`,
      [req.user.id, JSON.stringify({ withdrawalId: w.id, txid })]
    );

    await client.query('COMMIT');
    return res.json({ ok: true, status: 'paid', message: 'Pagamento USDT registado com TXID.' });
  } catch (error) {
    await client.query('ROLLBACK');
    console.error('Mark USDT paid:', error);
    return res.status(500).json({ error: 'Não foi possível registar o pagamento USDT.' });
  } finally {
    client.release();
  }
});

app.post('/api/owner/withdrawals/:id/reject', requireAuth, requireOwner, async (req, res) => {
  const client = await pool.connect();
  try {
    await client.query('BEGIN');
    const found = await client.query(
      'SELECT id, user_id, amount_usd, status FROM cahs_withdrawals WHERE id = $1 FOR UPDATE',
      [req.params.id]
    );
    if (!found.rows.length) {
      await client.query('ROLLBACK');
      return res.status(404).json({ error: 'Levantamento não encontrado.' });
    }
    const w = found.rows[0];
    if (w.status !== 'pending') {
      await client.query('ROLLBACK');
      return res.status(409).json({ error: 'Este pedido já foi processado.' });
    }

    await client.query(
      "UPDATE cahs_withdrawals SET status = 'rejected' WHERE id = $1",
      [w.id]
    );
    await client.query(
      'UPDATE cahs_users SET balance_usd = balance_usd + $2 WHERE id = $1',
      [w.user_id, w.amount_usd]
    );
    await client.query(
      `INSERT INTO cahs_audit_logs (actor_id, action, details)
       VALUES ($1, 'withdrawal_rejected_refunded', $2::jsonb)`,
      [req.user.id, JSON.stringify({ withdrawalId: w.id, userId: w.user_id })]
    );
    await client.query('COMMIT');
    res.json({ ok: true, message: 'Pedido rejeitado e saldo devolvido.' });
  } catch (error) {
    await client.query('ROLLBACK');
    console.error('Reject withdrawal:', error);
    res.status(500).json({ error: 'Erro ao rejeitar pedido.' });
  } finally {
    client.release();
  }
});

app.post('/api/owner/users/:id/password', requireAuth, requireOwner, async (req, res) => {
  const password = String(req.body.password || '');
  if (password.length < 8 || password.length > 100)
    return res.status(400).json({ error: 'A nova senha deve ter entre 8 e 100 caracteres.' });

  try {
    const hash = await bcrypt.hash(password, 12);
    const result = await pool.query(
      "UPDATE cahs_users SET password_hash = $1 WHERE id = $2 AND role = 'player' RETURNING id",
      [hash, req.params.id]
    );
    if (!result.rows.length)
      return res.status(404).json({ error: 'Jogador não encontrado.' });

    await pool.query(
      `INSERT INTO cahs_audit_logs (actor_id, action, details)
       VALUES ($1, 'player_password_changed', $2::jsonb)`,
      [req.user.id, JSON.stringify({ playerId: req.params.id })]
    );
    res.json({ ok: true, message: 'Senha atualizada com segurança.' });
  } catch (error) {
    console.error('Password reset:', error);
    res.status(500).json({ error: 'Não foi possível atualizar a senha.' });
  }
});

app.post('/api/owner/rates', requireAuth, requireOwner, async (req, res) => {
  const aoa = Number(req.body.aoa);
  const eur = Number(req.body.eur);
  if (!Number.isFinite(aoa) || !Number.isFinite(eur) ||
      aoa <= 0 || eur <= 0 || aoa > 100000000 || eur > 100000) {
    return res.status(400).json({ error: 'Taxas inválidas.' });
  }

  const client = await pool.connect();
  try {
    await client.query('BEGIN');
    await client.query(`
      INSERT INTO cahs_settings (setting_key, setting_value)
      VALUES ('rate_aoa', $1), ('rate_eur', $2)
      ON CONFLICT (setting_key)
      DO UPDATE SET setting_value = EXCLUDED.setting_value
    `, [aoa, eur]);
    await client.query(
      `INSERT INTO cahs_audit_logs (actor_id, action, details)
       VALUES ($1, 'exchange_rates_updated', $2::jsonb)`,
      [req.user.id, JSON.stringify({ aoa, eur })]
    );
    await client.query('COMMIT');
    res.json({ ok: true, rates: { AOA: aoa, EUR: eur } });
  } catch (error) {
    await client.query('ROLLBACK');
    console.error('Rates:', error);
    res.status(500).json({ error: 'Não foi possível guardar as taxas.' });
  } finally {
    client.release();
  }
});



app.get('/api/owner/apirone-estimate-check/:id', requireAuth, requireOwner, async (req, res) => {
  try {
    const found = await pool.query(
      `SELECT id, status, payment_method, destination, payout_amount_usd
       FROM cahs_withdrawals WHERE id = $1`,
      [req.params.id]
    );

    if (!found.rows.length) {
      return res.status(404).json({ ok: false, error: 'Levantamento não encontrado.' });
    }

    const w = found.rows[0];

    if (w.status !== 'pending' || w.payment_method !== 'usdttrc20') {
      return res.status(409).json({
        ok: false,
        error: 'O teste só aceita levantamentos USDT pendentes.'
      });
    }

    const account = process.env.APIRONE_ACCOUNT_ID;
    if (!account) {
      return res.status(500).json({ ok: false, error: 'Conta Apirone não configurada.' });
    }

    const address = String(w.destination || '').trim();
    const amount = Number(w.payout_amount_usd);

    if (!/^T[1-9A-HJ-NP-Za-km-z]{33}$/.test(address) ||
        !Number.isFinite(amount) || amount <= 0) {
      return res.status(400).json({ ok: false, error: 'Carteira ou montante inválido.' });
    }

    const token = await apironeAccessToken();
    const url = new URL(
      `https://apirone.com/api/v2/accounts/${encodeURIComponent(account)}/transfer`
    );

    url.search = new URLSearchParams({
      currency: 'usdt@trx',
      destinations: `${address}:${amount.toFixed(6)}`,
      fee: 'normal',
      'subtract-fee-from-amount': 'false'
    }).toString();

    const response = await fetch(url, {
      method: 'GET',
      headers: { Authorization: `Bearer ${token}` },
      signal: AbortSignal.timeout(20000)
    });

    const data = await response.json().catch(() => ({}));

    console.log('Apirone estimate-only test:', {
      withdrawalId: w.id,
      httpStatus: response.status,
      response: data
    });

    return res.status(response.ok ? 200 : 502).json({
      ok: response.ok,
      httpStatus: response.status,
      result: data
    });
  } catch (error) {
    console.error('Apirone estimate-only test:', error.message);
    return res.status(502).json({
      ok: false,
      error: error.message || 'Falha no teste de estimativa.'
    });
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
