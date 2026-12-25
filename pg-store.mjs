import { readFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';

const __dirname = dirname(fileURLToPath(import.meta.url));

function httpError(statusCode, message) {
  const error = new Error(message);
  error.statusCode = statusCode;
  return error;
}

function toNumberOrNull(value) {
  if (value === null || value === undefined) return null;
  const num = Number(value);
  return Number.isFinite(num) ? num : null;
}

function toIsoOrNull(value) {
  if (value === null || value === undefined) return null;
  if (value instanceof Date) return Number.isFinite(value.getTime()) ? value.toISOString() : null;
  const parsed = Date.parse(String(value));
  return Number.isFinite(parsed) ? new Date(parsed).toISOString() : String(value);
}

function parseIsoMs(value) {
  if (!value) return null;
  if (value instanceof Date) return Number.isFinite(value.getTime()) ? value.getTime() : null;
  const ms = Date.parse(String(value));
  return Number.isFinite(ms) ? ms : null;
}

async function resolveUserIdByEmail(runner, email, fallbackId = null) {
  const clean = String(email ?? '').trim().toLowerCase();
  if (clean) {
    const res = await runner.query(
      'SELECT id FROM users WHERE email IS NOT NULL AND LOWER(email) = LOWER($1) LIMIT 1',
      [clean]
    );
    if (res.rowCount > 0) return Number(res.rows[0].id);
  }
  return fallbackId !== null && fallbackId !== undefined ? Number(fallbackId) : null;
}

function sanitizeUser(row) {
  if (!row) return null;
  return {
    id: Number(row.id),
    username: row.username,
    fullName: row.full_name ?? null,
    email: row.email ?? null,
    role: row.role,
    approvalStatus: row.approval_status,
    createdAt: toIsoOrNull(row.created_at),
    updatedAt: toIsoOrNull(row.updated_at),
  };
}

function formatDateOnly(value) {
  if (value instanceof Date) {
    if (!Number.isFinite(value.getTime())) return '';
    // Use local calendar getters so positive-offset hosts (e.g. IST) never shift DATE backward via UTC.
    const y = value.getFullYear();
    const m = String(value.getMonth() + 1).padStart(2, '0');
    const d = String(value.getDate()).padStart(2, '0');
    return `${y}-${m}-${d}`;
  }
  return String(value ?? '').slice(0, 10);
}

function mapOrderRow(row) {
  return {
    id: Number(row.id),
    order_number: row.order_number,
    created_at: row.created_at instanceof Date ? row.created_at.toISOString() : String(row.created_at),
    order_date: formatDateOnly(row.order_date),
    area_id: Number(row.area_id),
    area_name: row.area_name,
    shop_id: Number(row.shop_id),
    shop_name: row.shop_name,
    item_count: Number(row.item_count ?? 0),
    total_quantity: Number(row.total_quantity ?? 0),
    total_free_quantity: Number(row.total_free_quantity ?? 0),
    total_amount: toNumberOrNull(row.total_amount),
    remarks: row.remarks ?? null,
    created_by_user_id: toNumberOrNull(row.created_by_user_id),
    created_by_name: row.created_by_name ?? null,
    created_by_email: row.created_by_email ?? null,
    updated_by_user_id: toNumberOrNull(row.updated_by_user_id),
    updated_by_name: row.updated_by_name ?? null,
    updated_by_email: row.updated_by_email ?? null,
    updated_at: toIsoOrNull(row.updated_at),
  };
}

async function withTx(pool, fn) {
  const client = await pool.connect();
  try {
    await client.query('BEGIN');
    const result = await fn(client);
    await client.query('COMMIT');
    return result;
  } catch (error) {
    await client.query('ROLLBACK').catch(() => undefined);
    throw error;
  } finally {
    client.release();
  }
}

export async function initializePostgresSchema(pool) {
  const schemaSql = readFileSync(join(__dirname, 'schema.sql'), 'utf8');
  await pool.query(schemaSql);
}

export function createPostgresStore(pool) {
  return {
    engine: 'postgres',

    async close() {
      if (pool && typeof pool.end === 'function') {
        await pool.end();
      }
    },

    async ping() {
      await pool.query('SELECT 1');
      return true;
    },

    async findUserByIdentifierAndRole(identifier, role) {
      const clean = identifier.trim();
      const res = await pool.query(
        `SELECT * FROM users
         WHERE (LOWER(username) = LOWER($1) OR (email IS NOT NULL AND LOWER(email) = LOWER($1)))
           AND role = $2
         LIMIT 1`,
        [clean, role]
      );
      return res.rows[0] ?? null;
    },

    async findUserByEmail(email) {
      const clean = String(email ?? '').trim().toLowerCase();
      if (!clean) return null;
      const res = await pool.query(
        'SELECT * FROM users WHERE email IS NOT NULL AND LOWER(email) = LOWER($1) LIMIT 1',
        [clean]
      );
      return res.rows[0] ?? null;
    },

    async hasApprovedAdmin() {
      const res = await pool.query(
        "SELECT id FROM users WHERE role = 'admin' AND approval_status = 'approved' LIMIT 1"
      );
      return res.rowCount > 0;
    },

    async registerAccountAtomic({
      username,
      fullName,
      email,
      role,
      passwordSalt,
      passwordHash,
      passwordScheme,
    }) {
      const normalizedRole = role === 'admin' ? 'admin' : 'salesman';
      return withTx(pool, async (client) => {
        // Serialize first-Admin bootstrap across concurrent requests so only ONE first Admin is auto-approved.
        await client.query('SELECT pg_advisory_xact_lock(73491201)');

        const dupEmail = await client.query(
          'SELECT id FROM users WHERE email IS NOT NULL AND LOWER(email) = LOWER($1) LIMIT 1',
          [email]
        );
        if (dupEmail.rowCount > 0) {
          throw httpError(409, 'An account with this email already exists. Try signing in or using Forgot Password.');
        }

        let approvalStatus = 'pending';
        if (normalizedRole === 'admin') {
          const existingAdmin = await client.query(
            "SELECT id FROM users WHERE role = 'admin' AND approval_status = 'approved' LIMIT 1"
          );
          if (existingAdmin.rowCount === 0) {
            approvalStatus = 'approved';
          }
        }

        let assignedUsername = String(username ?? email).trim();
        const dupUsername = await client.query(
          'SELECT id FROM users WHERE LOWER(username) = LOWER($1) LIMIT 1',
          [assignedUsername]
        );
        if (dupUsername.rowCount > 0) {
          assignedUsername = `${String(email).trim().toLowerCase().split('@')[0]}-${Date.now()}`;
        }

        try {
          const res = await client.query(
            `INSERT INTO users (username, full_name, email, role, approval_status, password_salt, password_hash, password_scheme)
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8)
             RETURNING *`,
            [assignedUsername, fullName ?? null, email, normalizedRole, approvalStatus, passwordSalt, passwordHash, passwordScheme]
          );
          return sanitizeUser(res.rows[0]);
        } catch (error) {
          if (error?.code === '23505') {
            throw httpError(409, 'An account with this email already exists.');
          }
          throw error;
        }
      });
    },

    async listPendingApprovals() {
      const res = await pool.query(
        `SELECT id, username, full_name, email, role, approval_status, created_at, updated_at
         FROM users
         WHERE approval_status = 'pending'
         ORDER BY created_at ASC, id ASC`
      );
      return res.rows.map(sanitizeUser);
    },

    async getLatestOtpForUser(userId) {
      const res = await pool.query(
        `SELECT * FROM password_reset_otps
         WHERE user_id = $1
         ORDER BY created_at DESC, id DESC
         LIMIT 1`,
        [userId]
      );
      return res.rows[0] ?? null;
    },

    async getLatestOpenOtpByEmail(email) {
      const res = await pool.query(
        `SELECT * FROM password_reset_otps
         WHERE LOWER(email) = LOWER($1) AND consumed_at IS NULL
         ORDER BY created_at DESC, id DESC
         LIMIT 1`,
        [email]
      );
      return res.rows[0] ?? null;
    },

    async createPasswordResetOtp({ userId, email, otpSalt, otpHash, expiresAt, maxAttempts = 5 }) {
      return withTx(pool, async (client) => {
        // Invalidate any prior open OTPs for this user so only the newest code is valid.
        await client.query(
          'UPDATE password_reset_otps SET consumed_at = NOW() WHERE user_id = $1 AND consumed_at IS NULL',
          [userId]
        );
        const res = await client.query(
          `INSERT INTO password_reset_otps (user_id, email, otp_salt, otp_hash, expires_at, max_attempts)
           VALUES ($1, $2, $3, $4, $5, $6)
           RETURNING *`,
          [userId, email, otpSalt, otpHash, expiresAt, maxAttempts]
        );
        return res.rows[0];
      });
    },

    async incrementOtpAttempts(otpId) {
      const res = await pool.query(
        'UPDATE password_reset_otps SET attempts = attempts + 1 WHERE id = $1 RETURNING attempts, max_attempts',
        [otpId]
      );
      return res.rows[0] ?? null;
    },

    async consumeOtpAndUpdatePassword(otpId, userId, { passwordSalt, passwordHash, passwordScheme }) {
      return withTx(pool, async (client) => {
        const otpRes = await client.query(
          `SELECT id, user_id, consumed_at, expires_at, attempts, max_attempts
           FROM password_reset_otps
           WHERE id = $1 AND user_id = $2
           FOR UPDATE`,
          [otpId, userId]
        );
        const otp = otpRes.rows[0];
        if (!otp || otp.consumed_at) {
          throw httpError(409, 'This verification code has already been used. Request a new code.');
        }
        if (new Date(otp.expires_at).getTime() <= Date.now()) {
          throw httpError(401, 'This verification code has expired. Request a new code.');
        }
        if (Number(otp.attempts) >= Number(otp.max_attempts)) {
          throw httpError(429, 'Too many incorrect attempts. Request a new code.');
        }

        await client.query(
          'UPDATE password_reset_otps SET consumed_at = NOW() WHERE user_id = $1 AND consumed_at IS NULL',
          [userId]
        );
        const userRes = await client.query(
          `UPDATE users
           SET password_salt = $1, password_hash = $2, password_scheme = $3, updated_at = NOW()
           WHERE id = $4
           RETURNING id`,
          [passwordSalt, passwordHash, passwordScheme, userId]
        );
        if (userRes.rowCount !== 1) {
          throw httpError(404, 'Account not found.');
        }
      });
    },

    async getLatestRegistrationOtpByEmail(email) {
      const res = await pool.query(
        `SELECT * FROM registration_otps
         WHERE LOWER(email) = LOWER($1)
         ORDER BY created_at DESC, id DESC
         LIMIT 1`,
        [String(email ?? '').trim().toLowerCase()]
      );
      return res.rows[0] ?? null;
    },

    async getLatestOpenRegistrationOtpByEmail(email) {
      const res = await pool.query(
        `SELECT * FROM registration_otps
         WHERE LOWER(email) = LOWER($1) AND consumed_at IS NULL
         ORDER BY created_at DESC, id DESC
         LIMIT 1`,
        [String(email ?? '').trim().toLowerCase()]
      );
      return res.rows[0] ?? null;
    },

    async createRegistrationOtp({ email, fullName, role, otpSalt, otpHash, expiresAt, maxAttempts = 5 }) {
      const cleanEmail = String(email).trim().toLowerCase();
      const normalizedRole = role === 'admin' ? 'admin' : 'salesman';
      return withTx(pool, async (client) => {
        await client.query(
          'UPDATE registration_otps SET consumed_at = NOW() WHERE LOWER(email) = LOWER($1) AND consumed_at IS NULL',
          [cleanEmail]
        );
        const res = await client.query(
          `INSERT INTO registration_otps (email, full_name, role, otp_salt, otp_hash, expires_at, max_attempts)
           VALUES ($1, $2, $3, $4, $5, $6, $7)
           RETURNING *`,
          [cleanEmail, fullName ?? null, normalizedRole, otpSalt, otpHash, expiresAt, maxAttempts]
        );
        return res.rows[0];
      });
    },

    async incrementRegistrationOtpAttempts(otpId) {
      const res = await pool.query(
        'UPDATE registration_otps SET attempts = attempts + 1 WHERE id = $1 RETURNING attempts, max_attempts',
        [otpId]
      );
      return res.rows[0] ?? null;
    },

    async consumeRegistrationOtpAndCreateUser({
      otpId,
      email,
      fullName,
      role,
      passwordSalt,
      passwordHash,
      passwordScheme,
    }) {
      const cleanEmail = String(email ?? '').trim().toLowerCase();
      const normalizedRole = role === 'admin' ? 'admin' : 'salesman';
      return withTx(pool, async (client) => {
        await client.query('SELECT pg_advisory_xact_lock(73491201)');
        const otpRes = await client.query(
          `SELECT id, email, role, consumed_at, expires_at, attempts, max_attempts
           FROM registration_otps WHERE id = $1 FOR UPDATE`,
          [otpId]
        );
        const otp = otpRes.rows[0];
        if (!otp || otp.consumed_at || String(otp.email).toLowerCase() !== cleanEmail) {
          throw httpError(409, 'This verification code has already been used. Request a new code.');
        }
        if (new Date(otp.expires_at).getTime() <= Date.now()) {
          throw httpError(401, 'Verification code expired. Please request a new code.');
        }
        if (Number(otp.attempts) >= Number(otp.max_attempts)) {
          throw httpError(429, 'Too many incorrect attempts. Please request a new code.');
        }

        const dupEmail = await client.query(
          'SELECT id FROM users WHERE email IS NOT NULL AND LOWER(email) = LOWER($1) LIMIT 1',
          [cleanEmail]
        );
        if (dupEmail.rowCount > 0) {
          throw httpError(409, 'An account with this email already exists. Please sign in instead.');
        }

        if (normalizedRole === 'admin') {
          const existingAdmin = await client.query(
            "SELECT id FROM users WHERE role = 'admin' AND approval_status = 'approved' LIMIT 1"
          );
          if (existingAdmin.rowCount > 0) {
            throw httpError(409, 'An Admin account already exists. Please sign in using Admin Login.');
          }
        }

        await client.query(
          'UPDATE registration_otps SET consumed_at = NOW() WHERE LOWER(email) = LOWER($1) AND consumed_at IS NULL',
          [cleanEmail]
        );

        let assignedUsername = cleanEmail;
        const dupUsername = await client.query(
          'SELECT id FROM users WHERE LOWER(username) = LOWER($1) LIMIT 1',
          [assignedUsername]
        );
        if (dupUsername.rowCount > 0) {
          assignedUsername = `${cleanEmail.split('@')[0]}-${Date.now()}`;
        }

        const res = await client.query(
          `INSERT INTO users (username, full_name, email, role, approval_status, password_salt, password_hash, password_scheme)
           VALUES ($1, $2, $3, $4, 'approved', $5, $6, $7)
           RETURNING *`,
          [assignedUsername, fullName ?? null, cleanEmail, normalizedRole, passwordSalt, passwordHash, passwordScheme]
        );
        return sanitizeUser(res.rows[0]);
      });
    },

    async getUserById(id) {
      const res = await pool.query('SELECT * FROM users WHERE id = $1 LIMIT 1', [id]);
      return res.rows[0] ?? null;
    },

    async createUser({ username, fullName, email, role, approvalStatus, passwordSalt, passwordHash, passwordScheme }) {
      try {
        const res = await pool.query(
          `INSERT INTO users (username, full_name, email, role, approval_status, password_salt, password_hash, password_scheme)
           VALUES ($1, $2, $3, $4, $5, $6, $7, $8)
           RETURNING *`,
          [username, fullName ?? null, email ?? null, role, approvalStatus, passwordSalt, passwordHash, passwordScheme]
        );
        return sanitizeUser(res.rows[0]);
      } catch (error) {
        if (error?.code === '23505') {
          throw httpError(409, 'An account with that username or email already exists.');
        }
        throw error;
      }
    },

    async updateUserPassword(id, { passwordSalt, passwordHash, passwordScheme }) {
      const res = await pool.query(
        `UPDATE users
         SET password_salt = $1, password_hash = $2, password_scheme = $3, updated_at = NOW()
         WHERE id = $4
         RETURNING id`,
        [passwordSalt, passwordHash, passwordScheme, id]
      );
      if (res.rowCount !== 1) throw httpError(404, 'Account not found.');
    },

    async listUsers() {
      const res = await pool.query(
        `SELECT id, username, full_name, email, role, approval_status, created_at, updated_at
         FROM users
         ORDER BY CASE approval_status WHEN 'pending' THEN 0 WHEN 'approved' THEN 1 ELSE 2 END,
                  CASE role WHEN 'admin' THEN 0 ELSE 1 END,
                  LOWER(username)`
      );
      return res.rows.map(sanitizeUser);
    },

    async setUserApproval(userId, status, actingAdminId) {
      const existing = await pool.query(
        'SELECT id, role, approval_status FROM users WHERE id = $1 LIMIT 1',
        [userId]
      );
      const account = existing.rows[0];
      if (!account) {
        throw httpError(404, 'Account not found.');
      }
      if (actingAdminId && Number(account.id) === Number(actingAdminId) && status !== 'approved') {
        throw httpError(400, 'You cannot remove approval from your own Admin account.');
      }
      // Existing approved Admins cannot be deactivated here; pending Admin requests can be approved/rejected.
      if (account.role === 'admin' && account.approval_status === 'approved' && status !== 'approved') {
        throw httpError(400, 'Approved Admin account status cannot be changed here.');
      }
      const res = await pool.query(
        `UPDATE users
         SET approval_status = $1, updated_at = NOW()
         WHERE id = $2
         RETURNING id, username, full_name, email, role, approval_status, created_at, updated_at`,
        [status, userId]
      );
      return sanitizeUser(res.rows[0]);
    },

    async setSalesmanApproval(userId, status) {
      return this.setUserApproval(userId, status);
    },

    async listAreas() {
      const res = await pool.query('SELECT id, name, updated_at FROM areas ORDER BY LOWER(name)');
      return res.rows.map((r) => ({ id: Number(r.id), name: r.name, updated_at: toIsoOrNull(r.updated_at) }));
    },

    async saveArea(name, id) {
      const cleanName = String(name ?? '').trim();
      if (!cleanName) throw httpError(400, 'Enter an area name.');
      try {
        if (id) {
          const res = await pool.query(
            'UPDATE areas SET name = $1, updated_at = NOW() WHERE id = $2 RETURNING id, name, updated_at',
            [cleanName, id]
          );
          if (res.rowCount !== 1) throw httpError(404, 'Area not found.');
          return { id: Number(res.rows[0].id), name: res.rows[0].name, updated_at: toIsoOrNull(res.rows[0].updated_at) };
        }
        const res = await pool.query(
          'INSERT INTO areas (name) VALUES ($1) RETURNING id, name, updated_at',
          [cleanName]
        );
        return { id: Number(res.rows[0].id), name: res.rows[0].name, updated_at: toIsoOrNull(res.rows[0].updated_at) };
      } catch (error) {
        if (error?.code === '23505') throw httpError(409, 'An area with that name already exists.');
        throw error;
      }
    },

    async listDailyVisits() {
      const res = await pool.query(
        `SELECT dv.visit_date::text AS visit_date, dv.area_id, a.name AS area_name, dv.updated_at
         FROM daily_visits dv
         JOIN areas a ON a.id = dv.area_id
         ORDER BY dv.visit_date DESC`
      );
      return res.rows.map((r) => ({
        visit_date: formatDateOnly(r.visit_date),
        area_id: Number(r.area_id),
        area_name: r.area_name,
        updated_at: toIsoOrNull(r.updated_at),
      }));
    },

    async saveDailyVisit({ visitDate, areaId, areaName, updatedAt = null }) {
      const cleanDate = String(visitDate ?? '').trim().slice(0, 10);
      if (!/^\d{4}-\d{2}-\d{2}$/.test(cleanDate)) {
        throw httpError(400, 'Enter a valid visit date (YYYY-MM-DD).');
      }
      let resolvedAreaId = areaId ? Number(areaId) : null;
      if (!resolvedAreaId && areaName) {
        const areaRes = await pool.query(
          'SELECT id FROM areas WHERE LOWER(name) = LOWER($1) LIMIT 1',
          [String(areaName).trim()]
        );
        if (areaRes.rowCount > 0) resolvedAreaId = Number(areaRes.rows[0].id);
      }
      if (!resolvedAreaId || !Number.isInteger(resolvedAreaId) || resolvedAreaId < 1) {
        throw httpError(400, 'Select a valid area.');
      }
      const areaCheck = await pool.query('SELECT id, name FROM areas WHERE id = $1 LIMIT 1', [resolvedAreaId]);
      if (areaCheck.rowCount === 0) throw httpError(404, 'Area not found.');

      const incomingMs = parseIsoMs(updatedAt);
      const effectiveUpdatedAt = incomingMs !== null ? new Date(incomingMs).toISOString() : new Date().toISOString();
      await pool.query(
        `INSERT INTO daily_visits (visit_date, area_id, updated_at)
         VALUES ($1::date, $2, $3::timestamptz)
         ON CONFLICT (visit_date) DO UPDATE
           SET area_id = EXCLUDED.area_id, updated_at = EXCLUDED.updated_at
           WHERE daily_visits.updated_at IS NULL OR EXCLUDED.updated_at >= daily_visits.updated_at`,
        [cleanDate, resolvedAreaId, effectiveUpdatedAt]
      );
      const savedRes = await pool.query(
        `SELECT dv.visit_date::text AS visit_date, dv.area_id, a.name AS area_name, dv.updated_at
         FROM daily_visits dv
         JOIN areas a ON a.id = dv.area_id
         WHERE dv.visit_date = $1::date`,
        [cleanDate]
      );
      const saved = savedRes.rows[0];
      return {
        visit_date: formatDateOnly(saved.visit_date),
        area_id: Number(saved.area_id),
        area_name: saved.area_name,
        updated_at: toIsoOrNull(saved.updated_at),
      };
    },

    async listShops({ search = '', areaId = null } = {}) {
      const q = `%${String(search).trim()}%`;
      const res = await pool.query(
        `SELECT s.id, s.name, s.owner_name, s.mobile, s.area_id, a.name AS area_name, s.address, s.updated_at
         FROM shops s JOIN areas a ON a.id = s.area_id
         WHERE ($1::bigint IS NULL OR s.area_id = $1::bigint)
           AND (s.name ILIKE $2 OR COALESCE(s.owner_name, '') ILIKE $2 OR COALESCE(s.mobile, '') ILIKE $2)
         ORDER BY LOWER(s.name)`,
        [areaId, q]
      );
      return res.rows.map((r) => ({ ...r, id: Number(r.id), area_id: Number(r.area_id), updated_at: toIsoOrNull(r.updated_at) }));
    },

    async getShop(id) {
      const res = await pool.query(
        `SELECT s.id, s.name, s.owner_name, s.mobile, s.area_id, a.name AS area_name, s.address, s.updated_at
         FROM shops s JOIN areas a ON a.id = s.area_id WHERE s.id = $1 LIMIT 1`,
        [id]
      );
      const r = res.rows[0];
      return r ? { ...r, id: Number(r.id), area_id: Number(r.area_id), updated_at: toIsoOrNull(r.updated_at) } : null;
    },

    async saveShop(input, userId, id) {
      const name = String(input.name ?? '').trim();
      const areaId = Number(input.area_id);
      if (!name) throw httpError(400, 'Enter a shop name.');
      if (!Number.isInteger(areaId) || areaId < 1) throw httpError(400, 'Select a valid area.');
      try {
        if (id) {
          const res = await pool.query(
            `UPDATE shops
             SET name = $1, owner_name = $2, mobile = $3, area_id = $4, address = $5, updated_at = NOW()
             WHERE id = $6 RETURNING id`,
            [name, input.owner_name?.trim() || null, input.mobile?.trim() || null, areaId, input.address?.trim() || null, id]
          );
          if (res.rowCount !== 1) throw httpError(404, 'Shop not found.');
          return this.getShop(id);
        }
        const res = await pool.query(
          `INSERT INTO shops (name, owner_name, mobile, area_id, address, created_by_user_id)
           VALUES ($1, $2, $3, $4, $5, $6) RETURNING id`,
          [name, input.owner_name?.trim() || null, input.mobile?.trim() || null, areaId, input.address?.trim() || null, userId]
        );
        return this.getShop(Number(res.rows[0].id));
      } catch (error) {
        if (error?.code === '23505') throw httpError(409, 'A shop with that name already exists in this area.');
        throw error;
      }
    },

    async listProducts({ includeArchived = false } = {}) {
      const res = await pool.query(
        `SELECT id, name, code, unit, price, is_active, updated_at
         FROM products
         WHERE ($1::boolean = TRUE OR is_active = TRUE)
         ORDER BY is_active DESC, LOWER(name)`,
        [Boolean(includeArchived)]
      );
      return res.rows.map((r) => ({
        id: Number(r.id),
        name: r.name,
        code: r.code,
        unit: r.unit,
        price: toNumberOrNull(r.price),
        is_active: r.is_active ? 1 : 0,
        updated_at: toIsoOrNull(r.updated_at),
      }));
    },

    async saveProduct(input, id) {
      const name = String(input.name ?? '').trim();
      const code = String(input.code ?? '').trim() || `P-${Date.now()}-${Math.floor(Math.random() * 1_000_000)}`;
      const unit = String(input.unit ?? '').trim() || 'piece';
      const price = input.price === null || input.price === undefined || input.price === '' ? null : Number(input.price);
      if (!name) throw httpError(400, 'Enter a product name.');
      if (price !== null && (!Number.isFinite(price) || price < 0)) throw httpError(400, 'Enter a valid price.');
      const isActive = input.is_active === undefined ? true : Boolean(input.is_active);
      try {
        if (id) {
          const res = await pool.query(
            `UPDATE products SET name = $1, code = $2, unit = $3, price = $4, is_active = $5, updated_at = NOW()
             WHERE id = $6 RETURNING id, name, code, unit, price, is_active, updated_at`,
            [name, code, unit, price, isActive, id]
          );
          if (res.rowCount !== 1) throw httpError(404, 'Product not found.');
          const r = res.rows[0];
          return { ...r, id: Number(r.id), price: toNumberOrNull(r.price), is_active: r.is_active ? 1 : 0, updated_at: toIsoOrNull(r.updated_at) };
        }
        const res = await pool.query(
          `INSERT INTO products (name, code, unit, price, is_active)
           VALUES ($1, $2, $3, $4, $5) RETURNING id, name, code, unit, price, is_active, updated_at`,
          [name, code, unit, price, isActive]
        );
        const r = res.rows[0];
        return { ...r, id: Number(r.id), price: toNumberOrNull(r.price), is_active: r.is_active ? 1 : 0, updated_at: toIsoOrNull(r.updated_at) };
      } catch (error) {
        if (error?.code === '23505') throw httpError(409, 'A product with that code already exists.');
        throw error;
      }
    },

    async archiveProduct(id) {
      const res = await pool.query(
        'UPDATE products SET is_active = FALSE, updated_at = NOW() WHERE id = $1 RETURNING id',
        [id]
      );
      if (res.rowCount !== 1) throw httpError(404, 'Product not found.');
    },

    async createOrder({ shopId, date, items, remarks, createdByUserId, orderNumber = null, createdAt = null }) {
      const cleanDate = String(date ?? '').trim().slice(0, 10);
      if (!/^\d{4}-\d{2}-\d{2}$/.test(cleanDate)) {
        throw httpError(400, 'Enter a valid order date (YYYY-MM-DD).');
      }
      if (!Array.isArray(items) || !items.length) {
        throw httpError(400, 'Add at least one product with a quantity.');
      }
      const cleanOrderNumber = orderNumber ? String(orderNumber).trim() : null;
      if (cleanOrderNumber && (cleanOrderNumber.length > 120 || !/^[A-Za-z0-9._-]+$/.test(cleanOrderNumber))) {
        throw httpError(400, 'Invalid order number format.');
      }
      return withTx(pool, async (client) => {
        // Idempotent retry: serialize same order_number so concurrent retries return the existing order.
        if (cleanOrderNumber) {
          await client.query('SELECT pg_advisory_xact_lock(hashtext($1))', [cleanOrderNumber]);
          const existingOrder = await client.query(
            'SELECT id FROM orders WHERE order_number = $1 LIMIT 1',
            [cleanOrderNumber]
          );
          if (existingOrder.rowCount > 0) {
            return this.getOrder(Number(existingOrder.rows[0].id), client);
          }
        }

        const shopRes = await client.query('SELECT id, area_id FROM shops WHERE id = $1', [shopId]);
        const shop = shopRes.rows[0];
        if (!shop) throw httpError(404, 'The selected shop no longer exists.');

        const nowIso = new Date().toISOString();
        const createdMs = parseIsoMs(createdAt);
        const effectiveCreatedAt = createdMs !== null ? new Date(createdMs).toISOString() : nowIso;
        const suffix = Math.floor(Math.random() * 1_000_000).toString().padStart(6, '0');
        const assignedOrderNumber = cleanOrderNumber || `PO-${cleanDate.replaceAll('-', '')}-${Date.now()}-${suffix}`;
        const orderRes = await client.query(
          `INSERT INTO orders (order_number, created_at, order_date, area_id, shop_id, total_amount, remarks, created_by_user_id, updated_by_user_id, updated_at)
           VALUES ($1, $2::timestamptz, $3::date, $4, $5, NULL, $6, $7, $7, $8::timestamptz) RETURNING id`,
          [assignedOrderNumber, effectiveCreatedAt, cleanDate, shop.area_id, shop.id, String(remarks ?? '').trim() || null, createdByUserId, nowIso]
        );
        const orderId = Number(orderRes.rows[0].id);

        await client.query(
          `INSERT INTO daily_visits (visit_date, area_id, updated_at)
           VALUES ($1::date, $2, $3::timestamptz)
           ON CONFLICT (visit_date) DO UPDATE SET area_id = EXCLUDED.area_id, updated_at = EXCLUDED.updated_at`,
          [cleanDate, shop.area_id, nowIso]
        );

        let totalAmount = 0;
        for (const draft of items) {
          const qty = Number(draft.quantity ?? 0);
          const freeQty = Number(draft.freeQuantity ?? 0);
          if (!Number.isFinite(qty) || qty < 0 || !Number.isFinite(freeQty) || freeQty < 0) {
            throw httpError(400, 'Quantities must be valid numbers of zero or more.');
          }
          if (qty === 0 && freeQty === 0) continue;

          const pRes = await client.query('SELECT * FROM products WHERE id = $1 AND is_active = TRUE', [draft.productId]);
          const product = pRes.rows[0];
          if (!product) throw httpError(400, 'A selected product is no longer available.');

          const unitPrice = toNumberOrNull(product.price);
          const lineTotal = qty === 0 ? 0 : unitPrice === null ? null : unitPrice * qty;
          if (lineTotal === null) totalAmount = null;
          else if (totalAmount !== null) totalAmount += lineTotal;

          await client.query(
            `INSERT INTO order_items (order_id, product_id, product_name, product_code, unit, quantity, free_quantity, unit_price, line_total)
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)`,
            [orderId, product.id, product.name, product.code, product.unit, qty, freeQty, unitPrice, lineTotal]
          );
        }

        await client.query('UPDATE orders SET total_amount = $1 WHERE id = $2', [totalAmount, orderId]);
        return this.getOrder(orderId, client);
      });
    },

    async getOrderByNumber(orderNumber) {
      const clean = String(orderNumber ?? '').trim();
      if (!clean) return null;
      const res = await pool.query('SELECT id FROM orders WHERE order_number = $1 LIMIT 1', [clean]);
      return res.rowCount > 0 ? this.getOrder(Number(res.rows[0].id)) : null;
    },

    async updateOrder(orderId, { items, remarks, updatedByUserId, clientUpdatedAt = null }) {
      if (!Array.isArray(items) || !items.length) {
        throw httpError(400, 'Add at least one product with a quantity.');
      }
      return withTx(pool, async (client) => {
        const exists = await client.query('SELECT id, updated_at FROM orders WHERE id = $1 FOR UPDATE', [orderId]);
        if (exists.rowCount !== 1) throw httpError(404, 'Order not found.');

        const clientMs = parseIsoMs(clientUpdatedAt);
        const existingMs = parseIsoMs(exists.rows[0].updated_at);
        if (clientMs !== null && existingMs !== null && existingMs > clientMs) {
          const conflictError = httpError(
            409,
            'A newer version of this order exists on the server. Sync latest changes before editing.'
          );
          conflictError.conflict = true;
          conflictError.order = await this.getOrder(orderId, client);
          throw conflictError;
        }

        const prevRes = await client.query('SELECT * FROM order_items WHERE order_id = $1', [orderId]);
        const prevByProduct = new Map(prevRes.rows.map((row) => [Number(row.product_id), row]));
        await client.query('DELETE FROM order_items WHERE order_id = $1', [orderId]);

        let totalAmount = 0;
        for (const draft of items) {
          const qty = Number(draft.quantity ?? 0);
          const freeQty = Number(draft.freeQuantity ?? 0);
          if (!Number.isFinite(qty) || qty < 0 || !Number.isFinite(freeQty) || freeQty < 0) {
            throw httpError(400, 'Quantities must be valid numbers of zero or more.');
          }
          if (qty === 0 && freeQty === 0) continue;

          const prior = prevByProduct.get(Number(draft.productId));
          const pRes = await client.query('SELECT * FROM products WHERE id = $1', [draft.productId]);
          const product = pRes.rows[0];
          if (!product && !prior) throw httpError(400, 'A selected product is no longer available.');

          const productName = prior ? prior.product_name : product.name;
          const productCode = prior ? prior.product_code : product.code;
          const unit = prior ? prior.unit : product.unit;
          const unitPrice = prior ? toNumberOrNull(prior.unit_price) : toNumberOrNull(product.price);
          const lineTotal = qty === 0 ? 0 : unitPrice === null ? null : unitPrice * qty;
          if (lineTotal === null) totalAmount = null;
          else if (totalAmount !== null) totalAmount += lineTotal;

          await client.query(
            `INSERT INTO order_items (order_id, product_id, product_name, product_code, unit, quantity, free_quantity, unit_price, line_total)
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)`,
            [orderId, draft.productId, productName, productCode, unit, qty, freeQty, unitPrice, lineTotal]
          );
        }

        await client.query(
          `UPDATE orders SET total_amount = $1, remarks = $2, updated_by_user_id = $3, updated_at = NOW()
           WHERE id = $4`,
          [totalAmount, String(remarks ?? '').trim() || null, updatedByUserId, orderId]
        );
        return this.getOrder(orderId, client);
      });
    },

    async countOrders({ date = null, shopId = null } = {}) {
      const res = await pool.query(
        `SELECT COUNT(*) AS total FROM orders o
         WHERE ($1::date IS NULL OR o.order_date = $1::date)
           AND ($2::bigint IS NULL OR o.shop_id = $2::bigint)`,
        [date, shopId]
      );
      return Number(res.rows[0]?.total ?? 0);
    },

    async listOrders({ date = null, shopId = null, limit = 100, offset = 0 } = {}) {
      const safeLimit = Math.min(Math.max(Number(limit) || 100, 1), 500);
      const safeOffset = Math.max(Math.floor(Number(offset) || 0), 0);
      const res = await pool.query(
        `SELECT o.id, o.order_number, o.created_at, o.order_date::text AS order_date, o.area_id, a.name AS area_name,
          o.shop_id, s.name AS shop_name, COUNT(oi.id) AS item_count,
          COALESCE(SUM(oi.quantity), 0) AS total_quantity,
          COALESCE(SUM(oi.free_quantity), 0) AS total_free_quantity,
          o.total_amount, o.remarks, o.created_by_user_id,
          COALESCE(cu.full_name, cu.username) AS created_by_name,
          cu.email AS created_by_email,
          o.updated_by_user_id,
          COALESCE(uu.full_name, uu.username) AS updated_by_name,
          uu.email AS updated_by_email,
          o.updated_at
         FROM orders o
         JOIN shops s ON s.id = o.shop_id
         JOIN areas a ON a.id = o.area_id
         LEFT JOIN users cu ON cu.id = o.created_by_user_id
         LEFT JOIN users uu ON uu.id = o.updated_by_user_id
         LEFT JOIN order_items oi ON oi.order_id = o.id
         WHERE ($1::date IS NULL OR o.order_date = $1::date)
           AND ($2::bigint IS NULL OR o.shop_id = $2::bigint)
         GROUP BY o.id, a.name, s.name, cu.full_name, cu.username, cu.email, uu.full_name, uu.username, uu.email
         ORDER BY o.created_at DESC, o.id DESC
         LIMIT $3 OFFSET $4`,
        [date, shopId, safeLimit, safeOffset]
      );
      return res.rows.map(mapOrderRow);
    },

    async getOrder(id, runner = pool) {
      const res = await runner.query(
        `SELECT o.id, o.order_number, o.created_at, o.order_date::text AS order_date, o.area_id, a.name AS area_name,
          o.shop_id, s.name AS shop_name, COUNT(oi.id) AS item_count,
          COALESCE(SUM(oi.quantity), 0) AS total_quantity,
          COALESCE(SUM(oi.free_quantity), 0) AS total_free_quantity,
          o.total_amount, o.remarks, o.created_by_user_id,
          COALESCE(cu.full_name, cu.username) AS created_by_name,
          cu.email AS created_by_email,
          o.updated_by_user_id,
          COALESCE(uu.full_name, uu.username) AS updated_by_name,
          uu.email AS updated_by_email,
          o.updated_at
         FROM orders o
         JOIN shops s ON s.id = o.shop_id
         JOIN areas a ON a.id = o.area_id
         LEFT JOIN users cu ON cu.id = o.created_by_user_id
         LEFT JOIN users uu ON uu.id = o.updated_by_user_id
         LEFT JOIN order_items oi ON oi.order_id = o.id
         WHERE o.id = $1
         GROUP BY o.id, a.name, s.name, cu.full_name, cu.username, cu.email, uu.full_name, uu.username, uu.email`,
        [id]
      );
      if (!res.rows[0]) return null;
      const order = mapOrderRow(res.rows[0]);
      const itemsRes = await runner.query(
        `SELECT id, product_id, product_name, product_code, unit, quantity, free_quantity, unit_price, line_total
         FROM order_items WHERE order_id = $1 ORDER BY id`,
        [id]
      );
      order.items = itemsRes.rows.map((item) => ({
        id: Number(item.id),
        product_id: Number(item.product_id),
        product_name: item.product_name,
        product_code: item.product_code,
        unit: item.unit,
        quantity: Number(item.quantity),
        free_quantity: Number(item.free_quantity),
        unit_price: toNumberOrNull(item.unit_price),
        line_total: toNumberOrNull(item.line_total),
      }));
      return order;
    },

    async listSalesmanActivity() {
      const res = await pool.query(
        `SELECT u.id AS user_id, u.username, u.full_name, u.email,
          COUNT(DISTINCT o.id) AS order_count,
          COALESCE(SUM(oi.quantity), 0) AS total_quantity,
          CASE WHEN COUNT(DISTINCT o.id) = 0 THEN 0
               WHEN COUNT(oi.id) = COUNT(oi.line_total) THEN COALESCE(SUM(oi.line_total), 0)
               ELSE NULL END AS total_amount,
          MAX(o.created_at) AS last_order_at
         FROM users u
         LEFT JOIN orders o ON o.created_by_user_id = u.id
         LEFT JOIN order_items oi ON oi.order_id = o.id
         WHERE u.role = 'salesman' AND u.approval_status = 'approved'
         GROUP BY u.id
         ORDER BY order_count DESC, LOWER(u.username)`
      );
      return res.rows.map((r) => ({
        user_id: Number(r.user_id),
        username: r.username,
        full_name: r.full_name ?? null,
        email: r.email ?? null,
        order_count: Number(r.order_count ?? 0),
        total_quantity: Number(r.total_quantity ?? 0),
        total_amount: toNumberOrNull(r.total_amount),
        last_order_at: r.last_order_at instanceof Date ? r.last_order_at.toISOString() : (r.last_order_at ?? null),
      }));
    },

    async getDashboardSummary(date) {
      const res = await pool.query(
        `SELECT COUNT(DISTINCT o.id) AS order_count,
          COUNT(DISTINCT o.shop_id) AS shop_count,
          COALESCE(SUM(oi.quantity), 0) AS product_quantity
         FROM orders o LEFT JOIN order_items oi ON oi.order_id = o.id
         WHERE o.order_date = $1::date`,
        [date]
      );
      const r = res.rows[0];
      return {
        order_count: Number(r?.order_count ?? 0),
        shop_count: Number(r?.shop_count ?? 0),
        product_quantity: Number(r?.product_quantity ?? 0),
      };
    },

    async getCombinedProducts(date) {
      const res = await pool.query(
        `SELECT oi.product_id, MAX(oi.product_name) AS product_name,
          MAX(oi.product_code) AS product_code, MAX(oi.unit) AS unit,
          SUM(oi.quantity) AS combined_quantity, SUM(oi.free_quantity) AS combined_free_quantity,
          COUNT(DISTINCT o.shop_id) AS shop_count,
          CASE WHEN COUNT(oi.line_total) = COUNT(*) THEN SUM(oi.line_total) ELSE NULL END AS combined_amount
         FROM order_items oi JOIN orders o ON o.id = oi.order_id
         WHERE o.order_date = $1::date
         GROUP BY oi.product_id
         ORDER BY LOWER(MAX(oi.product_name))`,
        [date]
      );
      return res.rows.map((r) => ({
        product_id: Number(r.product_id),
        product_name: r.product_name,
        product_code: r.product_code,
        unit: r.unit,
        combined_quantity: Number(r.combined_quantity),
        combined_free_quantity: Number(r.combined_free_quantity),
        shop_count: Number(r.shop_count),
        combined_amount: toNumberOrNull(r.combined_amount),
      }));
    },

    async upsertSnapshot(snapshot, actorUserId) {
      const counts = { areas: 0, products: 0, shops: 0, orders: 0, ordersUpdated: 0, daily_visits: 0 };
      const nowIso = new Date().toISOString();
      await withTx(pool, async (client) => {
        const areaIdByName = new Map();
        const existingAreas = await client.query('SELECT id, name FROM areas');
        for (const a of existingAreas.rows) {
          areaIdByName.set(String(a.name).trim().toLowerCase(), Number(a.id));
        }
        for (const area of snapshot.areas ?? []) {
          const name = String(area.name ?? '').trim();
          if (!name) continue;
          const updatedAt = toIsoOrNull(area.updated_at) ?? nowIso;
          const inserted = await client.query(
            `INSERT INTO areas (name, updated_at)
             VALUES ($1, $2::timestamptz)
             ON CONFLICT (LOWER(name)) DO NOTHING
             RETURNING id`,
            [name, updatedAt]
          );
          let areaId = inserted.rows[0]?.id ? Number(inserted.rows[0].id) : null;
          if (!areaId) {
            const found = await client.query(
              'SELECT id FROM areas WHERE LOWER(name) = LOWER($1) LIMIT 1',
              [name]
            );
            areaId = Number(found.rows[0].id);
          }
          areaIdByName.set(name.toLowerCase(), areaId);
          counts.areas += 1;
        }

        const productIdByCode = new Map();
        const existingProducts = await client.query('SELECT id, code FROM products');
        for (const p of existingProducts.rows) {
          productIdByCode.set(String(p.code).trim().toLowerCase(), Number(p.id));
        }
        for (const product of snapshot.products ?? []) {
          const code = String(product.code ?? '').trim();
          const name = String(product.name ?? '').trim();
          if (!code || !name) continue;
          const updatedAt = toIsoOrNull(product.updated_at) ?? nowIso;
          const upserted = await client.query(
            `INSERT INTO products (name, code, unit, price, is_active, updated_at)
             VALUES ($1, $2, $3, $4, $5, $6::timestamptz)
             ON CONFLICT (LOWER(code)) DO UPDATE
               SET name = EXCLUDED.name,
                   unit = EXCLUDED.unit,
                   price = EXCLUDED.price,
                   is_active = EXCLUDED.is_active,
                   updated_at = EXCLUDED.updated_at
               WHERE products.updated_at IS NULL OR EXCLUDED.updated_at >= products.updated_at
             RETURNING id`,
            [name, code, product.unit || 'piece', toNumberOrNull(product.price), Boolean(product.is_active), updatedAt]
          );
          let productId = upserted.rows[0]?.id ? Number(upserted.rows[0].id) : null;
          if (!productId) {
            const found = await client.query(
              'SELECT id FROM products WHERE LOWER(code) = LOWER($1) LIMIT 1',
              [code]
            );
            productId = Number(found.rows[0].id);
          }
          productIdByCode.set(code.toLowerCase(), productId);
          counts.products += 1;
        }

        const shopIdByKey = new Map();
        const existingShops = await client.query(
          'SELECT s.id, s.name, a.name AS area_name FROM shops s JOIN areas a ON a.id = s.area_id'
        );
        for (const s of existingShops.rows) {
          shopIdByKey.set(
            `${String(s.name).trim().toLowerCase()}::${String(s.area_name).trim().toLowerCase()}`,
            Number(s.id)
          );
        }
        for (const shop of snapshot.shops ?? []) {
          const name = String(shop.name ?? '').trim();
          const areaName = String(shop.area_name ?? '').trim().toLowerCase();
          const areaId = areaIdByName.get(areaName);
          if (!name || !areaId) continue;
          const updatedAt = toIsoOrNull(shop.updated_at) ?? nowIso;
          const upserted = await client.query(
            `INSERT INTO shops (name, owner_name, mobile, area_id, address, created_by_user_id, updated_at)
             VALUES ($1, $2, $3, $4, $5, $6, $7::timestamptz)
             ON CONFLICT (LOWER(name), area_id) DO UPDATE
               SET owner_name = COALESCE(EXCLUDED.owner_name, shops.owner_name),
                   mobile = COALESCE(EXCLUDED.mobile, shops.mobile),
                   address = COALESCE(EXCLUDED.address, shops.address),
                   updated_at = EXCLUDED.updated_at
               WHERE shops.updated_at IS NULL OR EXCLUDED.updated_at >= shops.updated_at
             RETURNING id`,
            [name, shop.owner_name ?? null, shop.mobile ?? null, areaId, shop.address ?? null, actorUserId, updatedAt]
          );
          let shopId = upserted.rows[0]?.id ? Number(upserted.rows[0].id) : null;
          if (!shopId) {
            const found = await client.query(
              'SELECT id FROM shops WHERE LOWER(name) = LOWER($1) AND area_id = $2 LIMIT 1',
              [name, areaId]
            );
            shopId = Number(found.rows[0].id);
          }
          shopIdByKey.set(`${name.toLowerCase()}::${areaName}`, shopId);
          counts.shops += 1;
        }

        for (const visit of snapshot.daily_visits ?? []) {
          const visitDate = String(visit.visit_date ?? '').trim().slice(0, 10);
          if (!/^\d{4}-\d{2}-\d{2}$/.test(visitDate)) continue;
          const areaName = String(visit.area_name ?? '').trim().toLowerCase();
          const areaId = areaIdByName.get(areaName) ?? (visit.area_id ? Number(visit.area_id) : null);
          if (!areaId) continue;
          const updatedAt = toIsoOrNull(visit.updated_at) ?? nowIso;
          const res = await client.query(
            `INSERT INTO daily_visits (visit_date, area_id, updated_at)
             VALUES ($1::date, $2, $3::timestamptz)
             ON CONFLICT (visit_date) DO UPDATE
               SET area_id = EXCLUDED.area_id,
                   updated_at = EXCLUDED.updated_at
               WHERE daily_visits.updated_at IS NULL OR EXCLUDED.updated_at > daily_visits.updated_at`,
            [visitDate, areaId, updatedAt]
          );
          if (res.rowCount > 0) counts.daily_visits += 1;
        }

        for (const order of snapshot.orders ?? []) {
          const orderNumber = String(order.order_number ?? '').trim();
          const areaName = String(order.area_name ?? '').trim().toLowerCase();
          const shopKey = `${String(order.shop_name ?? '').trim().toLowerCase()}::${areaName}`;
          const areaId = areaIdByName.get(areaName);
          const shopId = shopIdByKey.get(shopKey);
          if (!orderNumber || !areaId || !shopId) continue;

          const existing = await client.query(
            'SELECT id, updated_at, created_by_user_id FROM orders WHERE order_number = $1 LIMIT 1 FOR UPDATE',
            [orderNumber]
          );
          const incomingUpdatedAt = order.updated_at || order.created_at || nowIso;
          const incomingMs = parseIsoMs(incomingUpdatedAt) ?? Date.now();
          const incomingIso = new Date(incomingMs).toISOString();
          const createdById = await resolveUserIdByEmail(client, order.created_by_email, actorUserId);
          const updatedById = await resolveUserIdByEmail(client, order.updated_by_email, actorUserId);

          if (existing.rowCount > 0) {
            const existingMs = parseIsoMs(existing.rows[0].updated_at);
            // Stale overwrite protection: only update when incoming updated_at is strictly newer.
            if (existingMs !== null && incomingMs <= existingMs) {
              continue;
            }
            const existingId = Number(existing.rows[0].id);
            await client.query(
              `UPDATE orders
               SET total_amount = $1,
                   remarks = $2,
                   updated_by_user_id = $3,
                   updated_at = $4::timestamptz
               WHERE id = $5`,
              [toNumberOrNull(order.total_amount), order.remarks ?? null, updatedById, incomingIso, existingId]
            );
            await client.query('DELETE FROM order_items WHERE order_id = $1', [existingId]);
            for (const item of order.items ?? []) {
              const productId = productIdByCode.get(String(item.product_code ?? '').trim().toLowerCase());
              if (!productId) continue;
              await client.query(
                `INSERT INTO order_items (order_id, product_id, product_name, product_code, unit, quantity, free_quantity, unit_price, line_total)
                 VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)
                 ON CONFLICT (order_id, product_id) DO UPDATE
                   SET product_name = EXCLUDED.product_name,
                       product_code = EXCLUDED.product_code,
                       unit = EXCLUDED.unit,
                       quantity = EXCLUDED.quantity,
                       free_quantity = EXCLUDED.free_quantity,
                       unit_price = EXCLUDED.unit_price,
                       line_total = EXCLUDED.line_total`,
                [
                  existingId,
                  productId,
                  item.product_name,
                  item.product_code,
                  item.unit,
                  Number(item.quantity ?? 0),
                  Number(item.free_quantity ?? 0),
                  toNumberOrNull(item.unit_price),
                  toNumberOrNull(item.line_total),
                ]
              );
            }
            counts.ordersUpdated += 1;
            continue;
          }

          const oRes = await client.query(
            `INSERT INTO orders (order_number, created_at, order_date, area_id, shop_id, total_amount, remarks, created_by_user_id, updated_by_user_id, updated_at)
             VALUES ($1, $2::timestamptz, $3::date, $4, $5, $6, $7, $8, $9, $10::timestamptz) RETURNING id`,
            [
              orderNumber,
              toIsoOrNull(order.created_at) ?? nowIso,
              order.order_date,
              areaId,
              shopId,
              toNumberOrNull(order.total_amount),
              order.remarks ?? null,
              createdById,
              updatedById,
              incomingIso,
            ]
          );
          const orderId = Number(oRes.rows[0].id);

          for (const item of order.items ?? []) {
            const productId = productIdByCode.get(String(item.product_code ?? '').trim().toLowerCase());
            if (!productId) continue;
            await client.query(
              `INSERT INTO order_items (order_id, product_id, product_name, product_code, unit, quantity, free_quantity, unit_price, line_total)
               VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)
               ON CONFLICT (order_id, product_id) DO NOTHING`,
              [
                orderId,
                productId,
                item.product_name,
                item.product_code,
                item.unit,
                Number(item.quantity ?? 0),
                Number(item.free_quantity ?? 0),
                toNumberOrNull(item.unit_price),
                toNumberOrNull(item.line_total),
              ]
            );
          }
          counts.orders += 1;
        }
      });
      return counts;
    },

    async pullSnapshot({ ordersLimit = 200, ordersOffset = 0 } = {}) {
      const safeLimit = Math.min(Math.max(Number(ordersLimit) || 200, 1), 500);
      const safeOffset = Math.max(Math.floor(Number(ordersOffset) || 0), 0);
      const [areas, shops, products, daily_visits, users, orderSummaries, ordersTotal] = await Promise.all([
        this.listAreas(),
        this.listShops(),
        this.listProducts({ includeArchived: true }),
        this.listDailyVisits(),
        this.listUsers(),
        this.listOrders({ limit: safeLimit, offset: safeOffset }),
        this.countOrders(),
      ]);
      const orders = [];
      for (const summary of orderSummaries) {
        const details = await this.getOrder(summary.id);
        if (details) orders.push(details);
      }
      return {
        areas,
        shops,
        products,
        daily_visits,
        users: users.map((u) => ({
          id: u.id,
          username: u.username,
          full_name: u.fullName,
          email: u.email,
          role: u.role,
          approval_status: u.approvalStatus,
          created_at: u.createdAt,
        })),
        orders,
        ordersTotal,
        ordersLimit: safeLimit,
        ordersOffset: safeOffset,
        hasMoreOrders: safeOffset + orders.length < ordersTotal,
      };
    },
  };
}
