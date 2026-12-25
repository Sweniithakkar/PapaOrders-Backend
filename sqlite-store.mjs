import { mkdirSync, readFileSync } from 'node:fs';
import { dirname, join, resolve } from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import { fileURLToPath } from 'node:url';

const __dirname = dirname(fileURLToPath(import.meta.url));
export const DEFAULT_CENTRAL_SQLITE_PATH = join(__dirname, 'data', 'papaorders-central.db');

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

function sanitizeUser(row) {
  if (!row) return null;
  return {
    id: Number(row.id),
    username: row.username,
    fullName: row.full_name ?? null,
    email: row.email ?? null,
    role: row.role,
    approvalStatus: row.approval_status,
    createdAt: row.created_at ?? null,
    updatedAt: row.updated_at ?? null,
  };
}

function parseIsoMs(value) {
  if (!value) return null;
  const ms = Date.parse(String(value));
  return Number.isFinite(ms) ? ms : null;
}

function resolveUserIdByEmailSync(db, email, fallbackId = null) {
  const clean = String(email ?? '').trim().toLowerCase();
  if (clean) {
    const row = db.prepare(
      'SELECT id FROM users WHERE email IS NOT NULL AND email = ? COLLATE NOCASE LIMIT 1'
    ).get(clean);
    if (row) return Number(row.id);
  }
  return fallbackId !== null && fallbackId !== undefined ? Number(fallbackId) : null;
}

function mapOrderRow(row) {
  return {
    id: Number(row.id),
    order_number: row.order_number,
    created_at: String(row.created_at),
    order_date: String(row.order_date).slice(0, 10),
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
    updated_at: row.updated_at ?? null,
  };
}

function withImmediateTx(db, fn) {
  db.exec('BEGIN IMMEDIATE');
  try {
    const result = fn();
    db.exec('COMMIT');
    return result;
  } catch (error) {
    try {
      db.exec('ROLLBACK');
    } catch {
      // ignore rollback error after failed transaction
    }
    throw error;
  }
}

export function resolveCentralSqlitePath(configuredPath = process.env.SQLITE_DB_PATH ?? '') {
  const trimmed = String(configuredPath).trim();
  if (trimmed) {
    return resolve(__dirname, trimmed);
  }
  const dataDir = String(process.env.DATA_DIR ?? '').trim();
  if (dataDir) {
    return join(resolve(__dirname, dataDir), 'papaorders-central.db');
  }
  return DEFAULT_CENTRAL_SQLITE_PATH;
}

export function openCentralSqliteDatabase(dbPath = resolveCentralSqlitePath()) {
  if (dbPath !== ':memory:') {
    mkdirSync(dirname(dbPath), { recursive: true });
  }
  const db = new DatabaseSync(dbPath);
  db.exec('PRAGMA journal_mode = WAL;');
  db.exec('PRAGMA foreign_keys = ON;');
  db.exec('PRAGMA busy_timeout = 5000;');
  initializeSqliteSchema(db);
  return { db, dbPath };
}

export function initializeSqliteSchema(db) {
  const schemaSql = readFileSync(join(__dirname, 'sqlite-schema.sql'), 'utf8');
  db.exec(schemaSql);
}

function getOrderSync(db, id) {
  const row = db.prepare(
    `SELECT o.id, o.order_number, o.created_at, o.order_date, o.area_id, a.name AS area_name,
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
     WHERE o.id = ?
     GROUP BY o.id`
  ).get(Number(id));
  if (!row) return null;
  const order = mapOrderRow(row);
  const items = db.prepare(
    `SELECT id, product_id, product_name, product_code, unit, quantity, free_quantity, unit_price, line_total
     FROM order_items WHERE order_id = ? ORDER BY id`
  ).all(Number(id));
  order.items = items.map((item) => ({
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
}

function getShopSync(db, id) {
  const r = db.prepare(
    `SELECT s.id, s.name, s.owner_name, s.mobile, s.area_id, a.name AS area_name, s.address, s.updated_at
     FROM shops s JOIN areas a ON a.id = s.area_id WHERE s.id = ? LIMIT 1`
  ).get(Number(id));
  return r ? { ...r, id: Number(r.id), area_id: Number(r.area_id) } : null;
}

export function createSqliteStore(db) {
  return {
    engine: 'sqlite',

    close() {
      db.close();
    },

    async ping() {
      db.prepare('SELECT 1 AS ok').get();
      return true;
    },

    async findUserByIdentifierAndRole(identifier, role) {
      const clean = String(identifier ?? '').trim();
      const row = db.prepare(
        `SELECT * FROM users
         WHERE (username = ? COLLATE NOCASE OR (email IS NOT NULL AND email = ? COLLATE NOCASE))
           AND role = ?
         LIMIT 1`
      ).get(clean, clean, role);
      return row ?? null;
    },

    async findUserByEmail(email) {
      const clean = String(email ?? '').trim().toLowerCase();
      if (!clean) return null;
      const row = db.prepare(
        'SELECT * FROM users WHERE email IS NOT NULL AND email = ? COLLATE NOCASE LIMIT 1'
      ).get(clean);
      return row ?? null;
    },

    async getUserById(id) {
      return db.prepare('SELECT * FROM users WHERE id = ? LIMIT 1').get(Number(id)) ?? null;
    },

    async hasApprovedAdmin() {
      const row = db.prepare(
        "SELECT id FROM users WHERE role = 'admin' AND approval_status = 'approved' LIMIT 1"
      ).get();
      return Boolean(row);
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
      const cleanEmail = String(email ?? '').trim().toLowerCase();
      const now = new Date().toISOString();

      return withImmediateTx(db, () => {
        // BEGIN IMMEDIATE holds the SQLite RESERVED write lock across the check + insert,
        // preventing two concurrent requests from both becoming the Main Admin.
        const dupEmail = db.prepare(
          'SELECT id FROM users WHERE email IS NOT NULL AND email = ? COLLATE NOCASE LIMIT 1'
        ).get(cleanEmail);
        if (dupEmail) {
          throw httpError(409, 'An account with this email already exists. Try signing in or using Forgot Password.');
        }

        let approvalStatus = 'pending';
        if (normalizedRole === 'admin') {
          const existingAdmin = db.prepare(
            "SELECT id FROM users WHERE role = 'admin' AND approval_status = 'approved' LIMIT 1"
          ).get();
          if (!existingAdmin) {
            approvalStatus = 'approved';
          }
        }

        let assignedUsername = String(username ?? cleanEmail).trim();
        const dupUsername = db.prepare(
          'SELECT id FROM users WHERE username = ? COLLATE NOCASE LIMIT 1'
        ).get(assignedUsername);
        if (dupUsername) {
          assignedUsername = `${cleanEmail.split('@')[0]}-${Date.now()}`;
        }

        try {
          const result = db.prepare(
            `INSERT INTO users (
               username, full_name, email, role, approval_status,
               password_salt, password_hash, password_scheme, created_at, updated_at
             ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`
          ).run(
            assignedUsername,
            fullName ?? null,
            cleanEmail,
            normalizedRole,
            approvalStatus,
            passwordSalt,
            passwordHash,
            passwordScheme,
            now,
            now
          );
          const inserted = db.prepare('SELECT * FROM users WHERE id = ?').get(Number(result.lastInsertRowid));
          return sanitizeUser(inserted);
        } catch (error) {
          if (String(error?.message ?? '').includes('UNIQUE constraint')) {
            throw httpError(409, 'An account with that username or email already exists.');
          }
          throw error;
        }
      });
    },

    async createUser({
      username,
      fullName,
      email,
      role,
      approvalStatus,
      passwordSalt,
      passwordHash,
      passwordScheme,
    }) {
      const now = new Date().toISOString();
      const cleanEmail = email ? String(email).trim().toLowerCase() : null;
      try {
        const result = db.prepare(
          `INSERT INTO users (
             username, full_name, email, role, approval_status,
             password_salt, password_hash, password_scheme, created_at, updated_at
           ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`
        ).run(
          username,
          fullName ?? null,
          cleanEmail,
          role,
          approvalStatus,
          passwordSalt,
          passwordHash,
          passwordScheme,
          now,
          now
        );
        return sanitizeUser(db.prepare('SELECT * FROM users WHERE id = ?').get(Number(result.lastInsertRowid)));
      } catch (error) {
        if (String(error?.message ?? '').includes('UNIQUE constraint')) {
          throw httpError(409, 'An account with that username or email already exists.');
        }
        throw error;
      }
    },

    async updateUserPassword(id, { passwordSalt, passwordHash, passwordScheme }) {
      const result = db.prepare(
        `UPDATE users
         SET password_salt = ?, password_hash = ?, password_scheme = ?, updated_at = ?
         WHERE id = ?`
      ).run(passwordSalt, passwordHash, passwordScheme, new Date().toISOString(), Number(id));
      if (Number(result.changes) !== 1) throw httpError(404, 'Account not found.');
    },

    async listUsers() {
      const rows = db.prepare(
        `SELECT id, username, full_name, email, role, approval_status, created_at, updated_at
         FROM users
         ORDER BY CASE approval_status WHEN 'pending' THEN 0 WHEN 'approved' THEN 1 ELSE 2 END,
                  CASE role WHEN 'admin' THEN 0 ELSE 1 END,
                  COALESCE(created_at, '') DESC,
                  username COLLATE NOCASE`
      ).all();
      return rows.map(sanitizeUser);
    },

    async listPendingApprovals() {
      const rows = db.prepare(
        `SELECT id, username, full_name, email, role, approval_status, created_at, updated_at
         FROM users
         WHERE approval_status = 'pending'
         ORDER BY created_at ASC, id ASC`
      ).all();
      return rows.map(sanitizeUser);
    },

    async setUserApproval(userId, status, actingAdminId) {
      const account = db.prepare('SELECT id, role, approval_status FROM users WHERE id = ? LIMIT 1').get(Number(userId));
      if (!account) throw httpError(404, 'Account not found.');
      if (actingAdminId && Number(account.id) === Number(actingAdminId) && status !== 'approved') {
        throw httpError(400, 'You cannot remove approval from your own Admin account.');
      }
      if (account.role === 'admin' && account.approval_status === 'approved' && status !== 'approved') {
        throw httpError(400, 'Approved Admin account status cannot be changed here.');
      }
      db.prepare('UPDATE users SET approval_status = ?, updated_at = ? WHERE id = ?').run(
        status,
        new Date().toISOString(),
        Number(userId)
      );
      return sanitizeUser(db.prepare('SELECT * FROM users WHERE id = ?').get(Number(userId)));
    },

    async setSalesmanApproval(userId, status) {
      return this.setUserApproval(userId, status);
    },

    async getLatestOtpForUser(userId) {
      return db.prepare(
        `SELECT * FROM password_reset_otps
         WHERE user_id = ?
         ORDER BY created_at DESC, id DESC
         LIMIT 1`
      ).get(Number(userId)) ?? null;
    },

    async getLatestOpenOtpByEmail(email) {
      const clean = String(email ?? '').trim().toLowerCase();
      return db.prepare(
        `SELECT * FROM password_reset_otps
         WHERE email = ? COLLATE NOCASE AND consumed_at IS NULL
         ORDER BY created_at DESC, id DESC
         LIMIT 1`
      ).get(clean) ?? null;
    },

    async createPasswordResetOtp({ userId, email, otpSalt, otpHash, expiresAt, maxAttempts = 5 }) {
      const now = new Date().toISOString();
      return withImmediateTx(db, () => {
        db.prepare(
          'UPDATE password_reset_otps SET consumed_at = ? WHERE user_id = ? AND consumed_at IS NULL'
        ).run(now, Number(userId));
        const result = db.prepare(
          `INSERT INTO password_reset_otps (
             user_id, email, otp_salt, otp_hash, expires_at, attempts, max_attempts, consumed_at, last_sent_at, created_at
           ) VALUES (?, ?, ?, ?, ?, 0, ?, NULL, ?, ?)`
        ).run(Number(userId), String(email).trim().toLowerCase(), otpSalt, otpHash, expiresAt, maxAttempts, now, now);
        return db.prepare('SELECT * FROM password_reset_otps WHERE id = ?').get(Number(result.lastInsertRowid));
      });
    },

    async incrementOtpAttempts(otpId) {
      db.prepare('UPDATE password_reset_otps SET attempts = attempts + 1 WHERE id = ?').run(Number(otpId));
      return db.prepare('SELECT attempts, max_attempts FROM password_reset_otps WHERE id = ?').get(Number(otpId)) ?? null;
    },

    async consumeOtpAndUpdatePassword(otpId, userId, { passwordSalt, passwordHash, passwordScheme }) {
      const now = new Date().toISOString();
      return withImmediateTx(db, () => {
        const otp = db.prepare(
          `SELECT id, user_id, consumed_at, expires_at, attempts, max_attempts
           FROM password_reset_otps
           WHERE id = ? AND user_id = ?`
        ).get(Number(otpId), Number(userId));
        if (!otp || otp.consumed_at) {
          throw httpError(409, 'This verification code has already been used. Request a new code.');
        }
        if (new Date(otp.expires_at).getTime() <= Date.now()) {
          throw httpError(401, 'This verification code has expired. Request a new code.');
        }
        if (Number(otp.attempts) >= Number(otp.max_attempts)) {
          throw httpError(429, 'Too many incorrect attempts. Request a new code.');
        }
        db.prepare('UPDATE password_reset_otps SET consumed_at = ? WHERE user_id = ? AND consumed_at IS NULL').run(
          now,
          Number(userId)
        );
        const userResult = db.prepare(
          `UPDATE users
           SET password_salt = ?, password_hash = ?, password_scheme = ?, updated_at = ?
           WHERE id = ?`
        ).run(passwordSalt, passwordHash, passwordScheme, now, Number(userId));
        if (Number(userResult.changes) !== 1) throw httpError(404, 'Account not found.');
      });
    },

    async getLatestRegistrationOtpByEmail(email) {
      const clean = String(email ?? '').trim().toLowerCase();
      return db.prepare(
        `SELECT * FROM registration_otps
         WHERE email = ? COLLATE NOCASE
         ORDER BY created_at DESC, id DESC
         LIMIT 1`
      ).get(clean) ?? null;
    },

    async getLatestOpenRegistrationOtpByEmail(email) {
      const clean = String(email ?? '').trim().toLowerCase();
      return db.prepare(
        `SELECT * FROM registration_otps
         WHERE email = ? COLLATE NOCASE AND consumed_at IS NULL
         ORDER BY created_at DESC, id DESC
         LIMIT 1`
      ).get(clean) ?? null;
    },

    async createRegistrationOtp({ email, fullName, role, otpSalt, otpHash, expiresAt, maxAttempts = 5 }) {
      const now = new Date().toISOString();
      const cleanEmail = String(email).trim().toLowerCase();
      const normalizedRole = role === 'admin' ? 'admin' : 'salesman';
      return withImmediateTx(db, () => {
        db.prepare(
          'UPDATE registration_otps SET consumed_at = ? WHERE email = ? COLLATE NOCASE AND consumed_at IS NULL'
        ).run(now, cleanEmail);
        const result = db.prepare(
          `INSERT INTO registration_otps (
             email, full_name, role, otp_salt, otp_hash, expires_at, attempts, max_attempts, consumed_at, last_sent_at, created_at
           ) VALUES (?, ?, ?, ?, ?, ?, 0, ?, NULL, ?, ?)`
        ).run(cleanEmail, fullName ?? null, normalizedRole, otpSalt, otpHash, expiresAt, maxAttempts, now, now);
        return db.prepare('SELECT * FROM registration_otps WHERE id = ?').get(Number(result.lastInsertRowid));
      });
    },

    async incrementRegistrationOtpAttempts(otpId) {
      db.prepare('UPDATE registration_otps SET attempts = attempts + 1 WHERE id = ?').run(Number(otpId));
      return db.prepare('SELECT attempts, max_attempts FROM registration_otps WHERE id = ?').get(Number(otpId)) ?? null;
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
      const now = new Date().toISOString();

      return withImmediateTx(db, () => {
        const otp = db.prepare(
          `SELECT id, email, role, consumed_at, expires_at, attempts, max_attempts
           FROM registration_otps WHERE id = ?`
        ).get(Number(otpId));
        if (!otp || otp.consumed_at || String(otp.email).toLowerCase() !== cleanEmail) {
          throw httpError(409, 'This verification code has already been used. Request a new code.');
        }
        if (new Date(otp.expires_at).getTime() <= Date.now()) {
          throw httpError(401, 'Verification code expired. Please request a new code.');
        }
        if (Number(otp.attempts) >= Number(otp.max_attempts)) {
          throw httpError(429, 'Too many incorrect attempts. Please request a new code.');
        }

        const dupEmail = db.prepare(
          'SELECT id FROM users WHERE email IS NOT NULL AND email = ? COLLATE NOCASE LIMIT 1'
        ).get(cleanEmail);
        if (dupEmail) {
          throw httpError(409, 'An account with this email already exists. Please sign in instead.');
        }

        if (normalizedRole === 'admin') {
          const existingAdmin = db.prepare(
            "SELECT id FROM users WHERE role = 'admin' AND approval_status = 'approved' LIMIT 1"
          ).get();
          if (existingAdmin) {
            throw httpError(409, 'An Admin account already exists. Please sign in using Admin Login.');
          }
        }

        db.prepare(
          'UPDATE registration_otps SET consumed_at = ? WHERE email = ? COLLATE NOCASE AND consumed_at IS NULL'
        ).run(now, cleanEmail);

        let assignedUsername = cleanEmail;
        if (db.prepare('SELECT id FROM users WHERE username = ? COLLATE NOCASE LIMIT 1').get(assignedUsername)) {
          assignedUsername = `${cleanEmail.split('@')[0]}-${Date.now()}`;
        }

        const inserted = db.prepare(
          `INSERT INTO users (
             username, full_name, email, role, approval_status,
             password_salt, password_hash, password_scheme, created_at, updated_at
           ) VALUES (?, ?, ?, ?, 'approved', ?, ?, ?, ?, ?)`
        ).run(
          assignedUsername,
          fullName ?? null,
          cleanEmail,
          normalizedRole,
          passwordSalt,
          passwordHash,
          passwordScheme,
          now,
          now
        );
        return sanitizeUser(db.prepare('SELECT * FROM users WHERE id = ?').get(Number(inserted.lastInsertRowid)));
      });
    },

    async listAreas() {
      return db.prepare('SELECT id, name, updated_at FROM areas ORDER BY name COLLATE NOCASE').all()
        .map((r) => ({ id: Number(r.id), name: r.name, updated_at: r.updated_at ?? null }));
    },

    async saveArea(name, id) {
      const cleanName = String(name ?? '').trim();
      if (!cleanName) throw httpError(400, 'Enter an area name.');
      const now = new Date().toISOString();
      try {
        if (id) {
          const res = db.prepare('UPDATE areas SET name = ?, updated_at = ? WHERE id = ?').run(cleanName, now, Number(id));
          if (Number(res.changes) !== 1) throw httpError(404, 'Area not found.');
          return { id: Number(id), name: cleanName, updated_at: now };
        }
        const res = db.prepare('INSERT INTO areas (name, created_at, updated_at) VALUES (?, ?, ?)').run(cleanName, now, now);
        return { id: Number(res.lastInsertRowid), name: cleanName, updated_at: now };
      } catch (error) {
        if (String(error?.message ?? '').includes('UNIQUE constraint')) {
          throw httpError(409, 'An area with that name already exists.');
        }
        throw error;
      }
    },

    async listDailyVisits() {
      return db.prepare(
        `SELECT dv.visit_date, dv.area_id, a.name AS area_name, dv.updated_at
         FROM daily_visits dv
         JOIN areas a ON a.id = dv.area_id
         ORDER BY dv.visit_date DESC`
      ).all().map((r) => ({
        visit_date: String(r.visit_date).slice(0, 10),
        area_id: Number(r.area_id),
        area_name: r.area_name,
        updated_at: r.updated_at ?? null,
      }));
    },

    async saveDailyVisit({ visitDate, areaId, areaName, updatedAt = null }) {
      const cleanDate = String(visitDate ?? '').trim().slice(0, 10);
      if (!/^\d{4}-\d{2}-\d{2}$/.test(cleanDate)) {
        throw httpError(400, 'Enter a valid visit date (YYYY-MM-DD).');
      }
      let resolvedAreaId = areaId ? Number(areaId) : null;
      if (!resolvedAreaId && areaName) {
        const area = db.prepare('SELECT id FROM areas WHERE name = ? COLLATE NOCASE LIMIT 1').get(String(areaName).trim());
        if (area) resolvedAreaId = Number(area.id);
      }
      if (!resolvedAreaId || !Number.isInteger(resolvedAreaId) || resolvedAreaId < 1) {
        throw httpError(400, 'Select a valid area.');
      }
      const areaRow = db.prepare('SELECT id, name FROM areas WHERE id = ? LIMIT 1').get(resolvedAreaId);
      if (!areaRow) throw httpError(404, 'Area not found.');
      const now = new Date().toISOString();
      const incomingMs = parseIsoMs(updatedAt);
      const existing = db.prepare('SELECT updated_at FROM daily_visits WHERE visit_date = ?').get(cleanDate);
      const existingMs = existing ? parseIsoMs(existing.updated_at) : null;
      const effectiveUpdatedAt = incomingMs !== null ? new Date(incomingMs).toISOString() : now;
      if (!existing || existingMs === null || incomingMs === null || incomingMs >= existingMs) {
        db.prepare(
          `INSERT INTO daily_visits (visit_date, area_id, updated_at)
           VALUES (?, ?, ?)
           ON CONFLICT(visit_date) DO UPDATE SET area_id = excluded.area_id, updated_at = excluded.updated_at`
        ).run(cleanDate, resolvedAreaId, effectiveUpdatedAt);
      }
      const saved = db.prepare(
        `SELECT dv.visit_date, dv.area_id, a.name AS area_name, dv.updated_at
         FROM daily_visits dv JOIN areas a ON a.id = dv.area_id WHERE dv.visit_date = ?`
      ).get(cleanDate);
      return {
        visit_date: String(saved.visit_date).slice(0, 10),
        area_id: Number(saved.area_id),
        area_name: saved.area_name,
        updated_at: saved.updated_at ?? null,
      };
    },

    async listShops({ search = '', areaId = null } = {}) {
      const q = `%${String(search).trim()}%`;
      return db.prepare(
        `SELECT s.id, s.name, s.owner_name, s.mobile, s.area_id, a.name AS area_name, s.address, s.updated_at
         FROM shops s JOIN areas a ON a.id = s.area_id
         WHERE (? IS NULL OR s.area_id = ?)
           AND (s.name LIKE ? OR COALESCE(s.owner_name, '') LIKE ? OR COALESCE(s.mobile, '') LIKE ?)
         ORDER BY s.name COLLATE NOCASE`
      ).all(areaId, areaId, q, q, q)
        .map((r) => ({ ...r, id: Number(r.id), area_id: Number(r.area_id), updated_at: r.updated_at ?? null }));
    },

    async getShop(id) {
      return getShopSync(db, id);
    },

    async saveShop(input, userId, id) {
      const name = String(input.name ?? '').trim();
      const areaId = Number(input.area_id);
      if (!name) throw httpError(400, 'Enter a shop name.');
      if (!Number.isInteger(areaId) || areaId < 1) throw httpError(400, 'Select a valid area.');
      const now = new Date().toISOString();
      try {
        if (id) {
          const res = db.prepare(
            `UPDATE shops
             SET name = ?, owner_name = ?, mobile = ?, area_id = ?, address = ?, updated_at = ?
             WHERE id = ?`
          ).run(name, input.owner_name?.trim() || null, input.mobile?.trim() || null, areaId, input.address?.trim() || null, now, Number(id));
          if (Number(res.changes) !== 1) throw httpError(404, 'Shop not found.');
          return getShopSync(db, id);
        }
        const res = db.prepare(
          `INSERT INTO shops (name, owner_name, mobile, area_id, address, created_by_user_id, created_at, updated_at)
           VALUES (?, ?, ?, ?, ?, ?, ?, ?)`
        ).run(name, input.owner_name?.trim() || null, input.mobile?.trim() || null, areaId, input.address?.trim() || null, Number(userId), now, now);
        return getShopSync(db, Number(res.lastInsertRowid));
      } catch (error) {
        if (String(error?.message ?? '').includes('UNIQUE constraint')) {
          throw httpError(409, 'A shop with that name already exists in this area.');
        }
        throw error;
      }
    },

    async listProducts({ includeArchived = false } = {}) {
      return db.prepare(
        `SELECT id, name, code, unit, price, is_active, updated_at
         FROM products
         WHERE (? = 1 OR is_active = 1)
         ORDER BY is_active DESC, name COLLATE NOCASE`
      ).all(includeArchived ? 1 : 0)
        .map((r) => ({
          id: Number(r.id),
          name: r.name,
          code: r.code,
          unit: r.unit,
          price: toNumberOrNull(r.price),
          is_active: Number(r.is_active) ? 1 : 0,
          updated_at: r.updated_at ?? null,
        }));
    },

    async saveProduct(input, id) {
      const name = String(input.name ?? '').trim();
      const code = String(input.code ?? '').trim() || `P-${Date.now()}-${Math.floor(Math.random() * 1_000_000)}`;
      const unit = String(input.unit ?? '').trim() || 'piece';
      const price = input.price === null || input.price === undefined || input.price === '' ? null : Number(input.price);
      if (!name) throw httpError(400, 'Enter a product name.');
      if (price !== null && (!Number.isFinite(price) || price < 0)) throw httpError(400, 'Enter a valid price.');
      const now = new Date().toISOString();
      const isActive = input.is_active === undefined ? 1 : (input.is_active ? 1 : 0);
      try {
        if (id) {
          const res = db.prepare(
            `UPDATE products SET name = ?, code = ?, unit = ?, price = ?, is_active = ?, updated_at = ?
             WHERE id = ?`
          ).run(name, code, unit, price, isActive, now, Number(id));
          if (Number(res.changes) !== 1) throw httpError(404, 'Product not found.');
          return { id: Number(id), name, code, unit, price, is_active: isActive, updated_at: now };
        }
        const res = db.prepare(
          `INSERT INTO products (name, code, unit, price, is_active, created_at, updated_at)
           VALUES (?, ?, ?, ?, ?, ?, ?)`
        ).run(name, code, unit, price, isActive, now, now);
        return { id: Number(res.lastInsertRowid), name, code, unit, price, is_active: isActive, updated_at: now };
      } catch (error) {
        if (String(error?.message ?? '').includes('UNIQUE constraint')) {
          throw httpError(409, 'A product with that code already exists.');
        }
        throw error;
      }
    },

    async archiveProduct(id) {
      const res = db.prepare('UPDATE products SET is_active = 0, updated_at = ? WHERE id = ?').run(
        new Date().toISOString(),
        Number(id)
      );
      if (Number(res.changes) !== 1) throw httpError(404, 'Product not found.');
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
      return withImmediateTx(db, () => {
        // Idempotent retry: if this client-generated order_number already exists, return it unchanged.
        if (cleanOrderNumber) {
          const existingOrder = db.prepare('SELECT id FROM orders WHERE order_number = ? LIMIT 1').get(cleanOrderNumber);
          if (existingOrder) {
            return getOrderSync(db, Number(existingOrder.id));
          }
        }
        const shop = db.prepare('SELECT id, area_id FROM shops WHERE id = ?').get(Number(shopId));
        if (!shop) throw httpError(404, 'The selected shop no longer exists.');
        const now = new Date().toISOString();
        const effectiveCreatedAt = parseIsoMs(createdAt) !== null ? new Date(parseIsoMs(createdAt)).toISOString() : now;
        const suffix = Math.floor(Math.random() * 1_000_000).toString().padStart(6, '0');
        const assignedOrderNumber = cleanOrderNumber || `PO-${cleanDate.replaceAll('-', '')}-${Date.now()}-${suffix}`;
        const orderRes = db.prepare(
          `INSERT INTO orders (
             order_number, created_at, order_date, area_id, shop_id, total_amount, remarks,
             created_by_user_id, updated_by_user_id, updated_at
           ) VALUES (?, ?, ?, ?, ?, NULL, ?, ?, ?, ?)`
        ).run(assignedOrderNumber, effectiveCreatedAt, cleanDate, shop.area_id, shop.id, String(remarks ?? '').trim() || null, Number(createdByUserId), Number(createdByUserId), now);
        const orderId = Number(orderRes.lastInsertRowid);

        db.prepare(
          `INSERT INTO daily_visits (visit_date, area_id, updated_at)
           VALUES (?, ?, ?)
           ON CONFLICT(visit_date) DO UPDATE SET area_id = excluded.area_id, updated_at = excluded.updated_at`
        ).run(cleanDate, shop.area_id, now);

        let totalAmount = 0;
        for (const draft of items) {
          const qty = Number(draft.quantity ?? 0);
          const freeQty = Number(draft.freeQuantity ?? 0);
          if (!Number.isFinite(qty) || qty < 0 || !Number.isFinite(freeQty) || freeQty < 0) {
            throw httpError(400, 'Quantities must be valid numbers of zero or more.');
          }
          if (qty === 0 && freeQty === 0) continue;

          const product = db.prepare('SELECT * FROM products WHERE id = ? AND is_active = 1').get(Number(draft.productId));
          if (!product) throw httpError(400, 'A selected product is no longer available.');
          const unitPrice = toNumberOrNull(product.price);
          const lineTotal = qty === 0 ? 0 : unitPrice === null ? null : unitPrice * qty;
          if (lineTotal === null) totalAmount = null;
          else if (totalAmount !== null) totalAmount += lineTotal;

          db.prepare(
            `INSERT INTO order_items (order_id, product_id, product_name, product_code, unit, quantity, free_quantity, unit_price, line_total)
             VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`
          ).run(orderId, product.id, product.name, product.code, product.unit, qty, freeQty, unitPrice, lineTotal);
        }

        db.prepare('UPDATE orders SET total_amount = ? WHERE id = ?').run(totalAmount, orderId);
        return getOrderSync(db, orderId);
      });
    },

    async getOrderByNumber(orderNumber) {
      const clean = String(orderNumber ?? '').trim();
      if (!clean) return null;
      const row = db.prepare('SELECT id FROM orders WHERE order_number = ? LIMIT 1').get(clean);
      return row ? getOrderSync(db, Number(row.id)) : null;
    },

    async updateOrder(orderId, { items, remarks, updatedByUserId, clientUpdatedAt = null }) {
      if (!Array.isArray(items) || !items.length) {
        throw httpError(400, 'Add at least one product with a quantity.');
      }
      return withImmediateTx(db, () => {
        const existing = db.prepare('SELECT id, updated_at FROM orders WHERE id = ?').get(Number(orderId));
        if (!existing) throw httpError(404, 'Order not found.');

        const clientMs = parseIsoMs(clientUpdatedAt);
        const existingMs = parseIsoMs(existing.updated_at);
        if (clientMs !== null && existingMs !== null && existingMs > clientMs) {
          const conflictError = httpError(
            409,
            'A newer version of this order exists on the server. Sync latest changes before editing.'
          );
          conflictError.conflict = true;
          conflictError.order = getOrderSync(db, Number(orderId));
          throw conflictError;
        }

        const prevItems = db.prepare('SELECT * FROM order_items WHERE order_id = ?').all(Number(orderId));
        const prevByProduct = new Map(prevItems.map((row) => [Number(row.product_id), row]));
        db.prepare('DELETE FROM order_items WHERE order_id = ?').run(Number(orderId));

        let totalAmount = 0;
        for (const draft of items) {
          const qty = Number(draft.quantity ?? 0);
          const freeQty = Number(draft.freeQuantity ?? 0);
          if (!Number.isFinite(qty) || qty < 0 || !Number.isFinite(freeQty) || freeQty < 0) {
            throw httpError(400, 'Quantities must be valid numbers of zero or more.');
          }
          if (qty === 0 && freeQty === 0) continue;

          const prior = prevByProduct.get(Number(draft.productId));
          const product = db.prepare('SELECT * FROM products WHERE id = ?').get(Number(draft.productId));
          if (!product && !prior) throw httpError(400, 'A selected product is no longer available.');

          const productName = prior ? prior.product_name : product.name;
          const productCode = prior ? prior.product_code : product.code;
          const unit = prior ? prior.unit : product.unit;
          const unitPrice = prior ? toNumberOrNull(prior.unit_price) : toNumberOrNull(product.price);
          const lineTotal = qty === 0 ? 0 : unitPrice === null ? null : unitPrice * qty;
          if (lineTotal === null) totalAmount = null;
          else if (totalAmount !== null) totalAmount += lineTotal;

          db.prepare(
            `INSERT INTO order_items (order_id, product_id, product_name, product_code, unit, quantity, free_quantity, unit_price, line_total)
             VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`
          ).run(Number(orderId), Number(draft.productId), productName, productCode, unit, qty, freeQty, unitPrice, lineTotal);
        }

        const now = new Date().toISOString();
        db.prepare(
          'UPDATE orders SET total_amount = ?, remarks = ?, updated_by_user_id = ?, updated_at = ? WHERE id = ?'
        ).run(totalAmount, String(remarks ?? '').trim() || null, Number(updatedByUserId), now, Number(orderId));
        return getOrderSync(db, Number(orderId));
      });
    },

    async countOrders({ date = null, shopId = null } = {}) {
      const row = db.prepare(
        `SELECT COUNT(*) AS total FROM orders o
         WHERE (? IS NULL OR o.order_date = ?)
           AND (? IS NULL OR o.shop_id = ?)`
      ).get(date, date, shopId, shopId);
      return Number(row?.total ?? 0);
    },

    async listOrders({ date = null, shopId = null, limit = 100, offset = 0 } = {}) {
      const safeLimit = Math.min(Math.max(Number(limit) || 100, 1), 500);
      const safeOffset = Math.max(Math.floor(Number(offset) || 0), 0);
      const rows = db.prepare(
        `SELECT o.id, o.order_number, o.created_at, o.order_date, o.area_id, a.name AS area_name,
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
         WHERE (? IS NULL OR o.order_date = ?)
           AND (? IS NULL OR o.shop_id = ?)
         GROUP BY o.id
         ORDER BY o.created_at DESC, o.id DESC
         LIMIT ? OFFSET ?`
      ).all(date, date, shopId, shopId, safeLimit, safeOffset);
      return rows.map(mapOrderRow);
    },

    async getOrder(id) {
      return getOrderSync(db, id);
    },

    async listSalesmanActivity() {
      return db.prepare(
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
         ORDER BY order_count DESC, u.username COLLATE NOCASE`
      ).all().map((r) => ({
        user_id: Number(r.user_id),
        username: r.username,
        full_name: r.full_name ?? null,
        email: r.email ?? null,
        order_count: Number(r.order_count ?? 0),
        total_quantity: Number(r.total_quantity ?? 0),
        total_amount: toNumberOrNull(r.total_amount),
        last_order_at: r.last_order_at ?? null,
      }));
    },

    async getDashboardSummary(date) {
      const r = db.prepare(
        `SELECT COUNT(DISTINCT o.id) AS order_count,
          COUNT(DISTINCT o.shop_id) AS shop_count,
          COALESCE(SUM(oi.quantity), 0) AS product_quantity
         FROM orders o LEFT JOIN order_items oi ON oi.order_id = o.id
         WHERE o.order_date = ?`
      ).get(String(date));
      return {
        order_count: Number(r?.order_count ?? 0),
        shop_count: Number(r?.shop_count ?? 0),
        product_quantity: Number(r?.product_quantity ?? 0),
      };
    },

    async getCombinedProducts(date) {
      return db.prepare(
        `SELECT oi.product_id, MAX(oi.product_name) AS product_name,
          MAX(oi.product_code) AS product_code, MAX(oi.unit) AS unit,
          SUM(oi.quantity) AS combined_quantity, SUM(oi.free_quantity) AS combined_free_quantity,
          COUNT(DISTINCT o.shop_id) AS shop_count,
          CASE WHEN COUNT(oi.line_total) = COUNT(*) THEN SUM(oi.line_total) ELSE NULL END AS combined_amount
         FROM order_items oi JOIN orders o ON o.id = oi.order_id
         WHERE o.order_date = ?
         GROUP BY oi.product_id
         ORDER BY MAX(oi.product_name) COLLATE NOCASE`
      ).all(String(date)).map((r) => ({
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
      const now = new Date().toISOString();
      withImmediateTx(db, () => {
        const areaIdByName = new Map();
        for (const existingArea of db.prepare('SELECT id, name FROM areas').all()) {
          areaIdByName.set(String(existingArea.name).trim().toLowerCase(), Number(existingArea.id));
        }
        for (const area of snapshot.areas ?? []) {
          const name = String(area.name ?? '').trim();
          if (!name) continue;
          let row = db.prepare('SELECT id FROM areas WHERE name = ? COLLATE NOCASE').get(name);
          if (!row) {
            const res = db.prepare('INSERT INTO areas (name, created_at, updated_at) VALUES (?, ?, ?)').run(name, now, area.updated_at || now);
            row = { id: Number(res.lastInsertRowid) };
          }
          areaIdByName.set(name.toLowerCase(), Number(row.id));
          counts.areas += 1;
        }

        const productIdByCode = new Map();
        for (const existingProd of db.prepare('SELECT id, code FROM products').all()) {
          productIdByCode.set(String(existingProd.code).trim().toLowerCase(), Number(existingProd.id));
        }
        for (const product of snapshot.products ?? []) {
          const code = String(product.code ?? '').trim();
          const name = String(product.name ?? '').trim();
          if (!code || !name) continue;
          const existing = db.prepare('SELECT id, updated_at FROM products WHERE code = ? COLLATE NOCASE').get(code);
          const incomingMs = parseIsoMs(product.updated_at);
          if (existing) {
            const existingMs = parseIsoMs(existing.updated_at);
            const shouldUpdate = incomingMs === null || existingMs === null || incomingMs >= existingMs;
            if (shouldUpdate) {
              db.prepare(
                'UPDATE products SET name = ?, unit = ?, price = ?, is_active = ?, updated_at = ? WHERE id = ?'
              ).run(name, product.unit || 'piece', toNumberOrNull(product.price), product.is_active ? 1 : 0, incomingMs !== null ? new Date(incomingMs).toISOString() : now, Number(existing.id));
            }
            productIdByCode.set(code.toLowerCase(), Number(existing.id));
          } else {
            const res = db.prepare(
              'INSERT INTO products (name, code, unit, price, is_active, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?, ?)'
            ).run(name, code, product.unit || 'piece', toNumberOrNull(product.price), product.is_active ? 1 : 0, now, incomingMs !== null ? new Date(incomingMs).toISOString() : now);
            productIdByCode.set(code.toLowerCase(), Number(res.lastInsertRowid));
          }
          counts.products += 1;
        }

        const shopIdByKey = new Map();
        for (const existingShop of db.prepare(
          'SELECT s.id, s.name, a.name AS area_name FROM shops s JOIN areas a ON a.id = s.area_id'
        ).all()) {
          shopIdByKey.set(
            `${String(existingShop.name).trim().toLowerCase()}::${String(existingShop.area_name).trim().toLowerCase()}`,
            Number(existingShop.id)
          );
        }
        for (const shop of snapshot.shops ?? []) {
          const name = String(shop.name ?? '').trim();
          const areaName = String(shop.area_name ?? '').trim().toLowerCase();
          const areaId = areaIdByName.get(areaName);
          if (!name || !areaId) continue;
          const existing = db.prepare('SELECT id, updated_at FROM shops WHERE name = ? COLLATE NOCASE AND area_id = ?').get(name, areaId);
          const incomingMs = parseIsoMs(shop.updated_at);
          if (existing) {
            const existingMs = parseIsoMs(existing.updated_at);
            const shouldUpdate = incomingMs === null || existingMs === null || incomingMs >= existingMs;
            if (shouldUpdate) {
              db.prepare(
                `UPDATE shops SET owner_name = COALESCE(?, owner_name), mobile = COALESCE(?, mobile),
                 address = COALESCE(?, address), updated_at = ? WHERE id = ?`
              ).run(shop.owner_name ?? null, shop.mobile ?? null, shop.address ?? null, incomingMs !== null ? new Date(incomingMs).toISOString() : now, Number(existing.id));
            }
            shopIdByKey.set(`${name.toLowerCase()}::${areaName}`, Number(existing.id));
          } else {
            const res = db.prepare(
              'INSERT INTO shops (name, owner_name, mobile, area_id, address, created_by_user_id, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?)'
            ).run(name, shop.owner_name ?? null, shop.mobile ?? null, areaId, shop.address ?? null, Number(actorUserId), now, incomingMs !== null ? new Date(incomingMs).toISOString() : now);
            shopIdByKey.set(`${name.toLowerCase()}::${areaName}`, Number(res.lastInsertRowid));
          }
          counts.shops += 1;
        }

        for (const visit of snapshot.daily_visits ?? []) {
          const visitDate = String(visit.visit_date ?? '').trim().slice(0, 10);
          if (!/^\d{4}-\d{2}-\d{2}$/.test(visitDate)) continue;
          const areaName = String(visit.area_name ?? '').trim().toLowerCase();
          const areaId = areaIdByName.get(areaName) ?? (visit.area_id ? Number(visit.area_id) : null);
          if (!areaId) continue;
          const existing = db.prepare('SELECT updated_at FROM daily_visits WHERE visit_date = ?').get(visitDate);
          const incomingMs = parseIsoMs(visit.updated_at);
          const existingMs = existing ? parseIsoMs(existing.updated_at) : null;
          if (!existing || existingMs === null || incomingMs === null || incomingMs > existingMs) {
            db.prepare(
              `INSERT INTO daily_visits (visit_date, area_id, updated_at)
               VALUES (?, ?, ?)
               ON CONFLICT(visit_date) DO UPDATE SET area_id = excluded.area_id, updated_at = excluded.updated_at`
            ).run(visitDate, areaId, incomingMs !== null ? new Date(incomingMs).toISOString() : now);
            counts.daily_visits += 1;
          }
        }

        for (const order of snapshot.orders ?? []) {
          const orderNumber = String(order.order_number ?? '').trim();
          const areaName = String(order.area_name ?? '').trim().toLowerCase();
          const shopKey = `${String(order.shop_name ?? '').trim().toLowerCase()}::${areaName}`;
          const areaId = areaIdByName.get(areaName);
          const shopId = shopIdByKey.get(shopKey);
          if (!orderNumber || !areaId || !shopId) continue;

          const existing = db.prepare(
            'SELECT id, updated_at, created_by_user_id FROM orders WHERE order_number = ?'
          ).get(orderNumber);
          const incomingUpdatedAt = order.updated_at || order.created_at || now;
          const incomingMs = parseIsoMs(incomingUpdatedAt) ?? Date.now();
          const createdById = resolveUserIdByEmailSync(db, order.created_by_email, actorUserId);
          const updatedById = resolveUserIdByEmailSync(db, order.updated_by_email, actorUserId);

          if (existing) {
            const existingMs = parseIsoMs(existing.updated_at);
            // Stale overwrite protection: only update when incoming updated_at is strictly newer.
            if (existingMs !== null && incomingMs <= existingMs) {
              continue;
            }
            const existingId = Number(existing.id);
            db.prepare(
              `UPDATE orders
               SET total_amount = ?, remarks = ?, updated_by_user_id = ?, updated_at = ?
               WHERE id = ?`
            ).run(
              toNumberOrNull(order.total_amount),
              order.remarks ?? null,
              updatedById,
              new Date(incomingMs).toISOString(),
              existingId
            );
            db.prepare('DELETE FROM order_items WHERE order_id = ?').run(existingId);
            for (const item of order.items ?? []) {
              const productId = productIdByCode.get(String(item.product_code ?? '').trim().toLowerCase());
              if (!productId) continue;
              db.prepare(
                `INSERT OR REPLACE INTO order_items (order_id, product_id, product_name, product_code, unit, quantity, free_quantity, unit_price, line_total)
                 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`
              ).run(existingId, productId, item.product_name, item.product_code, item.unit, Number(item.quantity ?? 0), Number(item.free_quantity ?? 0), toNumberOrNull(item.unit_price), toNumberOrNull(item.line_total));
            }
            counts.ordersUpdated += 1;
            continue;
          }

          const oRes = db.prepare(
            `INSERT INTO orders (order_number, created_at, order_date, area_id, shop_id, total_amount, remarks, created_by_user_id, updated_by_user_id, updated_at)
             VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`
          ).run(
            orderNumber,
            order.created_at || now,
            order.order_date,
            areaId,
            shopId,
            toNumberOrNull(order.total_amount),
            order.remarks ?? null,
            createdById,
            updatedById,
            new Date(incomingMs).toISOString()
          );
          const orderId = Number(oRes.lastInsertRowid);

          for (const item of order.items ?? []) {
            const productId = productIdByCode.get(String(item.product_code ?? '').trim().toLowerCase());
            if (!productId) continue;
            db.prepare(
              `INSERT OR IGNORE INTO order_items (order_id, product_id, product_name, product_code, unit, quantity, free_quantity, unit_price, line_total)
               VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`
            ).run(orderId, productId, item.product_name, item.product_code, item.unit, Number(item.quantity ?? 0), Number(item.free_quantity ?? 0), toNumberOrNull(item.unit_price), toNumberOrNull(item.line_total));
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
        const details = getOrderSync(db, summary.id);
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
