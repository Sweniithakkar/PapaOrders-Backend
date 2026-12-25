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

function sanitizeUser(row) {
  if (!row) return null;
  return {
    id: Number(row.id),
    username: row.username,
    fullName: row.full_name ?? null,
    email: row.email ?? null,
    role: row.role,
    approvalStatus: row.approval_status,
    createdAt: row.created_at,
    updatedAt: row.updated_at,
  };
}

function mapOrderRow(row) {
  return {
    id: Number(row.id),
    order_number: row.order_number,
    created_at: row.created_at instanceof Date ? row.created_at.toISOString() : String(row.created_at),
    order_date: row.order_date instanceof Date ? row.order_date.toISOString().slice(0, 10) : String(row.order_date).slice(0, 10),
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
    updated_by_user_id: toNumberOrNull(row.updated_by_user_id),
    updated_by_name: row.updated_by_name ?? null,
    updated_at: row.updated_at instanceof Date ? row.updated_at.toISOString() : (row.updated_at ?? null),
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

        try {
          const res = await client.query(
            `INSERT INTO users (username, full_name, email, role, approval_status, password_salt, password_hash, password_scheme)
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8)
             RETURNING *`,
            [username, fullName ?? null, email, normalizedRole, approvalStatus, passwordSalt, passwordHash, passwordScheme]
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

        const res = await client.query(
          `INSERT INTO users (username, full_name, email, role, approval_status, password_salt, password_hash, password_scheme)
           VALUES ($1, $2, $3, $4, 'approved', $5, $6, $7)
           RETURNING *`,
          [cleanEmail, fullName ?? null, cleanEmail, normalizedRole, passwordSalt, passwordHash, passwordScheme]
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
      const res = await pool.query('SELECT id, name FROM areas ORDER BY LOWER(name)');
      return res.rows.map((r) => ({ id: Number(r.id), name: r.name }));
    },

    async saveArea(name, id) {
      const cleanName = String(name ?? '').trim();
      if (!cleanName) throw httpError(400, 'Enter an area name.');
      try {
        if (id) {
          const res = await pool.query(
            'UPDATE areas SET name = $1, updated_at = NOW() WHERE id = $2 RETURNING id, name',
            [cleanName, id]
          );
          if (res.rowCount !== 1) throw httpError(404, 'Area not found.');
          return { id: Number(res.rows[0].id), name: res.rows[0].name };
        }
        const res = await pool.query(
          'INSERT INTO areas (name) VALUES ($1) RETURNING id, name',
          [cleanName]
        );
        return { id: Number(res.rows[0].id), name: res.rows[0].name };
      } catch (error) {
        if (error?.code === '23505') throw httpError(409, 'An area with that name already exists.');
        throw error;
      }
    },

    async listShops({ search = '', areaId = null } = {}) {
      const q = `%${String(search).trim()}%`;
      const res = await pool.query(
        `SELECT s.id, s.name, s.owner_name, s.mobile, s.area_id, a.name AS area_name, s.address
         FROM shops s JOIN areas a ON a.id = s.area_id
         WHERE ($1::bigint IS NULL OR s.area_id = $1::bigint)
           AND (s.name ILIKE $2 OR COALESCE(s.owner_name, '') ILIKE $2 OR COALESCE(s.mobile, '') ILIKE $2)
         ORDER BY LOWER(s.name)`,
        [areaId, q]
      );
      return res.rows.map((r) => ({ ...r, id: Number(r.id), area_id: Number(r.area_id) }));
    },

    async getShop(id) {
      const res = await pool.query(
        `SELECT s.id, s.name, s.owner_name, s.mobile, s.area_id, a.name AS area_name, s.address
         FROM shops s JOIN areas a ON a.id = s.area_id WHERE s.id = $1 LIMIT 1`,
        [id]
      );
      const r = res.rows[0];
      return r ? { ...r, id: Number(r.id), area_id: Number(r.area_id) } : null;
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
        `SELECT id, name, code, unit, price, is_active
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
      }));
    },

    async saveProduct(input, id) {
      const name = String(input.name ?? '').trim();
      const code = String(input.code ?? '').trim() || `P-${Date.now()}-${Math.floor(Math.random() * 1_000_000)}`;
      const unit = String(input.unit ?? '').trim() || 'piece';
      const price = input.price === null || input.price === undefined || input.price === '' ? null : Number(input.price);
      if (!name) throw httpError(400, 'Enter a product name.');
      if (price !== null && (!Number.isFinite(price) || price < 0)) throw httpError(400, 'Enter a valid price.');
      try {
        if (id) {
          const res = await pool.query(
            `UPDATE products SET name = $1, code = $2, unit = $3, price = $4, is_active = TRUE, updated_at = NOW()
             WHERE id = $5 RETURNING id, name, code, unit, price, is_active`,
            [name, code, unit, price, id]
          );
          if (res.rowCount !== 1) throw httpError(404, 'Product not found.');
          const r = res.rows[0];
          return { ...r, id: Number(r.id), price: toNumberOrNull(r.price), is_active: r.is_active ? 1 : 0 };
        }
        const res = await pool.query(
          `INSERT INTO products (name, code, unit, price)
           VALUES ($1, $2, $3, $4) RETURNING id, name, code, unit, price, is_active`,
          [name, code, unit, price]
        );
        const r = res.rows[0];
        return { ...r, id: Number(r.id), price: toNumberOrNull(r.price), is_active: r.is_active ? 1 : 0 };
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

    async createOrder({ shopId, date, items, remarks, createdByUserId }) {
      if (!Array.isArray(items) || !items.length) {
        throw httpError(400, 'Add at least one product with a quantity.');
      }
      return withTx(pool, async (client) => {
        const shopRes = await client.query('SELECT id, area_id FROM shops WHERE id = $1', [shopId]);
        const shop = shopRes.rows[0];
        if (!shop) throw httpError(404, 'The selected shop no longer exists.');

        const suffix = Math.floor(Math.random() * 1_000_000).toString().padStart(6, '0');
        const orderNumber = `PO-${String(date).replaceAll('-', '')}-${Date.now()}-${suffix}`;
        const orderRes = await client.query(
          `INSERT INTO orders (order_number, order_date, area_id, shop_id, total_amount, remarks, created_by_user_id, updated_by_user_id)
           VALUES ($1, $2, $3, $4, NULL, $5, $6, $6) RETURNING id`,
          [orderNumber, date, shop.area_id, shop.id, String(remarks ?? '').trim() || null, createdByUserId]
        );
        const orderId = Number(orderRes.rows[0].id);

        await client.query(
          `INSERT INTO daily_visits (visit_date, area_id, updated_at)
           VALUES ($1, $2, NOW())
           ON CONFLICT (visit_date) DO UPDATE SET area_id = EXCLUDED.area_id, updated_at = NOW()`,
          [date, shop.area_id]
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

    async updateOrder(orderId, { items, remarks, updatedByUserId }) {
      if (!Array.isArray(items) || !items.length) {
        throw httpError(400, 'Add at least one product with a quantity.');
      }
      return withTx(pool, async (client) => {
        const exists = await client.query('SELECT id FROM orders WHERE id = $1', [orderId]);
        if (exists.rowCount !== 1) throw httpError(404, 'Order not found.');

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

    async listOrders({ date = null, shopId = null, limit = 100 } = {}) {
      const res = await pool.query(
        `SELECT o.id, o.order_number, o.created_at, o.order_date, o.area_id, a.name AS area_name,
          o.shop_id, s.name AS shop_name, COUNT(oi.id) AS item_count,
          COALESCE(SUM(oi.quantity), 0) AS total_quantity,
          COALESCE(SUM(oi.free_quantity), 0) AS total_free_quantity,
          o.total_amount, o.remarks, o.created_by_user_id,
          COALESCE(cu.full_name, cu.username) AS created_by_name,
          o.updated_by_user_id,
          COALESCE(uu.full_name, uu.username) AS updated_by_name,
          o.updated_at
         FROM orders o
         JOIN shops s ON s.id = o.shop_id
         JOIN areas a ON a.id = o.area_id
         LEFT JOIN users cu ON cu.id = o.created_by_user_id
         LEFT JOIN users uu ON uu.id = o.updated_by_user_id
         LEFT JOIN order_items oi ON oi.order_id = o.id
         WHERE ($1::date IS NULL OR o.order_date = $1::date)
           AND ($2::bigint IS NULL OR o.shop_id = $2::bigint)
         GROUP BY o.id, a.name, s.name, cu.full_name, cu.username, uu.full_name, uu.username
         ORDER BY o.created_at DESC
         LIMIT $3`,
        [date, shopId, Math.min(Math.max(Number(limit) || 100, 1), 500)]
      );
      return res.rows.map(mapOrderRow);
    },

    async getOrder(id, runner = pool) {
      const res = await runner.query(
        `SELECT o.id, o.order_number, o.created_at, o.order_date, o.area_id, a.name AS area_name,
          o.shop_id, s.name AS shop_name, COUNT(oi.id) AS item_count,
          COALESCE(SUM(oi.quantity), 0) AS total_quantity,
          COALESCE(SUM(oi.free_quantity), 0) AS total_free_quantity,
          o.total_amount, o.remarks, o.created_by_user_id,
          COALESCE(cu.full_name, cu.username) AS created_by_name,
          o.updated_by_user_id,
          COALESCE(uu.full_name, uu.username) AS updated_by_name,
          o.updated_at
         FROM orders o
         JOIN shops s ON s.id = o.shop_id
         JOIN areas a ON a.id = o.area_id
         LEFT JOIN users cu ON cu.id = o.created_by_user_id
         LEFT JOIN users uu ON uu.id = o.updated_by_user_id
         LEFT JOIN order_items oi ON oi.order_id = o.id
         WHERE o.id = $1
         GROUP BY o.id, a.name, s.name, cu.full_name, cu.username, uu.full_name, uu.username`,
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
      const counts = { areas: 0, products: 0, shops: 0, orders: 0 };
      await withTx(pool, async (client) => {
        const areaIdByName = new Map();
        for (const area of snapshot.areas ?? []) {
          const name = String(area.name ?? '').trim();
          if (!name) continue;
          const res = await client.query(
            `INSERT INTO areas (name) VALUES ($1)
             ON CONFLICT ((LOWER(name))) DO UPDATE SET updated_at = NOW()
             RETURNING id`,
            [name]
          );
          areaIdByName.set(name.toLowerCase(), Number(res.rows[0].id));
          counts.areas += 1;
        }

        const productIdByCode = new Map();
        for (const product of snapshot.products ?? []) {
          const code = String(product.code ?? '').trim();
          const name = String(product.name ?? '').trim();
          if (!code || !name) continue;
          const res = await client.query(
            `INSERT INTO products (name, code, unit, price, is_active)
             VALUES ($1, $2, $3, $4, $5)
             ON CONFLICT ((LOWER(code))) DO UPDATE
               SET name = EXCLUDED.name, unit = EXCLUDED.unit, price = EXCLUDED.price,
                   is_active = EXCLUDED.is_active, updated_at = NOW()
             RETURNING id`,
            [name, code, product.unit || 'piece', toNumberOrNull(product.price), Boolean(product.is_active)]
          );
          productIdByCode.set(code.toLowerCase(), Number(res.rows[0].id));
          counts.products += 1;
        }

        const shopIdByKey = new Map();
        for (const shop of snapshot.shops ?? []) {
          const name = String(shop.name ?? '').trim();
          const areaName = String(shop.area_name ?? '').trim().toLowerCase();
          const areaId = areaIdByName.get(areaName);
          if (!name || !areaId) continue;
          const res = await client.query(
            `INSERT INTO shops (name, owner_name, mobile, area_id, address, created_by_user_id)
             VALUES ($1, $2, $3, $4, $5, $6)
             ON CONFLICT ((LOWER(name)), area_id) DO UPDATE
               SET owner_name = COALESCE(EXCLUDED.owner_name, shops.owner_name),
                   mobile = COALESCE(EXCLUDED.mobile, shops.mobile),
                   address = COALESCE(EXCLUDED.address, shops.address),
                   updated_at = NOW()
             RETURNING id`,
            [name, shop.owner_name ?? null, shop.mobile ?? null, areaId, shop.address ?? null, actorUserId]
          );
          shopIdByKey.set(`${name.toLowerCase()}::${areaName}`, Number(res.rows[0].id));
          counts.shops += 1;
        }

        for (const order of snapshot.orders ?? []) {
          const orderNumber = String(order.order_number ?? '').trim();
          const areaName = String(order.area_name ?? '').trim().toLowerCase();
          const shopKey = `${String(order.shop_name ?? '').trim().toLowerCase()}::${areaName}`;
          const areaId = areaIdByName.get(areaName);
          const shopId = shopIdByKey.get(shopKey);
          if (!orderNumber || !areaId || !shopId) continue;

          const existing = await client.query(
            'SELECT id FROM orders WHERE order_number = $1 LIMIT 1',
            [orderNumber]
          );
          if (existing.rowCount > 0) continue;

          const oRes = await client.query(
            `INSERT INTO orders (order_number, created_at, order_date, area_id, shop_id, total_amount, remarks, created_by_user_id, updated_by_user_id)
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $8) RETURNING id`,
            [
              orderNumber,
              order.created_at || new Date().toISOString(),
              order.order_date,
              areaId,
              shopId,
              toNumberOrNull(order.total_amount),
              order.remarks ?? null,
              actorUserId,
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

    async pullSnapshot() {
      const [areas, shops, products, orderSummaries] = await Promise.all([
        this.listAreas(),
        this.listShops(),
        this.listProducts({ includeArchived: true }),
        this.listOrders({ limit: 500 }),
      ]);
      const orders = [];
      for (const summary of orderSummaries) {
        const details = await this.getOrder(summary.id);
        if (details) orders.push(details);
      }
      return { areas, shops, products, orders };
    },
  };
}
