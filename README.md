# PapaOrders Backend

Standalone Node.js API server for **PapaOrders** featuring:
- **Central SQLite persistence** (built-in `node:sqlite`, WAL mode, foreign keys, `BEGIN IMMEDIATE` atomic transactions — optional PostgreSQL via `DATABASE_URL`).
- **Role-based authentication & security** (`scrypt` password hashing, HS256 JWT sessions, atomic First Admin bootstrap, Admin/Salesman approval & RBAC).
- **Resend Email OTP verification** (Admin/Salesman registration OTP, Forgot Password OTP, HMAC-SHA256 hashing, 5-minute expiry, 60s resend cooldown, 5-attempt lockout, single-use invalidation).
- **Catalog, Orders & Sync APIs** (Salesman order creation, Admin+Salesman editing, shared Catalog, idempotent `/api/sync/*`).
- **Optional Google ID-token recovery** (`/auth/google/*`).

## Requirements
- Node.js `>= 22.13.0` (built-in `node:sqlite`)

## Local Setup
1. Install dependencies:
   ```bash
   npm install
   ```
2. Copy `.env.example` to `.env` and fill in `API_TOKEN_SECRET`, `RESEND_API_KEY`, and verified `EMAIL_FROM`.
3. Verify configuration without exposing secrets:
   ```bash
   npm run verify
   ```
4. Start the server:
   ```bash
   npm start
   ```

## Persistent Storage on Cloud Hosting
- Mount a persistent disk volume at `/app/data` (or set `DATA_DIR` / `SQLITE_DB_PATH`).
- Keep `HOST=0.0.0.0` (cloud hosts inject `PORT` automatically).
- Health check endpoint: `GET /health`

## Key API Endpoints
- `GET /health`
- `GET /api/auth/bootstrap-status`
- `POST /api/auth/login`
- `POST /api/auth/register`
- `POST /api/auth/register/request-otp`
- `POST /api/auth/register/verify-otp`
- `POST /api/auth/forgot-password`
- `POST /api/auth/verify-otp`
- `POST /api/auth/reset-password`
- `GET/POST/PUT /api/areas`, `/api/shops`, `/api/products`, `/api/orders`
- `GET /api/admin/users`, `GET /api/admin/approvals/pending`, `PATCH /api/admin/users/:id/approval`
- `POST /api/admin/salesmen`, `POST /api/admin/salesmen/:id/reset-password`, `GET /api/admin/salesmen/activity`
- `GET /api/sync/pull`, `POST /api/sync/upload`
- `POST /auth/google/verify-recovery`, `POST /auth/google/confirm-recovery`

## Security Notes
- Never commit `.env`, API keys, passwords, or `data/*.db` files.
- Never place `API_TOKEN_SECRET` or `RESEND_API_KEY` in the Expo mobile app.
