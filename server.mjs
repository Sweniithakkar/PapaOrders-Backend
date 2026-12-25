import { X509Certificate, randomUUID } from 'node:crypto';
import { existsSync, readFileSync } from 'node:fs';
import { createServer } from 'node:http';
import { dirname, resolve } from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';

import {
    generateNumericOtp,
    hashOtp,
    hashPassword,
    isValidEmail,
    issueOtpResetToken,
    issueSessionToken,
    normalizeEmail,
    verifyOtpHash,
    verifyOtpResetToken,
    verifyPassword,
    verifySessionToken,
} from './auth-crypto.mjs';
import {
    getEmailProviderStatus,
    isEmailServiceConfigured,
    sendVerificationOtpEmail,
} from './email-service.mjs';
import { loadBackendEnv } from './load-env.mjs';
import { createPostgresStore, initializePostgresSchema } from './pg-store.mjs';
import { createSqliteStore, openCentralSqliteDatabase, resolveCentralSqlitePath } from './sqlite-store.mjs';
import {
    issueRecoveryProof,
    verifyGoogleIdToken,
    verifyRecoveryProof,
} from './verify-google-id-token.mjs';

const MAX_BODY_BYTES = 2 * 1024 * 1024;
const MIN_PASSWORD_LENGTH = 5;
const OTP_EXPIRY_MS = 5 * 60 * 1000;
const OTP_RESEND_COOLDOWN_MS = 60 * 1000;
const OTP_MAX_ATTEMPTS = 5;
const PORT = Number(process.env.PORT ?? 8787);
const GOOGLE_WEB_CLIENT_ID = (process.env.GOOGLE_WEB_CLIENT_ID ?? '').trim();
const RECOVERY_SIGNING_SECRET = (process.env.RECOVERY_SIGNING_SECRET ?? '').trim();
const API_TOKEN_SECRET = (process.env.API_TOKEN_SECRET ?? '').trim();
const OTP_HASH_SECRET = (process.env.OTP_HASH_SECRET ?? '').trim();
const DATABASE_URL = (process.env.DATABASE_URL ?? '').trim();

const GENERIC_OTP_SENT_MESSAGE =
  'If an account exists for that email address, a 6-digit verification code has been sent.';

const consumedJtis = new Map();

function pruneConsumedJtis(nowMs = Date.now()) {
  for (const [jti, exp] of consumedJtis.entries()) {
    if (nowMs >= exp) consumedJtis.delete(jti);
  }
}

function httpError(statusCode, message) {
  const error = new Error(message);
  error.statusCode = statusCode;
  return error;
}

const CORS_ORIGIN = (process.env.CORS_ORIGIN ?? '*').trim() || '*';

function getCorsHeaders() {
  const origin = (process.env.CORS_ORIGIN ?? CORS_ORIGIN).trim() || '*';
  return {
    'access-control-allow-origin': origin,
    'access-control-allow-methods': 'GET,POST,PUT,PATCH,DELETE,OPTIONS',
    'access-control-allow-headers': 'content-type,authorization,accept,x-request-id',
  };
}

function sendJson(response, statusCode, body) {
  response.writeHead(statusCode, {
    'content-type': 'application/json; charset=utf-8',
    'cache-control': 'no-store',
    ...getCorsHeaders(),
  });
  response.end(JSON.stringify(body));
}

async function readJsonBody(request) {
  const chunks = [];
  let total = 0;
  for await (const chunk of request) {
    total += chunk.length;
    if (total > MAX_BODY_BYTES) {
      throw httpError(413, 'Request body is too large.');
    }
    chunks.push(chunk);
  }
  const raw = Buffer.concat(chunks).toString('utf8');
  if (!raw.trim()) return {};
  try {
    return JSON.parse(raw);
  } catch {
    throw httpError(400, 'Request body must be valid JSON.');
  }
}

function extractBearerToken(request) {
  const header = request.headers.authorization;
  if (!header || !header.startsWith('Bearer ')) {
    throw httpError(401, 'Missing Bearer authentication token.');
  }
  return header.slice('Bearer '.length).trim();
}

function parseIdSegment(pathname, pattern) {
  const match = pattern.exec(pathname);
  if (!match) return null;
  const id = Number(match[1]);
  if (!Number.isInteger(id) || id < 1) {
    throw httpError(400, 'Invalid record ID.');
  }
  return id;
}

export function createRecoveryServer({
  googleWebClientId = GOOGLE_WEB_CLIENT_ID,
  recoverySigningSecret = RECOVERY_SIGNING_SECRET,
  apiTokenSecret = API_TOKEN_SECRET,
  otpHashSecret = OTP_HASH_SECRET,
  store = null,
  keys = null,
  fetchImpl = fetch,
  sendOtpEmail = null,
  emailConfigured = null,
} = {}) {
  const effectiveOtpSecret = otpHashSecret.length >= 32 ? otpHashSecret : apiTokenSecret;
  const emailProviderStatus = getEmailProviderStatus();
  const isOtpEmailReady =
    typeof emailConfigured === 'boolean'
      ? emailConfigured
      : typeof sendOtpEmail === 'function' || emailProviderStatus.configured;
  const emailProvider =
    typeof sendOtpEmail === 'function' ? 'custom' : emailProviderStatus.provider;
  const deliverOtpEmail =
    sendOtpEmail ?? ((payload) => sendVerificationOtpEmail({ ...payload, fetchImpl }));
  async function requireAuth(request, { adminOnly = false, salesmanOnly = false } = {}) {
    if (!store || apiTokenSecret.length < 32) {
      throw httpError(
        503,
        'API backend is not configured (DATABASE_URL and 32+ char API_TOKEN_SECRET required).'
      );
    }
    const token = extractBearerToken(request);
    const claims = verifySessionToken(token, { secret: apiTokenSecret });
    const user = await store.getUserById(claims.sub);
    if (!user || user.approval_status !== 'approved') {
      throw httpError(403, 'Your account is not authorized. Please contact Admin.');
    }
    if (adminOnly && user.role !== 'admin') {
      throw httpError(403, 'Admin permission is required.');
    }
    if (salesmanOnly && user.role !== 'salesman') {
      throw httpError(403, 'Only Salesman accounts can create new orders.');
    }
    return user;
  }

  return createServer(async (request, response) => {
    const method = request.method ?? 'GET';
    const url = new URL(request.url ?? '/', 'http://localhost');
    const path = url.pathname;
    const reqStartedAt = Date.now();
    const rawReqId = request.headers['x-request-id'];
    const requestId =
      typeof rawReqId === 'string' && /^[a-zA-Z0-9_-]{4,40}$/.test(rawReqId.trim())
        ? rawReqId.trim()
        : randomUUID().slice(0, 8);
    response.setHeader('x-request-id', requestId);
    response.on('finish', () => {
      if (process.env.NODE_ENV !== 'test') {
        console.log(`[api-server] [req=${requestId}] ${method} ${path} -> ${response.statusCode} (${Date.now() - reqStartedAt}ms)`);
      }
    });

        if (method === 'OPTIONS') {
      response.writeHead(204, {
        ...getCorsHeaders(),
        'access-control-max-age': '86400',
      });
      response.end();
      return;
    }

    try {
      if (method === 'GET' && path === '/health') {
        let dbConnected = false;
        if (store) {
          try {
            dbConnected = await store.ping();
          } catch {
            dbConnected = false;
          }
        }
        sendJson(response, 200, {
          ok: true,
          configured: Boolean(googleWebClientId && recoverySigningSecret.length >= 32),
          googleRecoveryConfigured: Boolean(googleWebClientId && recoverySigningSecret.length >= 32),
          apiConfigured: Boolean(store && apiTokenSecret.length >= 32),
          emailOtpConfigured: Boolean(store && effectiveOtpSecret.length >= 32 && isOtpEmailReady),
          emailProvider,
          dbEngine: store ? (store.engine ?? 'postgres') : null,
          dbConnected,
        });
        return;
      }

      // --- Existing Google ID-token verification endpoints (preserved) ---
      if (path.startsWith('/auth/google/')) {
        if (!googleWebClientId || recoverySigningSecret.length < 32) {
          sendJson(response, 503, {
            error: 'Recovery backend is not fully configured (GOOGLE_WEB_CLIENT_ID and 32+ char RECOVERY_SIGNING_SECRET required).',
          });
          return;
        }
        if (method === 'POST' && path === '/auth/google/verify-recovery') {
          const body = await readJsonBody(request);
          const verified = await verifyGoogleIdToken(body.idToken, {
            expectedAudience: googleWebClientId,
            keys,
            fetchImpl,
          });
          const proof = issueRecoveryProof(verified, { signingSecret: recoverySigningSecret });
          sendJson(response, 200, {
            verified: true,
            email: verified.email,
            googleSub: verified.googleSub,
            emailVerified: true,
            name: verified.name,
            avatarUrl: verified.avatarUrl,
            recoveryProof: proof.recoveryProof,
            expiresAt: proof.expiresAt,
          });
          return;
        }
        if (method === 'POST' && path === '/auth/google/confirm-recovery') {
          pruneConsumedJtis();
          const body = await readJsonBody(request);
          const payload = verifyRecoveryProof(body.recoveryProof, {
            signingSecret: recoverySigningSecret,
            expectedEmail: body.email,
            expectedGoogleSub: body.googleSub,
          });
          if (consumedJtis.has(payload.jti)) {
            sendJson(response, 409, {
              error: 'This recovery session has already been used. Please verify with Google again.',
            });
            return;
          }
          consumedJtis.set(payload.jti, payload.exp);
          sendJson(response, 200, {
            confirmed: true,
            email: payload.email,
            googleSub: payload.sub,
          });
          return;
        }
      }

      // --- Multi-device REST API (/api/*) ---
      if (path.startsWith('/api/')) {
        if (!store || apiTokenSecret.length < 32) {
          throw httpError(
            503,
            'API backend is not configured (database store and 32+ char API_TOKEN_SECRET required).'
          );
        }

        // Auth endpoints
        if (method === 'GET' && path === '/api/auth/bootstrap-status') {
          const hasApprovedAdmin = await store.hasApprovedAdmin();
          sendJson(response, 200, {
            hasApprovedAdmin,
            emailOtpConfigured: Boolean(effectiveOtpSecret.length >= 32 && isOtpEmailReady),
            emailProvider,
          });
          return;
        }

        // Registration Email OTP (for BOTH Admin and Salesman accounts)
        if (method === 'POST' && path === '/api/auth/register/request-otp') {
          console.log(`[api-server] [req=${requestId}] OTP_REQUEST_RECEIVED endpoint=/api/auth/register/request-otp`);
          if (effectiveOtpSecret.length < 32 || !isOtpEmailReady) {
            throw httpError(
              503,
              'Email OTP service is not configured on the server (set RESEND_API_KEY and verified EMAIL_FROM in backend/.env).'
            );
          }
          const body = await readJsonBody(request);
          const fullName = String(body.fullName ?? '').trim();
          const email = normalizeEmail(body.email);
          const role = body.role === 'admin' ? 'admin' : 'salesman';
          const password = String(body.password ?? '');
          if (!fullName) throw httpError(400, 'Enter your full name.');
          if (!isValidEmail(email)) throw httpError(400, 'Enter a valid email address.');
          if (password.length < MIN_PASSWORD_LENGTH) {
            throw httpError(400, `Passwords must be at least ${MIN_PASSWORD_LENGTH} characters.`);
          }

          const existing = await store.findUserByEmail(email);
          if (existing) {
            throw httpError(409, 'An account with this email already exists. Please sign in instead.');
          }
          if (role === 'admin' && (await store.hasApprovedAdmin())) {
            throw httpError(409, 'An Admin account already exists. Please sign in using Admin Login.');
          }

          const latestOtp = await store.getLatestRegistrationOtpByEmail(email);
          if (latestOtp) {
            const elapsedMs = Date.now() - new Date(latestOtp.last_sent_at).getTime();
            if (elapsedMs < OTP_RESEND_COOLDOWN_MS) {
              throw httpError(
                429,
                `Please wait ${Math.max(1, Math.ceil((OTP_RESEND_COOLDOWN_MS - elapsedMs) / 1000))}s before requesting another code.`
              );
            }
          }

          const otp = generateNumericOtp();
          const { otpSalt, otpHash } = hashOtp(otp, { secret: effectiveOtpSecret });
          const expiresAt = new Date(Date.now() + OTP_EXPIRY_MS).toISOString();

          await store.createRegistrationOtp({
            email,
            fullName,
            role,
            otpSalt,
            otpHash,
            expiresAt,
            maxAttempts: OTP_MAX_ATTEMPTS,
          });

          await deliverOtpEmail({
            to: email,
            otp,
            fullName,
            purpose: 'registration',
            role,
            expiresInMinutes: Math.round(OTP_EXPIRY_MS / 60_000),
            requestId,
          });

          sendJson(response, 200, {
            ok: true,
            message: `A 6-digit verification code has been sent to ${email}.`,
            cooldownSeconds: Math.round(OTP_RESEND_COOLDOWN_MS / 1000),
            expiresInSeconds: Math.round(OTP_EXPIRY_MS / 1000),
          });
          return;
        }

        if (method === 'POST' && path === '/api/auth/register/verify-otp') {
          console.log(`[api-server] [req=${requestId}] OTP_VERIFY_RECEIVED endpoint=/api/auth/register/verify-otp`);
          if (effectiveOtpSecret.length < 32) {
            throw httpError(503, 'Email OTP verification secret is not configured on the server.');
          }
          const body = await readJsonBody(request);
          const fullName = String(body.fullName ?? '').trim();
          const email = normalizeEmail(body.email);
          const role = body.role === 'admin' ? 'admin' : 'salesman';
          const password = String(body.password ?? '');
          const otp = String(body.otp ?? '').trim();

          if (!fullName) throw httpError(400, 'Enter your full name.');
          if (!isValidEmail(email)) throw httpError(400, 'Enter a valid email address.');
          if (password.length < MIN_PASSWORD_LENGTH) {
            throw httpError(400, `Passwords must be at least ${MIN_PASSWORD_LENGTH} characters.`);
          }
          if (!/^\d{6}$/.test(otp)) {
            throw httpError(400, 'Enter the 6-digit verification code sent to your email.');
          }

          const otpRecord = await store.getLatestOpenRegistrationOtpByEmail(email);
          if (!otpRecord) {
            throw httpError(401, 'Invalid or expired verification code. Please request a new code.');
          }
          if (otpRecord.role !== role) {
            throw httpError(400, 'Verification code was requested for a different account type.');
          }
          if (new Date(otpRecord.expires_at).getTime() <= Date.now()) {
            throw httpError(401, 'Verification code expired. Please request a new code.');
          }
          if (Number(otpRecord.attempts) >= Number(otpRecord.max_attempts)) {
            throw httpError(429, 'Too many incorrect attempts. Please request a new code.');
          }

          const matched = verifyOtpHash(otp, otpRecord.otp_salt, otpRecord.otp_hash, {
            secret: effectiveOtpSecret,
          });
          if (!matched) {
            const updated = await store.incrementRegistrationOtpAttempts(Number(otpRecord.id));
            const remaining = Math.max(
              0,
              Number(updated?.max_attempts ?? otpRecord.max_attempts) -
                Number(updated?.attempts ?? otpRecord.attempts + 1)
            );
            if (remaining === 0) {
              throw httpError(429, 'Too many incorrect attempts. Please request a new code.');
            }
            throw httpError(401, `Incorrect verification code. ${remaining} attempt(s) remaining.`);
          }

          const hashed = await hashPassword(password);
          const user = await store.consumeRegistrationOtpAndCreateUser({
            otpId: Number(otpRecord.id),
            email,
            fullName,
            role,
            ...hashed,
          });

          const { token, expiresAt } = issueSessionToken(
            { id: Number(user.id), username: user.username, role: user.role },
            { secret: apiTokenSecret }
          );
          sendJson(response, 201, {
            user,
            token,
            expiresAt,
            emailVerified: true,
          });
          return;
        }

        if (method === 'POST' && path === '/api/auth/login') {
          const body = await readJsonBody(request);
          const role = body.role;
          const identifier = String(body.identifier ?? '').trim();
          const password = String(body.password ?? '');
          if (role !== 'admin' && role !== 'salesman') {
            throw httpError(400, 'Select Admin or Salesman.');
          }
          if (!identifier || !password) {
            throw httpError(400, 'Enter your username or email and password.');
          }

          const user = await store.findUserByIdentifierAndRole(identifier, role);
          if (!user) {
            throw httpError(401, 'The username, password, or account type is incorrect.');
          }
          const valid = await verifyPassword(
            password,
            user.password_salt,
            user.password_hash,
            user.password_scheme
          );
          if (!valid) {
            throw httpError(401, 'The username, password, or account type is incorrect.');
          }
          if (user.approval_status === 'pending') {
            throw httpError(403, 'Your account is pending Admin approval. Please contact Admin.');
          }
          if (user.approval_status === 'rejected') {
            throw httpError(403, 'Your account access has been rejected. Please contact Admin.');
          }

          const { token, expiresAt } = issueSessionToken(
            { id: Number(user.id), username: user.username, role: user.role },
            { secret: apiTokenSecret }
          );
          sendJson(response, 200, {
            token,
            expiresAt,
            user: {
              id: Number(user.id),
              username: user.username,
              fullName: user.full_name ?? null,
              email: user.email ?? null,
              role: user.role,
              approvalStatus: user.approval_status,
            },
          });
          return;
        }

        if (method === 'POST' && path === '/api/auth/register') {
          const body = await readJsonBody(request);
          const fullName = String(body.fullName ?? '').trim();
          const email = normalizeEmail(body.email);
          const role = body.role === 'admin' ? 'admin' : 'salesman';
          const password = String(body.password ?? '');
          if (!fullName) throw httpError(400, 'Enter your full name.');
          if (!isValidEmail(email)) throw httpError(400, 'Enter a valid email address.');
          if (password.length < MIN_PASSWORD_LENGTH) {
            throw httpError(400, `Passwords must be at least ${MIN_PASSWORD_LENGTH} characters.`);
          }
          const hashed = await hashPassword(password);
          // Atomically auto-approves the FIRST Admin only; every additional Admin & every Salesman stays pending.
          const user = await store.registerAccountAtomic({
            username: email,
            fullName,
            email,
            role,
            ...hashed,
          });
          if (user.role === 'admin' && user.approvalStatus === 'approved') {
            const { token, expiresAt } = issueSessionToken(
              { id: Number(user.id), username: user.username, role: user.role },
              { secret: apiTokenSecret }
            );
            sendJson(response, 201, {
              user,
              token,
              expiresAt,
              isFirstAdmin: true,
            });
            return;
          }
          sendJson(response, 201, { user, isFirstAdmin: false });
          return;
        }

        // Email OTP Password Reset (real email delivery, hashed 6-digit OTP, 5-min expiry, 60s cooldown, 5 attempts)
        if (method === 'POST' && path === '/api/auth/forgot-password') {
          console.log(`[api-server] [req=${requestId}] FORGOT_OTP_REQUEST_RECEIVED endpoint=/api/auth/forgot-password`);
          if (effectiveOtpSecret.length < 32 || !isOtpEmailReady) {
            throw httpError(
              503,
              'Email OTP service is not configured on the server (RESEND_API_KEY and verified EMAIL_FROM required).'
            );
          }
          const body = await readJsonBody(request);
          const email = normalizeEmail(body.email);
          if (!isValidEmail(email)) {
            throw httpError(400, 'Enter a valid email address.');
          }

          const user = await store.findUserByEmail(email);
          // Never reveal whether an email is registered (or rejected) in public responses.
          if (!user || user.approval_status === 'rejected') {
            sendJson(response, 200, {
              ok: true,
              message: GENERIC_OTP_SENT_MESSAGE,
              cooldownSeconds: Math.round(OTP_RESEND_COOLDOWN_MS / 1000),
              expiresInSeconds: Math.round(OTP_EXPIRY_MS / 1000),
            });
            return;
          }

          const latestOtp = await store.getLatestOtpForUser(Number(user.id));
          if (latestOtp) {
            const elapsedMs = Date.now() - new Date(latestOtp.last_sent_at).getTime();
            if (elapsedMs < OTP_RESEND_COOLDOWN_MS) {
              sendJson(response, 200, {
                ok: true,
                message: GENERIC_OTP_SENT_MESSAGE,
                cooldownSeconds: Math.max(1, Math.ceil((OTP_RESEND_COOLDOWN_MS - elapsedMs) / 1000)),
                expiresInSeconds: Math.round(OTP_EXPIRY_MS / 1000),
              });
              return;
            }
          }

          const otp = generateNumericOtp();
          const { otpSalt, otpHash } = hashOtp(otp, { secret: effectiveOtpSecret });
          const expiresAt = new Date(Date.now() + OTP_EXPIRY_MS).toISOString();

          await store.createPasswordResetOtp({
            userId: Number(user.id),
            email,
            otpSalt,
            otpHash,
            expiresAt,
            maxAttempts: OTP_MAX_ATTEMPTS,
          });

          await deliverOtpEmail({
            to: email,
            otp,
            fullName: user.full_name ?? user.username,
            expiresInMinutes: Math.round(OTP_EXPIRY_MS / 60_000),
            requestId,
          });

          sendJson(response, 200, {
            ok: true,
            message: GENERIC_OTP_SENT_MESSAGE,
            cooldownSeconds: Math.round(OTP_RESEND_COOLDOWN_MS / 1000),
            expiresInSeconds: Math.round(OTP_EXPIRY_MS / 1000),
          });
          return;
        }

        if (method === 'POST' && path === '/api/auth/verify-otp') {
          console.log(`[api-server] [req=${requestId}] FORGOT_OTP_VERIFY_RECEIVED endpoint=/api/auth/verify-otp`);
          if (effectiveOtpSecret.length < 32) {
            throw httpError(503, 'Email OTP verification secret is not configured on the server.');
          }
          const body = await readJsonBody(request);
          const email = normalizeEmail(body.email);
          const otp = String(body.otp ?? '').trim();
          if (!isValidEmail(email)) {
            throw httpError(400, 'Enter a valid email address.');
          }
          if (!/^\d{6}$/.test(otp)) {
            throw httpError(400, 'Enter the 6-digit verification code sent to your email.');
          }

          const otpRecord = await store.getLatestOpenOtpByEmail(email);
          if (!otpRecord) {
            throw httpError(401, 'Invalid or expired verification code. Request a new code.');
          }
          if (new Date(otpRecord.expires_at).getTime() <= Date.now()) {
            throw httpError(401, 'Verification code expired. Please request a new code.');
          }
          if (Number(otpRecord.attempts) >= Number(otpRecord.max_attempts)) {
            throw httpError(429, 'Too many incorrect attempts. Please request a new code.');
          }

          const matched = verifyOtpHash(otp, otpRecord.otp_salt, otpRecord.otp_hash, {
            secret: effectiveOtpSecret,
          });
          if (!matched) {
            const updated = await store.incrementOtpAttempts(Number(otpRecord.id));
            const remaining = Math.max(
              0,
              Number(updated?.max_attempts ?? otpRecord.max_attempts) -
                Number(updated?.attempts ?? otpRecord.attempts + 1)
            );
            if (remaining === 0) {
              throw httpError(429, 'Too many incorrect attempts. Please request a new code.');
            }
            throw httpError(401, `Incorrect verification code. ${remaining} attempt(s) remaining.`);
          }

          const { resetToken, expiresAt } = issueOtpResetToken(
            {
              otpId: Number(otpRecord.id),
              userId: Number(otpRecord.user_id),
              email: otpRecord.email,
            },
            { secret: effectiveOtpSecret }
          );
          sendJson(response, 200, {
            verified: true,
            resetToken,
            expiresAt,
          });
          return;
        }

        if (method === 'POST' && path === '/api/auth/reset-password') {
          if (effectiveOtpSecret.length < 32) {
            throw httpError(503, 'Email OTP verification secret is not configured on the server.');
          }
          const body = await readJsonBody(request);
          const resetToken = String(body.resetToken ?? '');
          const newPassword = String(body.newPassword ?? '');
          if (newPassword.length < MIN_PASSWORD_LENGTH) {
            throw httpError(400, `New password must be at least ${MIN_PASSWORD_LENGTH} characters.`);
          }
          const claims = verifyOtpResetToken(resetToken, { secret: effectiveOtpSecret });
          const hashed = await hashPassword(newPassword);
          await store.consumeOtpAndUpdatePassword(claims.otpId, claims.userId, hashed);
          sendJson(response, 200, {
            ok: true,
            message: 'Password updated. You can now sign in with your new password.',
          });
          return;
        }

        if (method === 'GET' && path === '/api/auth/me') {
          const user = await requireAuth(request);
          sendJson(response, 200, {
            user: {
              id: Number(user.id),
              username: user.username,
              fullName: user.full_name ?? null,
              email: user.email ?? null,
              role: user.role,
              approvalStatus: user.approval_status,
            },
          });
          return;
        }

        if (method === 'POST' && path === '/api/auth/change-password') {
          const user = await requireAuth(request);
          const body = await readJsonBody(request);
          const currentPassword = String(body.currentPassword ?? '');
          const newPassword = String(body.newPassword ?? '');
          if (!currentPassword) throw httpError(400, 'Enter your current password.');
          if (newPassword.length < MIN_PASSWORD_LENGTH) {
            throw httpError(400, `New password must be at least ${MIN_PASSWORD_LENGTH} characters.`);
          }
          if (currentPassword === newPassword) {
            throw httpError(400, 'Choose a new password different from your current password.');
          }
          const valid = await verifyPassword(
            currentPassword,
            user.password_salt,
            user.password_hash,
            user.password_scheme
          );
          if (!valid) throw httpError(401, 'Current password is incorrect.');
          const hashed = await hashPassword(newPassword);
          await store.updateUserPassword(Number(user.id), hashed);
          sendJson(response, 200, { ok: true });
          return;
        }

        // Catalog endpoints (both Admin and Salesman have Catalog permission)
        if (method === 'GET' && path === '/api/areas') {
          await requireAuth(request);
          sendJson(response, 200, { areas: await store.listAreas() });
          return;
        }
        if (method === 'POST' && path === '/api/areas') {
          await requireAuth(request);
          const body = await readJsonBody(request);
          sendJson(response, 201, { area: await store.saveArea(body.name) });
          return;
        }
        const areaId = parseIdSegment(path, /^\/api\/areas\/(\d+)$/);
        if (method === 'PUT' && areaId) {
          await requireAuth(request);
          const body = await readJsonBody(request);
          sendJson(response, 200, { area: await store.saveArea(body.name, areaId) });
          return;
        }

        if (method === 'GET' && path === '/api/shops') {
          await requireAuth(request);
          const search = url.searchParams.get('search') ?? '';
          const areaFilter = url.searchParams.get('areaId');
          sendJson(response, 200, {
            shops: await store.listShops({
              search,
              areaId: areaFilter ? Number(areaFilter) : null,
            }),
          });
          return;
        }
        const shopId = parseIdSegment(path, /^\/api\/shops\/(\d+)$/);
        if (method === 'GET' && shopId) {
          await requireAuth(request);
          const shop = await store.getShop(shopId);
          if (!shop) throw httpError(404, 'Shop not found.');
          sendJson(response, 200, { shop });
          return;
        }
        if (method === 'POST' && path === '/api/shops') {
          const user = await requireAuth(request);
          const body = await readJsonBody(request);
          sendJson(response, 201, { shop: await store.saveShop(body, Number(user.id)) });
          return;
        }
        if (method === 'PUT' && shopId) {
          const user = await requireAuth(request);
          const body = await readJsonBody(request);
          sendJson(response, 200, { shop: await store.saveShop(body, Number(user.id), shopId) });
          return;
        }

        if (method === 'GET' && path === '/api/products') {
          await requireAuth(request);
          const includeArchived = url.searchParams.get('includeArchived') === '1';
          sendJson(response, 200, { products: await store.listProducts({ includeArchived }) });
          return;
        }
        if (method === 'POST' && path === '/api/products') {
          await requireAuth(request);
          const body = await readJsonBody(request);
          sendJson(response, 201, { product: await store.saveProduct(body) });
          return;
        }
        const archiveProductId = parseIdSegment(path, /^\/api\/products\/(\d+)\/archive$/);
        if (method === 'POST' && archiveProductId) {
          await requireAuth(request);
          await store.archiveProduct(archiveProductId);
          sendJson(response, 200, { ok: true });
          return;
        }
        const productId = parseIdSegment(path, /^\/api\/products\/(\d+)$/);
        if (method === 'PUT' && productId) {
          await requireAuth(request);
          const body = await readJsonBody(request);
          sendJson(response, 200, { product: await store.saveProduct(body, productId) });
          return;
        }

        // Daily visits (both Admin and Salesman)
        if (method === 'GET' && path === '/api/daily-visits') {
          await requireAuth(request);
          const visits = typeof store.listDailyVisits === 'function' ? await store.listDailyVisits() : [];
          sendJson(response, 200, { daily_visits: visits });
          return;
        }
        if (method === 'POST' && path === '/api/daily-visits') {
          await requireAuth(request);
          const body = await readJsonBody(request);
          if (typeof store.saveDailyVisit !== 'function') {
            throw httpError(501, 'Daily visit sync is not supported by this database store.');
          }
          const visit = await store.saveDailyVisit({
            visitDate: body.visit_date ?? body.visitDate,
            areaId: body.area_id ?? body.areaId,
            areaName: body.area_name ?? body.areaName,
            updatedAt: body.updated_at ?? body.updatedAt ?? null,
          });
          sendJson(response, 200, { daily_visit: visit });
          return;
        }

        // Orders: Salesman creates (idempotent by orderNumber), BOTH Admin & Salesman edit
        if (method === 'GET' && path === '/api/orders') {
          await requireAuth(request);
          const date = url.searchParams.get('date');
          const shopFilter = url.searchParams.get('shopId');
          const limitParam = url.searchParams.get('limit');
          const offsetParam = url.searchParams.get('offset');
          const safeLimit = Math.min(Math.max(Number(limitParam) || 100, 1), 500);
          const safeOffset = Math.max(Math.floor(Number(offsetParam) || 0), 0);
          const orders = await store.listOrders({
            date: date || null,
            shopId: shopFilter ? Number(shopFilter) : null,
            limit: safeLimit,
            offset: safeOffset,
          });
          const total =
            typeof store.countOrders === 'function'
              ? await store.countOrders({
                  date: date || null,
                  shopId: shopFilter ? Number(shopFilter) : null,
                })
              : orders.length;
          sendJson(response, 200, {
            orders,
            total,
            limit: safeLimit,
            offset: safeOffset,
            hasMore: safeOffset + orders.length < total,
          });
          return;
        }
        const byNumberMatch = /^\/api\/orders\/by-number\/([^/]+)$/.exec(path);
        if (byNumberMatch) {
          const orderNumber = decodeURIComponent(byNumberMatch[1]);
          if (typeof store.getOrderByNumber !== 'function') {
            throw httpError(501, 'Order lookup by number is not supported by this store.');
          }
          if (method === 'GET') {
            await requireAuth(request);
            const order = await store.getOrderByNumber(orderNumber);
            if (!order) throw httpError(404, 'Order not found.');
            sendJson(response, 200, { order });
            return;
          }
          if (method === 'PUT') {
            const user = await requireAuth(request);
            const existing = await store.getOrderByNumber(orderNumber);
            if (!existing) throw httpError(404, 'Order not found.');
            const body = await readJsonBody(request);
            const order = await store.updateOrder(Number(existing.id), {
              items: body.items,
              remarks: body.remarks ?? '',
              updatedByUserId: Number(user.id),
              clientUpdatedAt: body.clientUpdatedAt ?? body.updated_at ?? null,
            });
            sendJson(response, 200, { order });
            return;
          }
        }
        if (method === 'POST' && path === '/api/orders') {
          const user = await requireAuth(request, { salesmanOnly: true });
          const body = await readJsonBody(request);
          const requestedOrderNumber = body.orderNumber ?? body.order_number ?? null;
          let existingBefore = null;
          if (requestedOrderNumber && typeof store.getOrderByNumber === 'function') {
            existingBefore = await store.getOrderByNumber(String(requestedOrderNumber));
          }
          const order = await store.createOrder({
            shopId: Number(body.shopId),
            date: String(body.date ?? ''),
            items: body.items,
            remarks: body.remarks ?? '',
            createdByUserId: Number(user.id),
            orderNumber: requestedOrderNumber ? String(requestedOrderNumber) : null,
            createdAt: body.createdAt ?? body.created_at ?? null,
          });
          if (existingBefore) {
            sendJson(response, 200, { order, duplicate: true });
            return;
          }
          sendJson(response, 201, { order, duplicate: false });
          return;
        }
        const orderId = parseIdSegment(path, /^\/api\/orders\/(\d+)$/);
        if (method === 'GET' && orderId) {
          await requireAuth(request);
          const order = await store.getOrder(orderId);
          if (!order) throw httpError(404, 'Order not found.');
          sendJson(response, 200, { order });
          return;
        }
        if (method === 'PUT' && orderId) {
          const user = await requireAuth(request);
          const body = await readJsonBody(request);
          const order = await store.updateOrder(orderId, {
            items: body.items,
            remarks: body.remarks ?? '',
            updatedByUserId: Number(user.id),
            clientUpdatedAt: body.clientUpdatedAt ?? body.updated_at ?? null,
          });
          sendJson(response, 200, { order });
          return;
        }

        if (method === 'GET' && path === '/api/dashboard') {
          await requireAuth(request);
          const date = url.searchParams.get('date') || new Date().toISOString().slice(0, 10);
          sendJson(response, 200, { summary: await store.getDashboardSummary(date) });
          return;
        }
        if (method === 'GET' && path === '/api/combined') {
          await requireAuth(request);
          const date = url.searchParams.get('date') || new Date().toISOString().slice(0, 10);
          sendJson(response, 200, { products: await store.getCombinedProducts(date) });
          return;
        }

        // Admin-only user & Salesman management
        if (method === 'GET' && path === '/api/admin/users') {
          await requireAuth(request, { adminOnly: true });
          sendJson(response, 200, { users: await store.listUsers() });
          return;
        }
        if (method === 'GET' && path === '/api/admin/approvals/pending') {
          await requireAuth(request, { adminOnly: true });
          sendJson(response, 200, { approvals: await store.listPendingApprovals() });
          return;
        }
        if (method === 'POST' && path === '/api/admin/salesmen') {
          await requireAuth(request, { adminOnly: true });
          const body = await readJsonBody(request);
          const username = String(body.username ?? '').trim();
          const fullName = String(body.fullName ?? '').trim() || username;
          const email = body.email ? normalizeEmail(body.email) : null;
          const password = String(body.password ?? '');
          if (!username) throw httpError(400, 'Enter a username for the Salesman.');
          if (email && !isValidEmail(email)) throw httpError(400, 'Enter a valid email address.');
          if (password.length < MIN_PASSWORD_LENGTH) {
            throw httpError(400, `Passwords must be at least ${MIN_PASSWORD_LENGTH} characters.`);
          }
          const hashed = await hashPassword(password);
          const user = await store.createUser({
            username,
            fullName,
            email,
            role: 'salesman',
            approvalStatus: 'approved',
            ...hashed,
          });
          sendJson(response, 201, { user });
          return;
        }
        const approvalUserId = parseIdSegment(path, /^\/api\/admin\/users\/(\d+)\/approval$/);
        if (method === 'PATCH' && approvalUserId) {
          const actingAdmin = await requireAuth(request, { adminOnly: true });
          const body = await readJsonBody(request);
          if (body.status !== 'approved' && body.status !== 'rejected') {
            throw httpError(400, 'Status must be approved or rejected.');
          }
          sendJson(response, 200, {
            user: await store.setUserApproval(approvalUserId, body.status, Number(actingAdmin.id)),
          });
          return;
        }
        const resetSalesmanId = parseIdSegment(path, /^\/api\/admin\/salesmen\/(\d+)\/reset-password$/);
        if (method === 'POST' && resetSalesmanId) {
          await requireAuth(request, { adminOnly: true });
          const target = await store.getUserById(resetSalesmanId);
          if (!target || target.role !== 'salesman') {
            throw httpError(404, 'Salesman account not found.');
          }
          const body = await readJsonBody(request);
          const newPassword = String(body.newPassword ?? '');
          if (newPassword.length < MIN_PASSWORD_LENGTH) {
            throw httpError(400, `Passwords must be at least ${MIN_PASSWORD_LENGTH} characters.`);
          }
          const hashed = await hashPassword(newPassword);
          await store.updateUserPassword(resetSalesmanId, hashed);
          sendJson(response, 200, { ok: true });
          return;
        }
        if (method === 'GET' && path === '/api/admin/salesmen/activity') {
          await requireAuth(request, { adminOnly: true });
          sendJson(response, 200, { salesmen: await store.listSalesmanActivity() });
          return;
        }

        // Sync endpoints (non-destructive, idempotent)
        if (method === 'POST' && path === '/api/sync/upload') {
          const user = await requireAuth(request, { adminOnly: true });
          const body = await readJsonBody(request);
          const counts = await store.upsertSnapshot(body, Number(user.id));
          sendJson(response, 200, { ok: true, counts });
          return;
        }
        if (method === 'GET' && path === '/api/sync/pull') {
          await requireAuth(request);
          const ordersLimit = url.searchParams.get('ordersLimit');
          const ordersOffset = url.searchParams.get('ordersOffset');
          sendJson(
            response,
            200,
            await store.pullSnapshot({
              ordersLimit: ordersLimit ? Number(ordersLimit) : 200,
              ordersOffset: ordersOffset ? Number(ordersOffset) : 0,
            })
          );
          return;
        }
      }

      sendJson(response, 404, { error: 'Not found.' });
    } catch (error) {
      const statusCode = typeof error?.statusCode === 'number' ? error.statusCode : 500;
      const message =
        statusCode >= 500
          ? 'Internal server error.'
          : error instanceof Error
            ? error.message
            : 'Request failed.';
      if (statusCode >= 500) {
        console.error('[api-server]', error);
      }
      const payload = { error: message };
      if (error?.conflict) {
        payload.conflict = true;
        if (error.order) payload.order = error.order;
      }
      sendJson(response, statusCode, payload);
    }
  });
}

const CONFLICTING_PG_SSL_PARAMS = [
  'sslmode',
  'sslrootcert',
  'sslcert',
  'sslkey',
  'ssl',
  'uselibpqcompat',
];

function isLoopbackHost(hostname) {
  const clean = String(hostname ?? '').toLowerCase();
  return clean === 'localhost' || clean === '127.0.0.1' || clean === '::1' || clean === '[::1]';
}

function stripOuterQuotesAndBom(value) {
  let clean = String(value ?? '').replace(/^\uFEFF/, '').trim();
  if (
    clean.length >= 2 &&
    ((clean.startsWith('"') && clean.endsWith('"')) ||
      (clean.startsWith("'") && clean.endsWith("'")))
  ) {
    clean = clean.slice(1, -1).trim();
  }
  return clean;
}

function validatePemCertificate(pem, sourceLabel) {
  const normalized = stripOuterQuotesAndBom(pem)
    .replaceAll('\\r\\n', '\n')
    .replaceAll('\\n', '\n')
    .replaceAll('\\r', '\n')
    .replaceAll('\r\n', '\n')
    .replaceAll('\r', '\n')
    .trim();

  const blocks = normalized.match(
    /-----BEGIN CERTIFICATE-----[\s\S]*?-----END CERTIFICATE-----/g
  );
  if (!blocks || blocks.length === 0) {
    throw new Error(
      `Invalid PostgreSQL CA certificate from ${sourceLabel}: expected valid PEM content (hasBegin=${normalized.includes('-----BEGIN CERTIFICATE-----')}, hasEnd=${normalized.includes('-----END CERTIFICATE-----')}, length=${normalized.length}).`
    );
  }

  for (const block of blocks) {
    try {
      // Validate cryptographic PEM structure without ever printing certificate contents.
      new X509Certificate(block);
    } catch {
      throw new Error(
        `Invalid PostgreSQL CA certificate from ${sourceLabel}: PEM failed X.509 parsing.`
      );
    }
  }

  return blocks.join('\n');
}

const SERVER_DIR = dirname(fileURLToPath(import.meta.url));
export const BUNDLED_SUPABASE_CA_CERT_PATH = resolve(SERVER_DIR, 'certs', 'prod-ca-2021.crt');

export function loadPostgresCaCertificate(env = process.env, { includeBundledFallback = true } = {}) {
  const rawPem = stripOuterQuotesAndBom(env.SUPABASE_CA_CERT_PEM ?? '');
  if (rawPem) {
    return {
      ca: validatePemCertificate(rawPem, 'SUPABASE_CA_CERT_PEM'),
      source: 'SUPABASE_CA_CERT_PEM',
    };
  }

  const rawBase64 = stripOuterQuotesAndBom(env.SUPABASE_CA_CERT_BASE64 ?? '')
    .replaceAll('\\r', '')
    .replaceAll('\\n', '')
    .replace(/\s+/g, '');
  if (rawBase64) {
    if (!/^[A-Za-z0-9+/=]+$/.test(rawBase64)) {
      throw new Error(
        `Invalid PostgreSQL CA certificate from SUPABASE_CA_CERT_BASE64: value contains non-Base64 characters (length=${rawBase64.length}).`
      );
    }
    const decoded = Buffer.from(rawBase64, 'base64').toString('utf8');
    return {
      ca: validatePemCertificate(decoded, 'SUPABASE_CA_CERT_BASE64'),
      source: 'SUPABASE_CA_CERT_BASE64',
    };
  }

  const explicitCertPath = stripOuterQuotesAndBom(env.SUPABASE_CA_CERT_PATH ?? env.PGSSLROOTCERT ?? '');
  const pathEnvName = stripOuterQuotesAndBom(env.SUPABASE_CA_CERT_PATH ?? '')
    ? 'SUPABASE_CA_CERT_PATH'
    : 'PGSSLROOTCERT';
  if (explicitCertPath) {
    if (!existsSync(explicitCertPath)) {
      throw new Error(`PostgreSQL CA certificate file specified by ${pathEnvName} was not found.`);
    }
    const content = readFileSync(explicitCertPath, 'utf8');
    return {
      ca: validatePemCertificate(content, pathEnvName),
      source: pathEnvName,
    };
  }

  if (includeBundledFallback && existsSync(BUNDLED_SUPABASE_CA_CERT_PATH)) {
    const content = readFileSync(BUNDLED_SUPABASE_CA_CERT_PATH, 'utf8');
    return {
      ca: validatePemCertificate(content, 'BUNDLED_SUPABASE_CA_CERT'),
      source: 'BUNDLED_SUPABASE_CA_CERT',
    };
  }

  return null;
}

export function buildPostgresPoolConfig(databaseUrl, env = process.env) {
  const trimmed = String(databaseUrl ?? '').trim();
  if (!trimmed) {
    throw new Error('DATABASE_URL is empty.');
  }

  let parsedUrl;
  try {
    parsedUrl = new URL(trimmed);
  } catch {
    throw new Error('DATABASE_URL must be a valid PostgreSQL connection URL.');
  }

  const rawSslMode = (parsedUrl.searchParams.get('sslmode') ?? '').trim().toLowerCase();
  const hasExplicitRootCertParam = parsedUrl.searchParams.has('sslrootcert');
  if (hasExplicitRootCertParam && !env.PGSSLROOTCERT && !env.SUPABASE_CA_CERT_PATH && !env.SUPABASE_CA_CERT_PEM && !env.SUPABASE_CA_CERT_BASE64) {
    throw new Error('Use SUPABASE_CA_CERT_PATH, PGSSLROOTCERT, SUPABASE_CA_CERT_PEM, or SUPABASE_CA_CERT_BASE64 instead of sslrootcert query parameter.');
  }

  for (const param of CONFLICTING_PG_SSL_PARAMS) {
    parsedUrl.searchParams.delete(param);
  }

  const connectTimeoutMs = Number(env.PG_CONNECT_TIMEOUT_MS ?? 10_000);
  const connectionTimeoutMillis =
    Number.isFinite(connectTimeoutMs) && connectTimeoutMs >= 1000 ? connectTimeoutMs : 10_000;

  const allowLoopbackPlaintext = rawSslMode === 'disable' && isLoopbackHost(parsedUrl.hostname);
  const loadedCa = loadPostgresCaCertificate(env, {
    includeBundledFallback: !allowLoopbackPlaintext,
  });
  if (loadedCa) {
    return {
      connectionString: parsedUrl.toString(),
      connectionTimeoutMillis,
      ssl: {
        ca: loadedCa.ca,
        rejectUnauthorized: true,
        servername: parsedUrl.hostname,
      },
      _caSource: loadedCa.source,
    };
  }

  // Only allow plaintext on loopback when sslmode=disable is explicitly requested.
  if (allowLoopbackPlaintext) {
    return {
      connectionString: parsedUrl.toString(),
      connectionTimeoutMillis,
      ssl: false,
      _caSource: null,
    };
  }

  return {
    connectionString: parsedUrl.toString(),
    connectionTimeoutMillis,
    ssl: {
      rejectUnauthorized: true,
      servername: parsedUrl.hostname,
    },
    _caSource: null,
  };
}

export function createShutdownHandler({
  server,
  store,
  logger = console,
  exit = (code) => process.exit(code),
  forceTimeoutMs = 10_000,
} = {}) {
  let shuttingDown = false;
  let shutdownPromise = null;

  return function handleShutdown(signal = 'SIGTERM') {
    if (shuttingDown) {
      return shutdownPromise;
    }
    shuttingDown = true;
    logger.log(`[api-server] Received ${signal}; shutting down gracefully...`);

    const forceTimer = setTimeout(() => {
      logger.error('[api-server] Graceful shutdown timed out; forcing exit.');
      exit(1);
    }, forceTimeoutMs);
    if (typeof forceTimer.unref === 'function') {
      forceTimer.unref();
    }

    shutdownPromise = (async () => {
      let exitCode = 0;
      try {
        if (server) {
          await new Promise((resolveClose, rejectClose) => {
            if (typeof server.close === 'function') {
              server.close((err) => {
                if (err && err.code !== 'ERR_SERVER_NOT_RUNNING') rejectClose(err);
                else resolveClose();
              });
              if (typeof server.closeAllConnections === 'function') {
                server.closeAllConnections();
              }
            } else {
              resolveClose();
            }
          });
        }
        if (store && typeof store.close === 'function') {
          await store.close();
        }
        logger.log('[api-server] Shutdown complete.');
      } catch (error) {
        exitCode = 1;
        logger.error('[api-server] Error during shutdown:', error instanceof Error ? error.message : String(error));
      } finally {
        clearTimeout(forceTimer);
      }
      exit(exitCode);
      return exitCode;
    })();

    return shutdownPromise;
  };
}

async function startFromCli() {
  const loadedEnv = loadBackendEnv();
  const port = Number(process.env.PORT ?? PORT);
  const host = (process.env.HOST ?? '0.0.0.0').trim() || '0.0.0.0';
  const databaseUrl = (process.env.DATABASE_URL ?? '').trim();
  const apiTokenSecret = (process.env.API_TOKEN_SECRET ?? '').trim();
  const otpHashSecret = (process.env.OTP_HASH_SECRET ?? '').trim();
  const googleWebClientId = (process.env.GOOGLE_WEB_CLIENT_ID ?? '').trim();
  const recoverySigningSecret = (process.env.RECOVERY_SIGNING_SECRET ?? '').trim();

  if (loadedEnv) {
    console.log('[api-server] Loaded backend/.env');
  }
  let store = null;
  if (databaseUrl) {
    const { Pool } = await import('pg');
    const { _caSource, ...poolConfig } = buildPostgresPoolConfig(databaseUrl, process.env);
    const pool = new Pool(poolConfig);
    try {
      await initializePostgresSchema(pool);
    } catch (error) {
      await pool.end().catch(() => undefined);
      if (String(error?.code ?? '') === 'SELF_SIGNED_CERT_IN_CHAIN') {
        throw new Error(
          `PostgreSQL TLS verification failed (SELF_SIGNED_CERT_IN_CHAIN, caSource=${_caSource ?? 'NONE'}). Configure SUPABASE_CA_CERT_PATH, PGSSLROOTCERT, SUPABASE_CA_CERT_PEM, or SUPABASE_CA_CERT_BASE64 with the official Supabase Root CA certificate.`
        );
      }
      throw error;
    }
    store = createPostgresStore(pool);
    console.log(
      `[api-server] PostgreSQL connected and schema verified (strict TLS${_caSource ? `, CA=${_caSource}` : ''}).`
    );
  } else {
    const sqlitePath = resolveCentralSqlitePath();
    const { db, dbPath } = openCentralSqliteDatabase(sqlitePath);
    store = createSqliteStore(db);
    console.log(`[api-server] Central SQLite database ready at ${dbPath}`);
  }
  if (apiTokenSecret.length < 32) {
    console.warn('[api-server] API_TOKEN_SECRET missing or shorter than 32 chars; auth endpoints will return 503.');
  }
  if (!isEmailServiceConfigured()) {
    console.warn('[api-server] RESEND_API_KEY / EMAIL_FROM not set; Email OTP endpoints will return 503.');
  }
  const server = createRecoveryServer({
    store,
    apiTokenSecret,
    otpHashSecret,
    googleWebClientId,
    recoverySigningSecret,
  });
  const shutdown = createShutdownHandler({ server, store });
  process.on('SIGTERM', () => {
    void shutdown('SIGTERM');
  });
  process.on('SIGINT', () => {
    void shutdown('SIGINT');
  });
  server.listen(port, host, () => {
    console.log(`[api-server] listening on http://${host}:${port}`);
  });
}

if (process.argv[1] && import.meta.url === pathToFileURL(resolve(process.argv[1])).href) {
  void startFromCli();
}
