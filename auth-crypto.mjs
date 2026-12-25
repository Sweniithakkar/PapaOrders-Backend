import { createHmac, randomBytes, randomInt, scrypt as scryptCallback, timingSafeEqual } from 'node:crypto';
import { promisify } from 'node:util';

const scrypt = promisify(scryptCallback);

export const SERVER_PASSWORD_SCHEME = 'scrypt-v1';
const SCRYPT_KEY_LENGTH = 64;
const SESSION_TTL_MS = 30 * 24 * 60 * 60 * 1000;

function base64UrlEncode(input) {
  return Buffer.from(input)
    .toString('base64')
    .replace(/\+/g, '-')
    .replace(/\//g, '_')
    .replace(/=+$/g, '');
}

function base64UrlDecode(segment) {
  const normalized = segment.replace(/-/g, '+').replace(/_/g, '/');
  const padded = normalized + '='.repeat((4 - (normalized.length % 4)) % 4);
  return Buffer.from(padded, 'base64').toString('utf8');
}

export async function hashPassword(password) {
  const salt = randomBytes(16).toString('hex');
  const derived = await scrypt(password, salt, SCRYPT_KEY_LENGTH);
  return {
    passwordSalt: salt,
    passwordHash: Buffer.from(derived).toString('hex'),
    passwordScheme: SERVER_PASSWORD_SCHEME,
  };
}

export async function verifyPassword(password, salt, storedHashHex, scheme) {
  if (scheme !== SERVER_PASSWORD_SCHEME || !salt || !storedHashHex) {
    return false;
  }
  const derived = await scrypt(password, salt, SCRYPT_KEY_LENGTH);
  const actualBuf = Buffer.from(derived);
  const expectedBuf = Buffer.from(storedHashHex, 'hex');
  if (actualBuf.length !== expectedBuf.length) {
    return false;
  }
  return timingSafeEqual(actualBuf, expectedBuf);
}

export function issueSessionToken(user, { secret, nowMs = Date.now(), ttlMs = SESSION_TTL_MS }) {
  if (!secret || secret.length < 32) {
    throw new Error('API_TOKEN_SECRET must be at least 32 characters.');
  }
  const payload = {
    sub: user.id,
    username: user.username,
    role: user.role,
    iat: nowMs,
    exp: nowMs + ttlMs,
  };
  const header = base64UrlEncode(JSON.stringify({ alg: 'HS256', typ: 'JWT' }));
  const body = base64UrlEncode(JSON.stringify(payload));
  const signature = base64UrlEncode(
    createHmac('sha256', secret).update(`${header}.${body}`).digest()
  );
  return {
    token: `${header}.${body}.${signature}`,
    expiresAt: payload.exp,
  };
}

export function verifySessionToken(token, { secret, nowMs = Date.now() }) {
  if (!secret || secret.length < 32) {
    throw new Error('API_TOKEN_SECRET must be at least 32 characters.');
  }
  if (typeof token !== 'string' || !token.trim()) {
    const error = new Error('Missing authentication token.');
    error.statusCode = 401;
    throw error;
  }
  const parts = token.trim().split('.');
  if (parts.length !== 3) {
    const error = new Error('Invalid authentication token.');
    error.statusCode = 401;
    throw error;
  }
  const [header, body, sig] = parts;
  const expectedSig = base64UrlEncode(
    createHmac('sha256', secret).update(`${header}.${body}`).digest()
  );
  const actualBuf = Buffer.from(sig, 'utf8');
  const expectedBuf = Buffer.from(expectedSig, 'utf8');
  if (actualBuf.length !== expectedBuf.length || !timingSafeEqual(actualBuf, expectedBuf)) {
    const error = new Error('Invalid authentication token signature.');
    error.statusCode = 401;
    throw error;
  }

  let payload;
  try {
    payload = JSON.parse(base64UrlDecode(body));
  } catch {
    const error = new Error('Malformed authentication token.');
    error.statusCode = 401;
    throw error;
  }

  if (typeof payload?.exp !== 'number' || nowMs >= payload.exp) {
    const error = new Error('Your session expired. Please sign in again.');
    error.statusCode = 401;
    throw error;
  }
  if (
    typeof payload?.sub !== 'number' ||
    (payload.role !== 'admin' && payload.role !== 'salesman')
  ) {
    const error = new Error('Invalid authentication token claims.');
    error.statusCode = 401;
    throw error;
  }
  return payload;
}

export function normalizeEmail(email) {
  return typeof email === 'string' ? email.trim().toLowerCase() : '';
}

export function isValidEmail(email) {
  const clean = normalizeEmail(email);
  return clean.length <= 254 && /^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(clean);
}

const OTP_RESET_TOKEN_TTL_MS = 10 * 60 * 1000;

export function generateNumericOtp() {
  return randomInt(0, 1_000_000).toString().padStart(6, '0');
}

export function hashOtp(otp, { secret }) {
  if (!secret || secret.length < 32) {
    throw new Error('OTP hashing secret must be at least 32 characters.');
  }
  const cleanOtp = String(otp ?? '').trim();
  if (!/^\d{6}$/.test(cleanOtp)) {
    throw new Error('OTP must be a 6-digit numeric code.');
  }
  const otpSalt = randomBytes(16).toString('hex');
  const otpHash = createHmac('sha256', secret)
    .update(`${otpSalt}:${cleanOtp}`)
    .digest('hex');
  return { otpSalt, otpHash };
}

export function verifyOtpHash(otp, otpSalt, storedHashHex, { secret }) {
  if (!secret || secret.length < 32 || !otpSalt || !storedHashHex) {
    return false;
  }
  const cleanOtp = String(otp ?? '').trim();
  if (!/^\d{6}$/.test(cleanOtp)) {
    return false;
  }
  const computedHex = createHmac('sha256', secret)
    .update(`${otpSalt}:${cleanOtp}`)
    .digest('hex');
  const actualBuf = Buffer.from(computedHex, 'hex');
  const expectedBuf = Buffer.from(storedHashHex, 'hex');
  if (actualBuf.length !== expectedBuf.length) {
    return false;
  }
  return timingSafeEqual(actualBuf, expectedBuf);
}

export function issueOtpResetToken(
  { otpId, userId, email },
  { secret, nowMs = Date.now(), ttlMs = OTP_RESET_TOKEN_TTL_MS }
) {
  if (!secret || secret.length < 32) {
    throw new Error('OTP reset token secret must be at least 32 characters.');
  }
  const payload = {
    purpose: 'password_reset_otp',
    otpId: Number(otpId),
    userId: Number(userId),
    email: normalizeEmail(email),
    iat: nowMs,
    exp: nowMs + ttlMs,
  };
  const header = base64UrlEncode(JSON.stringify({ alg: 'HS256', typ: 'JWT' }));
  const body = base64UrlEncode(JSON.stringify(payload));
  const signature = base64UrlEncode(
    createHmac('sha256', secret).update(`${header}.${body}`).digest()
  );
  return {
    resetToken: `${header}.${body}.${signature}`,
    expiresAt: payload.exp,
  };
}

export function verifyOtpResetToken(token, { secret, nowMs = Date.now() }) {
  if (!secret || secret.length < 32) {
    throw new Error('OTP reset token secret must be at least 32 characters.');
  }
  if (typeof token !== 'string' || !token.trim()) {
    const error = new Error('Missing password reset verification token.');
    error.statusCode = 400;
    throw error;
  }
  const parts = token.trim().split('.');
  if (parts.length !== 3) {
    const error = new Error('Invalid password reset verification token.');
    error.statusCode = 400;
    throw error;
  }
  const [header, body, sig] = parts;
  const expectedSig = base64UrlEncode(
    createHmac('sha256', secret).update(`${header}.${body}`).digest()
  );
  const actualBuf = Buffer.from(sig, 'utf8');
  const expectedBuf = Buffer.from(expectedSig, 'utf8');
  if (actualBuf.length !== expectedBuf.length || !timingSafeEqual(actualBuf, expectedBuf)) {
    const error = new Error('Invalid password reset verification token.');
    error.statusCode = 401;
    throw error;
  }

  let payload;
  try {
    payload = JSON.parse(base64UrlDecode(body));
  } catch {
    const error = new Error('Malformed password reset verification token.');
    error.statusCode = 400;
    throw error;
  }

  if (
    payload?.purpose !== 'password_reset_otp' ||
    typeof payload?.exp !== 'number' ||
    nowMs >= payload.exp ||
    !Number.isInteger(payload?.otpId) ||
    !Number.isInteger(payload?.userId) ||
    !isValidEmail(payload?.email)
  ) {
    const error = new Error('Your OTP verification expired. Please request a new code.');
    error.statusCode = 401;
    throw error;
  }
  return payload;
}
