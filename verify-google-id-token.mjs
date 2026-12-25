import { createHmac, createPublicKey, randomBytes, timingSafeEqual, verify } from 'node:crypto';

const GOOGLE_JWKS_URL = 'https://www.googleapis.com/oauth2/v3/certs';
const GOOGLE_ISSUERS = new Set(['https://accounts.google.com', 'accounts.google.com']);
const DEFAULT_CLOCK_SKEW_SECONDS = 60;
const RECOVERY_PROOF_TTL_MS = 10 * 60 * 1000;

let cachedKeys = null;
let cachedKeysExpiresAt = 0;

function base64UrlDecodeToBuffer(segment) {
  const normalized = segment.replace(/-/g, '+').replace(/_/g, '/');
  const padded = normalized + '='.repeat((4 - (normalized.length % 4)) % 4);
  return Buffer.from(padded, 'base64');
}

function base64UrlEncode(bufferOrString) {
  return Buffer.from(bufferOrString)
    .toString('base64')
    .replace(/\+/g, '-')
    .replace(/\//g, '_')
    .replace(/=+$/g, '');
}

function parseMaxAgeSeconds(cacheControlHeader) {
  if (!cacheControlHeader) return 3600;
  const match = /max-age=(\d+)/i.exec(cacheControlHeader);
  return match ? Math.max(60, Number(match[1])) : 3600;
}

export async function fetchGoogleJwks({ forceRefresh = false, fetchImpl = fetch } = {}) {
  const now = Date.now();
  if (!forceRefresh && cachedKeys && now < cachedKeysExpiresAt) {
    return cachedKeys;
  }

  const response = await fetchImpl(GOOGLE_JWKS_URL, {
    headers: { accept: 'application/json' },
  });
  if (!response.ok) {
    throw new Error(`Failed to fetch Google signing keys (HTTP ${response.status}).`);
  }

  const data = await response.json();
  if (!Array.isArray(data?.keys) || data.keys.length === 0) {
    throw new Error('Google JWKS response did not contain signing keys.');
  }

  const maxAgeSeconds = parseMaxAgeSeconds(response.headers?.get?.('cache-control'));
  cachedKeys = data.keys;
  cachedKeysExpiresAt = now + maxAgeSeconds * 1000;
  return cachedKeys;
}

export function clearJwksCache() {
  cachedKeys = null;
  cachedKeysExpiresAt = 0;
}

export async function verifyGoogleIdToken(
  idToken,
  {
    expectedAudience,
    nowMs = Date.now(),
    clockSkewSeconds = DEFAULT_CLOCK_SKEW_SECONDS,
    keys = null,
    fetchImpl = fetch,
  }
) {
  if (!expectedAudience || typeof expectedAudience !== 'string') {
    throw new Error('Server is missing GOOGLE_WEB_CLIENT_ID configuration.');
  }
  if (typeof idToken !== 'string' || !idToken.trim()) {
    const error = new Error('Missing Google ID token.');
    error.statusCode = 400;
    throw error;
  }

  const segments = idToken.trim().split('.');
  if (segments.length !== 3) {
    const error = new Error('Malformed Google ID token.');
    error.statusCode = 401;
    throw error;
  }

  const [headerSegment, payloadSegment, signatureSegment] = segments;
  let header;
  let payload;
  try {
    header = JSON.parse(base64UrlDecodeToBuffer(headerSegment).toString('utf8'));
    payload = JSON.parse(base64UrlDecodeToBuffer(payloadSegment).toString('utf8'));
  } catch {
    const error = new Error('Could not parse Google ID token.');
    error.statusCode = 401;
    throw error;
  }

  if (header?.alg !== 'RS256' || typeof header?.kid !== 'string' || !header.kid) {
    const error = new Error('Unsupported Google ID token algorithm or missing key ID.');
    error.statusCode = 401;
    throw error;
  }

  let signingKeys = keys ?? (await fetchGoogleJwks({ fetchImpl }));
  let jwk = signingKeys.find((candidate) => candidate.kid === header.kid && candidate.kty === 'RSA');

  // Google rotates signing keys periodically; retry once with a fresh JWKS fetch.
  if (!jwk && !keys) {
    signingKeys = await fetchGoogleJwks({ forceRefresh: true, fetchImpl });
    jwk = signingKeys.find((candidate) => candidate.kid === header.kid && candidate.kty === 'RSA');
  }

  if (!jwk) {
    const error = new Error('Google signing key not found for this token.');
    error.statusCode = 401;
    throw error;
  }

  const publicKey = createPublicKey({ key: jwk, format: 'jwk' });
  const signedData = Buffer.from(`${headerSegment}.${payloadSegment}`, 'utf8');
  const signatureBytes = base64UrlDecodeToBuffer(signatureSegment);
  const signatureValid = verify('RSA-SHA256', signedData, publicKey, signatureBytes);
  if (!signatureValid) {
    const error = new Error('Invalid Google ID token signature.');
    error.statusCode = 401;
    throw error;
  }

  const nowSeconds = Math.floor(nowMs / 1000);
  if (!GOOGLE_ISSUERS.has(payload?.iss)) {
    const error = new Error('Invalid Google ID token issuer.');
    error.statusCode = 401;
    throw error;
  }

  const audienceMatches =
    payload?.aud === expectedAudience ||
    (Array.isArray(payload?.aud) && payload.aud.includes(expectedAudience));
  if (!audienceMatches) {
    const error = new Error('Google ID token audience does not match this app.');
    error.statusCode = 401;
    throw error;
  }

  if (typeof payload?.exp !== 'number' || payload.exp + clockSkewSeconds <= nowSeconds) {
    const error = new Error('Google ID token has expired.');
    error.statusCode = 401;
    throw error;
  }

  if (typeof payload?.iat === 'number' && payload.iat - clockSkewSeconds > nowSeconds) {
    const error = new Error('Google ID token issue time is in the future.');
    error.statusCode = 401;
    throw error;
  }

  if (payload?.email_verified !== true) {
    const error = new Error('Your Google email address must be verified.');
    error.statusCode = 403;
    throw error;
  }

  const email = typeof payload?.email === 'string' ? payload.email.trim().toLocaleLowerCase() : '';
  const googleSub = typeof payload?.sub === 'string' ? payload.sub.trim() : '';
  if (!email || !googleSub) {
    const error = new Error('Google ID token is missing required account claims.');
    error.statusCode = 401;
    throw error;
  }

  return {
    email,
    googleSub,
    emailVerified: true,
    name: typeof payload?.name === 'string' ? payload.name : null,
    avatarUrl: typeof payload?.picture === 'string' ? payload.picture : null,
    tokenExpiresAt: payload.exp * 1000,
  };
}

export function issueRecoveryProof(verifiedProfile, { signingSecret, nowMs = Date.now() }) {
  if (!signingSecret || signingSecret.length < 32) {
    throw new Error('RECOVERY_SIGNING_SECRET must be at least 32 characters.');
  }

  const expiresAt = nowMs + RECOVERY_PROOF_TTL_MS;
  const payload = {
    purpose: 'papaorders-password-recovery',
    email: verifiedProfile.email,
    sub: verifiedProfile.googleSub,
    jti: randomBytes(16).toString('hex'),
    iat: nowMs,
    exp: expiresAt,
  };
  const encodedPayload = base64UrlEncode(JSON.stringify(payload));
  const signature = base64UrlEncode(
    createHmac('sha256', signingSecret).update(encodedPayload).digest()
  );

  return {
    recoveryProof: `${encodedPayload}.${signature}`,
    expiresAt,
    jti: payload.jti,
  };
}

export function verifyRecoveryProof(
  recoveryProof,
  { signingSecret, expectedEmail, expectedGoogleSub, nowMs = Date.now() }
) {
  if (!signingSecret || signingSecret.length < 32) {
    throw new Error('RECOVERY_SIGNING_SECRET must be at least 32 characters.');
  }
  if (typeof recoveryProof !== 'string') {
    const error = new Error('Missing recovery proof token.');
    error.statusCode = 401;
    throw error;
  }

  const parts = recoveryProof.split('.');
  if (parts.length !== 2) {
    const error = new Error('Malformed recovery proof token.');
    error.statusCode = 401;
    throw error;
  }

  const [encodedPayload, encodedSignature] = parts;
  const expectedSig = base64UrlEncode(
    createHmac('sha256', signingSecret).update(encodedPayload).digest()
  );
  const actualBuf = Buffer.from(encodedSignature, 'utf8');
  const expectedBuf = Buffer.from(expectedSig, 'utf8');
  if (actualBuf.length !== expectedBuf.length || !timingSafeEqual(actualBuf, expectedBuf)) {
    const error = new Error('Invalid recovery proof signature.');
    error.statusCode = 401;
    throw error;
  }

  let payload;
  try {
    payload = JSON.parse(base64UrlDecodeToBuffer(encodedPayload).toString('utf8'));
  } catch {
    const error = new Error('Could not parse recovery proof token.');
    error.statusCode = 401;
    throw error;
  }

  if (payload?.purpose !== 'papaorders-password-recovery') {
    const error = new Error('Invalid recovery proof purpose.');
    error.statusCode = 401;
    throw error;
  }
  if (typeof payload?.exp !== 'number' || nowMs >= payload.exp) {
    const error = new Error('Your recovery session expired. Please verify with Google again.');
    error.statusCode = 401;
    throw error;
  }
  if (
    expectedEmail &&
    payload.email !== expectedEmail.trim().toLocaleLowerCase()
  ) {
    const error = new Error('Recovery proof email does not match.');
    error.statusCode = 403;
    throw error;
  }
  if (expectedGoogleSub && payload.sub !== expectedGoogleSub.trim()) {
    const error = new Error('Recovery proof Google account does not match.');
    error.statusCode = 403;
    throw error;
  }
  if (typeof payload?.jti !== 'string' || !payload.jti) {
    const error = new Error('Recovery proof is missing a token identifier.');
    error.statusCode = 401;
    throw error;
  }

  return payload;
}
