import { generateNumericOtp, isValidEmail } from './auth-crypto.mjs';
import {
    getEmailProviderStatus,
    sendVerificationOtpEmail,
} from './email-service.mjs';
import { loadBackendEnv } from './load-env.mjs';
import { createPostgresStore, initializePostgresSchema } from './pg-store.mjs';
import { createSqliteStore, openCentralSqliteDatabase, resolveCentralSqlitePath } from './sqlite-store.mjs';

/**
 * Verifies backend configuration WITHOUT printing any secret values.
 * Uses central SQLite by default (no external PostgreSQL required).
 * Optional flag:
 *   node verify-setup.mjs --send-test-otp you@example.com
 */
loadBackendEnv();

const args = process.argv.slice(2);
const testFlagIdx = args.indexOf('--send-test-otp');
const testRecipient = testFlagIdx >= 0 ? (args[testFlagIdx + 1] ?? '').trim() : '';

function isPlaceholder(val) {
  return !val || /REPLACE_WITH|YOUR_|yourdomain\.com/i.test(val);
}

const databaseUrl = (process.env.DATABASE_URL ?? '').trim();
const apiTokenSecret = (process.env.API_TOKEN_SECRET ?? '').trim();
const otpHashSecret = (process.env.OTP_HASH_SECRET ?? '').trim();
const resendApiKey = (process.env.RESEND_API_KEY ?? '').trim();
const emailFrom = (process.env.EMAIL_FROM ?? '').trim();
const emailStatus = getEmailProviderStatus();

const checks = [
  [databaseUrl ? 'Database engine: PostgreSQL (DATABASE_URL)' : 'Database engine: Central SQLite (built-in)', true],
  ['API_TOKEN_SECRET (>= 32 chars)', !isPlaceholder(apiTokenSecret) && apiTokenSecret.length >= 32],
  ['OTP_HASH_SECRET (optional, >= 32 chars)', otpHashSecret ? (!isPlaceholder(otpHashSecret) && otpHashSecret.length >= 32) : true],
  ['RESEND_API_KEY', !isPlaceholder(resendApiKey)],
  ['EMAIL_FROM (verified Resend sender)', !isPlaceholder(emailFrom)],
];

console.log('--- PapaOrders Backend Configuration Check ---');
for (const [label, ok] of checks) {
  console.log(`${ok ? 'OK     ' : 'MISSING'}  ${label}`);
}
if (emailFrom && /@resend\.dev\b/i.test(emailFrom)) {
  console.log('WARN     EMAIL_FROM uses onboarding@resend.dev (sandbox: only delivers to your own Resend account email until you verify a domain).');
}
console.log(`Email provider ready: ${emailStatus.configured ? emailStatus.provider.toUpperCase() : 'NONE'}`);

if (!isPlaceholder(databaseUrl)) {
  const { Pool } = await import('pg');
  const pool = new Pool({ connectionString: databaseUrl });
  try {
    await initializePostgresSchema(pool);
    const store = createPostgresStore(pool);
    const hasAdmin = await store.hasApprovedAdmin();
    console.log(`OK       PostgreSQL connected & schema verified (hasApprovedAdmin=${hasAdmin})`);
  } catch (error) {
    console.error('FAIL     PostgreSQL connection failed:', error instanceof Error ? error.message : error);
    process.exitCode = 1;
  } finally {
    await pool.end();
  }
} else {
  const sqlitePath = resolveCentralSqlitePath();
  let db;
  try {
    const opened = openCentralSqliteDatabase(sqlitePath);
    db = opened.db;
    const store = createSqliteStore(db);
    await store.ping();
    const hasAdmin = await store.hasApprovedAdmin();
    console.log(`OK       Central SQLite ready at ${opened.dbPath} (hasApprovedAdmin=${hasAdmin})`);
  } catch (error) {
    console.error('FAIL     Central SQLite check failed:', error instanceof Error ? error.message : error);
    process.exitCode = 1;
  } finally {
    if (db) db.close();
  }
}

if (testRecipient) {
  if (!isValidEmail(testRecipient)) {
    console.error('FAIL     Invalid email passed to --send-test-otp.');
    process.exit(1);
  }
  if (!emailStatus.configured) {
    console.error('FAIL     Cannot send live test email: RESEND_API_KEY and verified EMAIL_FROM are not configured in backend/.env.');
    process.exit(1);
  }
  const otp = generateNumericOtp();
  try {
    const result = await sendVerificationOtpEmail({
      to: testRecipient,
      otp,
      fullName: 'PapaOrders Resend Verification',
      purpose: 'registration',
      role: 'admin',
      expiresInMinutes: 5,
    });
    console.log(`OK       Resend accepted test OTP email (id=${result.id}). Check inbox for ${testRecipient}.`);
  } catch (error) {
    console.error('FAIL     Test OTP email delivery failed:', error instanceof Error ? error.message : error);
    process.exitCode = 1;
  }
}
