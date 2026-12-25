import { hashPassword, isValidEmail, normalizeEmail } from './auth-crypto.mjs';
import { loadBackendEnv } from './load-env.mjs';
import { createPostgresStore, initializePostgresSchema } from './pg-store.mjs';
import { createSqliteStore, openCentralSqliteDatabase, resolveCentralSqlitePath } from './sqlite-store.mjs';

loadBackendEnv();

const DATABASE_URL = (process.env.DATABASE_URL ?? '').trim();
const ADMIN_USERNAME = (process.env.ADMIN_USERNAME ?? '').trim();
const ADMIN_EMAIL = process.env.ADMIN_EMAIL ? normalizeEmail(process.env.ADMIN_EMAIL) : null;
const ADMIN_FULL_NAME = (process.env.ADMIN_FULL_NAME ?? '').trim() || ADMIN_USERNAME;
const ADMIN_PASSWORD = process.env.ADMIN_PASSWORD ?? '';

if (!ADMIN_USERNAME || ADMIN_PASSWORD.length < 5) {
  console.error('Set ADMIN_USERNAME and ADMIN_PASSWORD (min 5 chars) to bootstrap the Admin account.');
  process.exit(1);
}
if (ADMIN_EMAIL && !isValidEmail(ADMIN_EMAIL)) {
  console.error('ADMIN_EMAIL is not a valid email address.');
  process.exit(1);
}

let store;
let closeDb;
if (DATABASE_URL) {
  const { Pool } = await import('pg');
  const pool = new Pool({ connectionString: DATABASE_URL });
  await initializePostgresSchema(pool);
  store = createPostgresStore(pool);
  closeDb = () => pool.end();
} else {
  const { db, dbPath } = openCentralSqliteDatabase(resolveCentralSqlitePath());
  console.log(`Using central SQLite database: ${dbPath}`);
  store = createSqliteStore(db);
  closeDb = () => db.close();
}

try {
  const existing = await store.findUserByIdentifierAndRole(ADMIN_USERNAME, 'admin');
  if (existing) {
    console.log(`Admin account "${ADMIN_USERNAME}" already exists; leaving it untouched.`);
  } else {
    const hashed = await hashPassword(ADMIN_PASSWORD);
    const created = await store.createUser({
      username: ADMIN_USERNAME,
      fullName: ADMIN_FULL_NAME,
      email: ADMIN_EMAIL,
      role: 'admin',
      approvalStatus: 'approved',
      ...hashed,
    });
    console.log(`Created Admin account "${created.username}" (id=${created.id}).`);
  }
} finally {
  await closeDb();
}
