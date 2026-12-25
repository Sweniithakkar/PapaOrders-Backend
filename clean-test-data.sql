-- PapaOrders PostgreSQL test-data cleanup script.
-- IMPORTANT: Take a full backup FIRST before running this file!
--   pg_dump "$DATABASE_URL" -Fc -f "papaorders-backup-$(date +%Y%m%d-%H%M%S).dump"
--
-- This removes all test accounts, pending approvals, OTPs, dummy orders, shops, areas,
-- and products while preserving the complete database schema and indexes.

BEGIN;

TRUNCATE TABLE
  password_reset_otps,
  order_items,
  orders,
  daily_visits,
  shops,
  products,
  areas,
  users
RESTART IDENTITY CASCADE;

COMMIT;

-- After running this, the FIRST user registering as Admin via POST /api/auth/register
-- will atomically become the approved Main Admin.
