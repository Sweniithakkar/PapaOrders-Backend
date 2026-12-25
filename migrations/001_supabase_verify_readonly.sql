-- =============================================================================
-- PapaOrders Phase 2: Read-Only Verification SQL for Supabase
-- Run this in Supabase SQL Editor (project szavvkbflttsgsauzsiz) AFTER executing
-- 001_supabase_initial_schema.sql.
-- Strictly READ-ONLY: executes SELECT queries only.
-- =============================================================================

-- 1. Confirm all 9 PapaOrders tables + untouched public.blog exist, with rowsecurity = true.
-- Expected: 10 rows (9 PapaOrders tables + blog), ALL rowsecurity = true.
SELECT
  tablename,
  rowsecurity AS rls_enabled,
  CASE WHEN tablename = 'blog' THEN 'existing (untouched)' ELSE 'papaorders' END AS owner_group
FROM pg_tables
WHERE schemaname = 'public'
  AND tablename IN (
    'blog',
    'users',
    'areas',
    'shops',
    'products',
    'orders',
    'order_items',
    'daily_visits',
    'password_reset_otps',
    'registration_otps'
  )
ORDER BY owner_group, tablename;

-- 2. Confirm ZERO RLS policies exist on the 9 PapaOrders tables (default-deny).
-- Expected: 0 rows returned.
SELECT
  schemaname,
  tablename,
  policyname,
  roles,
  cmd
FROM pg_policies
WHERE schemaname = 'public'
  AND tablename IN (
    'users',
    'areas',
    'shops',
    'products',
    'orders',
    'order_items',
    'daily_visits',
    'password_reset_otps',
    'registration_otps'
  )
ORDER BY tablename, policyname;

-- 3. Confirm all expected indexes (custom + primary key + unique constraints) exist.
SELECT
  tablename,
  indexname,
  indexdef
FROM pg_indexes
WHERE schemaname = 'public'
  AND tablename IN (
    'users',
    'areas',
    'shops',
    'products',
    'orders',
    'order_items',
    'daily_visits',
    'password_reset_otps',
    'registration_otps'
  )
ORDER BY tablename, indexname;

-- 4. Confirm all foreign key relationships and ON UPDATE / ON DELETE rules.
-- Expected: 10 foreign key constraints.
SELECT
  tc.table_name,
  kcu.column_name,
  ccu.table_name AS references_table,
  ccu.column_name AS references_column,
  rc.update_rule,
  rc.delete_rule
FROM information_schema.table_constraints tc
JOIN information_schema.key_column_usage kcu
  ON tc.constraint_name = kcu.constraint_name
 AND tc.table_schema = kcu.table_schema
JOIN information_schema.constraint_column_usage ccu
  ON ccu.constraint_name = tc.constraint_name
 AND ccu.table_schema = tc.table_schema
JOIN information_schema.referential_constraints rc
  ON rc.constraint_name = tc.constraint_name
 AND rc.constraint_schema = tc.table_schema
WHERE tc.constraint_type = 'FOREIGN KEY'
  AND tc.table_schema = 'public'
  AND tc.table_name IN (
    'users',
    'areas',
    'shops',
    'products',
    'orders',
    'order_items',
    'daily_visits',
    'password_reset_otps',
    'registration_otps'
  )
ORDER BY tc.table_name, kcu.column_name;

-- 5. Confirm all 9 tables are empty right after schema migration (no premature data migration).
SELECT 'users' AS table_name, COUNT(*) AS row_count FROM public.users
UNION ALL SELECT 'areas', COUNT(*) FROM public.areas
UNION ALL SELECT 'shops', COUNT(*) FROM public.shops
UNION ALL SELECT 'products', COUNT(*) FROM public.products
UNION ALL SELECT 'orders', COUNT(*) FROM public.orders
UNION ALL SELECT 'order_items', COUNT(*) FROM public.order_items
UNION ALL SELECT 'daily_visits', COUNT(*) FROM public.daily_visits
UNION ALL SELECT 'password_reset_otps', COUNT(*) FROM public.password_reset_otps
UNION ALL SELECT 'registration_otps', COUNT(*) FROM public.registration_otps
ORDER BY table_name;
