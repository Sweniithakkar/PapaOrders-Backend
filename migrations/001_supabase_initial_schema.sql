-- =============================================================================
-- PapaOrders Phase 2: Initial Supabase PostgreSQL Migration
-- Target project ref : szavvkbflttsgsauzsiz
-- Safety             : Idempotent & transactional (BEGIN ... COMMIT)
-- Existing tables    : NEVER touches, alters, or drops public.blog (or any other table)
-- Access control     : RLS ENABLED on all 9 PapaOrders tables (default-deny;
--                      ZERO anon / authenticated / PUBLIC policies)
-- Data migration     : Schema only — does NOT insert, update, or delete any rows
-- =============================================================================

BEGIN;

-- 1. users
CREATE TABLE IF NOT EXISTS public.users (
  id BIGSERIAL PRIMARY KEY,
  username TEXT NOT NULL,
  full_name TEXT,
  email TEXT,
  role TEXT NOT NULL CHECK (role IN ('admin', 'salesman')),
  approval_status TEXT NOT NULL DEFAULT 'pending' CHECK (approval_status IN ('approved', 'pending', 'rejected')),
  password_salt TEXT NOT NULL,
  password_hash TEXT NOT NULL,
  password_scheme TEXT NOT NULL DEFAULT 'scrypt-v1',
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE UNIQUE INDEX IF NOT EXISTS idx_users_username_lower
  ON public.users (LOWER(username));
CREATE UNIQUE INDEX IF NOT EXISTS idx_users_email_lower
  ON public.users (LOWER(email))
  WHERE email IS NOT NULL;

-- 2. areas
CREATE TABLE IF NOT EXISTS public.areas (
  id BIGSERIAL PRIMARY KEY,
  name TEXT NOT NULL,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE UNIQUE INDEX IF NOT EXISTS idx_areas_name_lower
  ON public.areas (LOWER(name));

-- 3. shops
CREATE TABLE IF NOT EXISTS public.shops (
  id BIGSERIAL PRIMARY KEY,
  name TEXT NOT NULL,
  owner_name TEXT,
  mobile TEXT,
  area_id BIGINT NOT NULL REFERENCES public.areas(id) ON UPDATE CASCADE ON DELETE RESTRICT,
  address TEXT,
  created_by_user_id BIGINT REFERENCES public.users(id) ON DELETE SET NULL,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_shops_area
  ON public.shops (area_id);
CREATE UNIQUE INDEX IF NOT EXISTS idx_shops_name_area_lower
  ON public.shops (LOWER(name), area_id);

-- 4. products
CREATE TABLE IF NOT EXISTS public.products (
  id BIGSERIAL PRIMARY KEY,
  name TEXT NOT NULL,
  code TEXT NOT NULL,
  unit TEXT NOT NULL,
  price NUMERIC(12, 2) CHECK (price IS NULL OR price >= 0),
  is_active BOOLEAN NOT NULL DEFAULT TRUE,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE UNIQUE INDEX IF NOT EXISTS idx_products_code_lower
  ON public.products (LOWER(code));

-- 5. orders
CREATE TABLE IF NOT EXISTS public.orders (
  id BIGSERIAL PRIMARY KEY,
  order_number TEXT NOT NULL UNIQUE,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  order_date DATE NOT NULL,
  area_id BIGINT NOT NULL REFERENCES public.areas(id) ON UPDATE CASCADE ON DELETE RESTRICT,
  shop_id BIGINT NOT NULL REFERENCES public.shops(id) ON UPDATE CASCADE ON DELETE RESTRICT,
  total_amount NUMERIC(12, 2),
  remarks TEXT,
  created_by_user_id BIGINT REFERENCES public.users(id) ON DELETE SET NULL,
  updated_by_user_id BIGINT REFERENCES public.users(id) ON DELETE SET NULL,
  updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_orders_date
  ON public.orders (order_date);
CREATE INDEX IF NOT EXISTS idx_orders_shop_date
  ON public.orders (shop_id, order_date);
CREATE INDEX IF NOT EXISTS idx_orders_created_by
  ON public.orders (created_by_user_id);

-- 6. order_items
CREATE TABLE IF NOT EXISTS public.order_items (
  id BIGSERIAL PRIMARY KEY,
  order_id BIGINT NOT NULL REFERENCES public.orders(id) ON DELETE CASCADE,
  product_id BIGINT NOT NULL REFERENCES public.products(id) ON UPDATE CASCADE ON DELETE RESTRICT,
  product_name TEXT NOT NULL,
  product_code TEXT NOT NULL,
  unit TEXT NOT NULL,
  quantity NUMERIC(12, 3) NOT NULL DEFAULT 0 CHECK (quantity >= 0),
  free_quantity NUMERIC(12, 3) NOT NULL DEFAULT 0 CHECK (free_quantity >= 0),
  unit_price NUMERIC(12, 2),
  line_total NUMERIC(12, 2),
  CHECK (quantity > 0 OR free_quantity > 0),
  UNIQUE (order_id, product_id)
);

CREATE INDEX IF NOT EXISTS idx_order_items_order
  ON public.order_items (order_id);
CREATE INDEX IF NOT EXISTS idx_order_items_product
  ON public.order_items (product_id);

-- 7. daily_visits
CREATE TABLE IF NOT EXISTS public.daily_visits (
  visit_date DATE PRIMARY KEY,
  area_id BIGINT NOT NULL REFERENCES public.areas(id) ON UPDATE CASCADE ON DELETE RESTRICT,
  updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

-- 8. password_reset_otps
CREATE TABLE IF NOT EXISTS public.password_reset_otps (
  id BIGSERIAL PRIMARY KEY,
  user_id BIGINT NOT NULL REFERENCES public.users(id) ON DELETE CASCADE,
  email TEXT NOT NULL,
  otp_salt TEXT NOT NULL,
  otp_hash TEXT NOT NULL,
  expires_at TIMESTAMPTZ NOT NULL,
  attempts INT NOT NULL DEFAULT 0,
  max_attempts INT NOT NULL DEFAULT 5,
  consumed_at TIMESTAMPTZ,
  last_sent_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_password_reset_otps_email
  ON public.password_reset_otps (LOWER(email), created_at DESC);
CREATE INDEX IF NOT EXISTS idx_password_reset_otps_user
  ON public.password_reset_otps (user_id, created_at DESC);

-- 9. registration_otps
CREATE TABLE IF NOT EXISTS public.registration_otps (
  id BIGSERIAL PRIMARY KEY,
  email TEXT NOT NULL,
  full_name TEXT,
  role TEXT NOT NULL CHECK (role IN ('admin', 'salesman')),
  otp_salt TEXT NOT NULL,
  otp_hash TEXT NOT NULL,
  expires_at TIMESTAMPTZ NOT NULL,
  attempts INT NOT NULL DEFAULT 0,
  max_attempts INT NOT NULL DEFAULT 5,
  consumed_at TIMESTAMPTZ,
  last_sent_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_registration_otps_email
  ON public.registration_otps (LOWER(email), created_at DESC);

-- Security: Enable Row Level Security (default-deny) on all 9 PapaOrders tables.
-- Zero policies are created so anon/authenticated roles cannot read or write directly
-- through Supabase PostgREST. Only the Render backend PostgreSQL connection accesses them.
ALTER TABLE public.users ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.areas ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.shops ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.products ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.orders ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.order_items ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.daily_visits ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.password_reset_otps ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.registration_otps ENABLE ROW LEVEL SECURITY;

COMMIT;
