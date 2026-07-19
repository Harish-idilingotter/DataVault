-- ============================================================================
-- DataVault: 02_roles_and_rls.sql
-- Application roles, Row Level Security policies, and the column-safe view.
-- Run after 01_schema.sql.
--
-- Design decision: PostgREST maps every API caller to the single Postgres
-- role `authenticated` (or `anon`), so we cannot use native Postgres roles
-- to distinguish hr_analyst / sales_analyst / executive. Instead we model
-- app roles via a JWT custom claim `app_role`, stored in each Supabase Auth
-- user's `app_metadata`. RLS policies read that claim through
-- current_app_role() below.
--
-- The three Auth users (one per role) are created via the Supabase Admin
-- API in src/seed_data.py (create_role_auth_users), NOT via raw SQL —
-- inserting directly into auth.users is unsupported/fragile; app_metadata
-- must be set through the Admin API.
-- ============================================================================

-- ----------------------------------------------------------------------------
-- Helper: read the app_role custom claim out of the caller's JWT.
-- ----------------------------------------------------------------------------
CREATE OR REPLACE FUNCTION public.current_app_role() RETURNS text
LANGUAGE sql STABLE AS $$
  SELECT COALESCE(auth.jwt() -> 'app_metadata' ->> 'app_role', 'none');
$$;

-- ----------------------------------------------------------------------------
-- Helper: hard-deny gate. Returns TRUE if the caller's app_role is in the
-- allowed list; otherwise RAISES rather than silently filtering rows.
--
-- Why raise instead of just returning FALSE? A plain `USING (false)` policy
-- makes Postgres/PostgREST return an empty result set (HTTP 200, 0 rows) for
-- disallowed roles, which is indistinguishable from "no data exists" and is
-- awkward to prove/demonstrate. Raising an exception surfaces an explicit,
-- auditable database-level error — this is the "RLS enforcement" proof the
-- notebook demonstrates in Section 5 (denied query caught and displayed).
-- ----------------------------------------------------------------------------
CREATE OR REPLACE FUNCTION public.require_app_role(allowed_roles text[]) RETURNS boolean
LANGUAGE plpgsql STABLE AS $$
DECLARE
  role text := public.current_app_role();
BEGIN
  IF role = ANY(allowed_roles) THEN
    RETURN TRUE;
  END IF;
  RAISE EXCEPTION 'Access denied for app_role "%": requires one of %', role, allowed_roles;
END;
$$;

-- ----------------------------------------------------------------------------
-- employees: enable + force RLS, grant table-level SELECT to the shared
-- `authenticated` Postgres role, then gate actual row access via policy.
-- ----------------------------------------------------------------------------
ALTER TABLE public.employees ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.employees FORCE ROW LEVEL SECURITY;

GRANT SELECT ON public.employees TO authenticated;

-- Only hr_analyst may read the raw employees table directly.
-- sales_analyst is deliberately excluded here: RLS is row-level, not
-- column-level, so it cannot hide salary/email on a per-column basis.
-- sales_analyst instead reads public.employees_safe below, which
-- computes masking in SQL. executive gets no row-level access at all —
-- executives see aggregates only (see 03_views.sql).
CREATE POLICY employees_hr_analyst_select ON public.employees
    FOR SELECT
    USING (public.require_app_role(ARRAY['hr_analyst']));

-- ----------------------------------------------------------------------------
-- sales_transactions: enable + force RLS; only sales_analyst may read.
-- hr_analyst is intentionally given NO access (not even masked) — least
-- privilege: HR has no operational need for sales transaction detail, and
-- granting "read everything" access by default is how over-broad access
-- accumulates. If a future requirement needs cross-department reporting,
-- that should go through the executive aggregate views, not a raw grant.
-- ----------------------------------------------------------------------------
ALTER TABLE public.sales_transactions ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.sales_transactions FORCE ROW LEVEL SECURITY;

GRANT SELECT ON public.sales_transactions TO authenticated;

CREATE POLICY sales_transactions_sales_analyst_select ON public.sales_transactions
    FOR SELECT
    USING (public.require_app_role(ARRAY['sales_analyst']));

-- ----------------------------------------------------------------------------
-- employees_safe: column-safe view for sales_analyst (and hr_analyst, who
-- already has full raw access anyway). Masking is computed in SQL so a
-- sales_analyst cannot retrieve raw salary/email even by bypassing the
-- Python layer entirely — this is the DB-level half of DataVault's
-- defense-in-depth masking (src/masking.py is the app-level half).
--
-- This view is owned by the migration-running role (Postgres superuser in
-- the Supabase SQL editor), which bypasses RLS on the underlying table by
-- definition — so the view's own WHERE guard (require_app_role) is the
-- actual access control here, not the employees table's RLS policy.
-- ----------------------------------------------------------------------------
CREATE OR REPLACE VIEW public.employees_safe AS
SELECT
    id,
    name,
    substr(email, 1, 1) || '***@' || split_part(email, '@', 2) AS masked_email,
    CASE
        WHEN salary < 40000  THEN '<40K'
        WHEN salary < 60000  THEN '40K-60K'
        WHEN salary < 80000  THEN '60K-80K'
        WHEN salary < 100000 THEN '80K-100K'
        WHEN salary < 120000 THEN '100K-120K'
        ELSE '120K+'
    END AS salary_band,
    department
FROM public.employees
WHERE public.require_app_role(ARRAY['sales_analyst', 'hr_analyst']);

GRANT SELECT ON public.employees_safe TO authenticated;
