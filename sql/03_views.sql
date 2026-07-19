-- ============================================================================
-- DataVault: 03_views.sql
-- Executive aggregate materialized views + access-controlled RPC wrappers.
-- Run after 02_roles_and_rls.sql.
--
-- Executives see AGGREGATES ONLY, never raw rows. Materialized views are
-- not subject to Row Level Security in Postgres, so row-level policies
-- cannot protect them. Instead we:
--   1. Do NOT grant SELECT on the matviews to `authenticated`/`anon` at
--      all, so they are unreachable directly via the PostgREST API.
--   2. Expose them only through SECURITY DEFINER functions that check
--      current_app_role() = 'executive' themselves before returning data.
-- This is the standard Supabase pattern for controlling matview access.
-- ============================================================================

DROP MATERIALIZED VIEW IF EXISTS public.exec_hr_summary;
DROP MATERIALIZED VIEW IF EXISTS public.exec_sales_summary;

-- Per-department headcount, salary spread, and average performance.
CREATE MATERIALIZED VIEW public.exec_hr_summary AS
SELECT
    department,
    COUNT(*)                          AS headcount,
    ROUND(AVG(salary))                AS avg_salary,
    MIN(salary)                       AS min_salary,
    MAX(salary)                       AS max_salary,
    ROUND(AVG(performance_score), 2)  AS avg_performance_score
FROM public.employees
GROUP BY department;

-- Per-region and per-product sales totals, combined into one summary via a
-- `dimension_type` discriminator column (region | product).
CREATE MATERIALIZED VIEW public.exec_sales_summary AS
SELECT 'region' AS dimension_type, region AS dimension_value,
       SUM(amount)               AS total_revenue,
       COUNT(*)                  AS transaction_count,
       ROUND(AVG(amount), 2)     AS avg_deal_size
FROM public.sales_transactions
GROUP BY region
UNION ALL
SELECT 'product' AS dimension_type, product AS dimension_value,
       SUM(amount)               AS total_revenue,
       COUNT(*)                  AS transaction_count,
       ROUND(AVG(amount), 2)     AS avg_deal_size
FROM public.sales_transactions
GROUP BY product;

-- No direct grants to `authenticated`/`anon` — access is only through the
-- SECURITY DEFINER functions below. (There is nothing to REVOKE yet since
-- new objects start with no grants to non-owner roles, but this documents
-- the intent explicitly and keeps the file idempotent if grants are ever
-- added elsewhere.)
REVOKE ALL ON public.exec_hr_summary FROM PUBLIC, authenticated, anon;
REVOKE ALL ON public.exec_sales_summary FROM PUBLIC, authenticated, anon;

-- ----------------------------------------------------------------------------
-- Access-controlled RPC wrappers. SECURITY DEFINER runs with the function
-- owner's privileges (able to read the matviews) but re-checks the
-- caller's app_role claim internally before returning anything.
-- ----------------------------------------------------------------------------
CREATE OR REPLACE FUNCTION public.get_exec_hr_summary()
RETURNS SETOF public.exec_hr_summary
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = public
AS $$
BEGIN
    PERFORM public.require_app_role(ARRAY['executive']);
    RETURN QUERY SELECT * FROM public.exec_hr_summary;
END;
$$;

CREATE OR REPLACE FUNCTION public.get_exec_sales_summary()
RETURNS SETOF public.exec_sales_summary
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = public
AS $$
BEGIN
    PERFORM public.require_app_role(ARRAY['executive']);
    RETURN QUERY SELECT * FROM public.exec_sales_summary;
END;
$$;

REVOKE ALL ON FUNCTION public.get_exec_hr_summary() FROM PUBLIC;
REVOKE ALL ON FUNCTION public.get_exec_sales_summary() FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.get_exec_hr_summary() TO authenticated;
GRANT EXECUTE ON FUNCTION public.get_exec_sales_summary() TO authenticated;

-- ----------------------------------------------------------------------------
-- Manual refresh. Matviews do not auto-update; call this after re-seeding
-- (see docs/DATA-GOVERNANCE.md, Known Limitations).
-- ----------------------------------------------------------------------------
CREATE OR REPLACE FUNCTION public.refresh_exec_views()
RETURNS void
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = public
AS $$
BEGIN
    PERFORM public.require_app_role(ARRAY['executive']);
    REFRESH MATERIALIZED VIEW public.exec_hr_summary;
    REFRESH MATERIALIZED VIEW public.exec_sales_summary;
END;
$$;

REVOKE ALL ON FUNCTION public.refresh_exec_views() FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.refresh_exec_views() TO authenticated;
