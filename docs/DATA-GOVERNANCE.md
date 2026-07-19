# DataVault — Data Governance

This document describes how DataVault enforces role-based access control
over sensitive HR and sales data, at both the database and application
layers, and why each control exists.

## 1. Access Matrix

| Role            | employees (raw)     | employees_safe (view) | sales_transactions | exec_hr_summary / exec_sales_summary |
|-----------------|----------------------|------------------------|---------------------|----------------------------------------|
| hr_analyst      | ✅ full access        | ✅ (redundant, allowed) | ❌ no access         | ❌ no access                            |
| sales_analyst   | ❌ no access (RLS)    | 🔒 masked (email, salary→band) | ✅ full access | ❌ no access                            |
| executive       | ❌ no access           | ❌ no access             | ❌ no access         | ✅ aggregates only, via RPC functions   |

Legend: ✅ allowed · 🔒 allowed but masked · ❌ denied.

Every role is also denied at the application layer (`AnalyticsClient` raises
`PermissionError`) *before* any request reaches the database for
resources it isn't entitled to — see Section 4.

## 2. RLS Policies

All policies live in `sql/02_roles_and_rls.sql` / `sql/03_views.sql`. Each
is quoted below with a plain-English explanation.

### `current_app_role()`

```sql
CREATE OR REPLACE FUNCTION public.current_app_role() RETURNS text
LANGUAGE sql STABLE AS $$
  SELECT COALESCE(auth.jwt() -> 'app_metadata' ->> 'app_role', 'none');
$$;
```
Reads the `app_role` custom claim (`hr_analyst` / `sales_analyst` /
`executive`) out of the caller's JWT `app_metadata`. This is necessary
because PostgREST maps every API caller to the single Postgres role
`authenticated` — there is no native Postgres role per business role, so
the claim is the only way to distinguish them inside a policy.

### `require_app_role(allowed_roles)`

```sql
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
```
The shared gate used by every policy and view below. It **raises an
exception** for a disallowed role rather than quietly returning `false`.
A plain `USING (false)` policy makes Postgres return an empty result set
(HTTP 200, 0 rows), which is indistinguishable from "this table happens
to be empty" — it doesn't prove access was denied. Raising surfaces an
explicit, auditable database error, which is what lets the notebook
(Section 5) catch and display a real RLS denial.

### `employees` table

```sql
ALTER TABLE public.employees ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.employees FORCE ROW LEVEL SECURITY;
GRANT SELECT ON public.employees TO authenticated;

CREATE POLICY employees_hr_analyst_select ON public.employees
    FOR SELECT USING (public.require_app_role(ARRAY['hr_analyst']));
```
Only `hr_analyst` may read the raw table. `sales_analyst` is deliberately
excluded — RLS is row-level, not column-level, and cannot hide just the
`salary`/`email` columns, so `sales_analyst` is routed to
`employees_safe` instead (below). `executive` has no policy at all, so
any raw-table query raises.

### `sales_transactions` table

```sql
ALTER TABLE public.sales_transactions ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.sales_transactions FORCE ROW LEVEL SECURITY;
GRANT SELECT ON public.sales_transactions TO authenticated;

CREATE POLICY sales_transactions_sales_analyst_select ON public.sales_transactions
    FOR SELECT USING (public.require_app_role(ARRAY['sales_analyst']));
```
Only `sales_analyst` may read sales data. **`hr_analyst` is intentionally
given no access at all** (not even masked) — this was a deliberate
least-privilege decision: HR has no operational need for transaction-level
sales detail, and "read everything by default" is exactly how access
sprawl accumulates over time. If cross-department reporting is ever
needed, it should go through the executive aggregate views, not a raw
grant to HR.

### `employees_safe` view

```sql
CREATE OR REPLACE VIEW public.employees_safe AS
SELECT
    id, name,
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
```
Masking computed **in SQL**, so `sales_analyst` cannot retrieve a raw
salary or unmasked email even by bypassing the Python layer entirely and
querying Supabase directly. The view is owned by the migration-running
role, which bypasses the underlying table's RLS by definition — so the
view's own `WHERE require_app_role(...)` clause is the actual access
control here, not `employees`'s RLS policy.

### Executive materialized views

```sql
REVOKE ALL ON public.exec_hr_summary FROM PUBLIC, authenticated, anon;
REVOKE ALL ON public.exec_sales_summary FROM PUBLIC, authenticated, anon;

CREATE OR REPLACE FUNCTION public.get_exec_hr_summary()
RETURNS SETOF public.exec_hr_summary
LANGUAGE plpgsql SECURITY DEFINER SET search_path = public AS $$
BEGIN
    PERFORM public.require_app_role(ARRAY['executive']);
    RETURN QUERY SELECT * FROM public.exec_hr_summary;
END; $$;
```
(`get_exec_sales_summary()` is identical, over `exec_sales_summary`.)
Materialized views are **not subject to Row Level Security** in Postgres
— RLS only applies to tables and regular views with policies. So instead:
neither matview is granted to `authenticated`/`anon` at all (unreachable
directly via the PostgREST API), and the only path to them is a
`SECURITY DEFINER` function that internally re-checks `app_role` before
returning anything. This is the standard Supabase pattern for controlling
matview access.

`refresh_exec_views()` (also `SECURITY DEFINER`, also executive-gated)
refreshes both matviews on demand — see Known Limitations below.

## 3. Masking Rules

| Rule | Spec | Example | Enforced in |
|---|---|---|---|
| Email masking | Keep first char of local part, replace rest with `***`, keep domain | `john.doe@company.com` → `j***@company.com` | SQL (`employees_safe` view) **and** Python (`src/masking.py:mask_email`, belt-and-braces) |
| Salary banding | Fixed 20K buckets: `<40K`, `40K-60K`, `60K-80K`, `80K-100K`, `100K-120K`, `120K+`; raw `salary` column dropped entirely for `sales_analyst` | `72000` → `60K-80K` | SQL (`employees_safe` view CASE expression) **and** Python (`src/masking.py:salary_to_band`); `queries/exploration.sql` Query 3 uses the identical CASE expression as a cross-check |

## 4. Defense-in-Depth Rationale

DataVault enforces access control at **two independent layers** on purpose:

- **Database layer (RLS + `employees_safe` view + `SECURITY DEFINER`
  functions)** protects against anything that talks to Supabase directly
  — a compromised or misconfigured client, a future service that forgets
  to apply the Python masking layer, someone querying with `curl` against
  the PostgREST endpoint, or a bug in `analytics.py` itself. This is the
  layer that cannot be bypassed by application code.
- **Application layer (`AnalyticsClient` role checks + `src/masking.py`)**
  protects against accidental misuse from within trusted application
  code, fails fast with a clear `PermissionError` *before* spending a
  network round trip on a request the DB will deny anyway, and gives a
  single place to log every access attempt (allowed or denied) to the
  audit trail.

Neither layer alone is sufficient: DB-only RLS gives no readable audit
trail of application-level intent and no early, cheap rejection; app-only
checks can be bypassed by anyone with direct database credentials. Both
together mean a sales_analyst cannot obtain a raw salary or unmasked
email through *any* path — Python client or direct Supabase query.

## 5. Audit Log Schema

`logs/audit_log.csv`, append-only, created with a header if absent:

```
timestamp,role,query_type,rows_returned,masked_columns
2026-07-19T14:32:01+00:00,sales_analyst,get_employees,500,"email,salary"
```

- `timestamp`: ISO-8601, UTC, second precision.
- `role`: the application role that issued the call.
- `query_type`: the `AnalyticsClient` method name (`get_employees`,
  `get_sales`, `get_exec_summary`). **Denied attempts are logged with a
  `DENIED:` prefix** (e.g. `DENIED:get_sales`) and `rows_returned=0` —
  this is the project's chosen convention for recording refused access
  in the same file as successful queries, so the full access history is
  in one place.
- `rows_returned`: row count returned to the caller (0 for denials).
- `masked_columns`: comma-joined list of columns that were masked/dropped
  in the response, or empty string if none.

**Retention:** the audit log is append-only and is never rotated or
truncated by application code. In a production deployment this file
should be shipped to durable, centralized log storage rather than kept
solely on local disk; for this project's scope it is treated as a local,
git-ignored-by-convention artifact (see `logs/.gitkeep`).

## 6. Known Limitations

- **Materialized views require manual refresh.** `exec_hr_summary` and
  `exec_sales_summary` do not update automatically when the underlying
  tables change; call `refresh_exec_views()` (executive role only) after
  re-seeding or any data mutation.
- **The service-role key must be secured.** It is used exclusively by
  `src/seed_data.py` and bypasses RLS entirely by design. It must never
  be embedded in client-side code, committed to the repo, or used inside
  `AnalyticsClient`.
- **`app_role` claims require the Admin API.** The three per-role
  Supabase Auth users are created/updated via `auth.admin.create_user` /
  `update_user_by_id` in `src/seed_data.py`, not raw SQL — inserting
  directly into `auth.users` is unsupported and does not reliably set
  `app_metadata`.
- **RLS is bypassed by Postgres superusers/owners.** The `employees_safe`
  view and the executive `SECURITY DEFINER` functions rely on being
  owned by a role that can read past the underlying tables' RLS (true of
  the default `postgres` role used in the Supabase SQL editor); if
  ownership is ever changed, re-verify these objects still function.
