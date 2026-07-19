-- ============================================================================
-- DataVault: 01_schema.sql
-- Core table definitions for the employees and sales_transactions datasets.
-- Run this first, in the Supabase SQL editor, before 02_roles_and_rls.sql.
-- ============================================================================

-- Drop in dependency order so this file is safely re-runnable during setup.
DROP TABLE IF EXISTS public.sales_transactions;
DROP TABLE IF EXISTS public.employees;

CREATE TABLE public.employees (
    id                 INTEGER PRIMARY KEY,
    name               TEXT NOT NULL,
    email              TEXT NOT NULL UNIQUE,
    salary             INTEGER NOT NULL CHECK (salary > 0),
    department         TEXT NOT NULL CHECK (
                            department IN ('Engineering', 'Sales', 'Marketing', 'HR', 'Finance', 'Support')
                       ),
    performance_score  NUMERIC(3, 1) NOT NULL CHECK (performance_score BETWEEN 1.0 AND 5.0),
    hire_date          DATE NOT NULL
);

CREATE TABLE public.sales_transactions (
    id             INTEGER PRIMARY KEY,
    employee_id    INTEGER NOT NULL REFERENCES public.employees (id),
    customer_name  TEXT NOT NULL,
    product        TEXT NOT NULL,
    amount         NUMERIC(10, 2) NOT NULL CHECK (amount > 0),
    region         TEXT NOT NULL CHECK (region IN ('North', 'South', 'East', 'West')),
    sale_date      DATE NOT NULL
);

CREATE INDEX idx_sales_employee_id ON public.sales_transactions (employee_id);
CREATE INDEX idx_sales_region ON public.sales_transactions (region);
CREATE INDEX idx_sales_sale_date ON public.sales_transactions (sale_date);
CREATE INDEX idx_employees_department ON public.employees (department);
