-- ============================================================================
-- DataVault: queries/exploration.sql
-- Ten exploratory analytics queries against the seeded (Faker seed=42)
-- employees / sales_transactions dataset. Results are deterministic.
--
-- Coverage: >=3 window functions (Q5, Q9, Q10), >=2 CTEs (Q4, Q10),
-- >=2 JOINs (Q6, Q10).
-- ============================================================================

-- Query 1: Headcount and average salary by department, highest-paid first.
-- Business question: which departments carry the most headcount and comp cost?
-- Expected shape: 6 rows (one per department), columns department/headcount/avg_salary.
SELECT
    department,
    COUNT(*)            AS headcount,
    ROUND(AVG(salary))  AS avg_salary
FROM employees
GROUP BY department
ORDER BY avg_salary DESC;


-- Query 2: Top 10 earners company-wide.
-- Business question: who are the highest-paid individual employees, and how do
-- their performance scores compare?
-- Expected shape: 10 rows, columns name/department/salary/performance_score.
SELECT
    name,
    department,
    salary,
    performance_score
FROM employees
ORDER BY salary DESC
LIMIT 10;


-- Query 3: Salary band distribution.
-- Business question: how many employees fall into each salary band? (This CASE
-- expression must match src/masking.py:salary_to_band exactly, since it
-- cross-checks the Python masking logic against the raw data.)
-- Expected shape: 6 rows, one per band, columns salary_band/headcount.
SELECT
    CASE
        WHEN salary < 40000  THEN '<40K'
        WHEN salary < 60000  THEN '40K-60K'
        WHEN salary < 80000  THEN '60K-80K'
        WHEN salary < 100000 THEN '80K-100K'
        WHEN salary < 120000 THEN '100K-120K'
        ELSE '120K+'
    END AS salary_band,
    COUNT(*) AS headcount
FROM employees
GROUP BY salary_band
ORDER BY MIN(salary);


-- Query 4: Average performance score by department vs. company average.
-- Business question: which departments over/under-perform relative to the
-- company as a whole?
-- Expected shape: 6 rows, columns department/dept_avg_performance/company_avg_performance.
WITH dept_avg AS (
    SELECT
        department,
        AVG(performance_score) AS dept_avg_performance
    FROM employees
    GROUP BY department
),
company_avg AS (
    SELECT AVG(performance_score) AS company_avg_performance
    FROM employees
)
SELECT
    d.department,
    ROUND(d.dept_avg_performance, 2)    AS dept_avg_performance,
    ROUND(c.company_avg_performance, 2) AS company_avg_performance
FROM dept_avg d
CROSS JOIN company_avg c
ORDER BY d.dept_avg_performance DESC;


-- Query 5: Total sales revenue by region, with % of grand total.
-- Business question: which regions drive the most revenue, proportionally?
-- Expected shape: 4 rows (North/South/East/West), columns region/total_revenue/pct_of_grand_total.
SELECT
    region,
    SUM(amount)                                              AS total_revenue,
    ROUND(100.0 * SUM(amount) / SUM(SUM(amount)) OVER (), 2) AS pct_of_grand_total
FROM sales_transactions
GROUP BY region
ORDER BY total_revenue DESC;


-- Query 6: Top 5 sales employees by total revenue generated.
-- Business question: who are the top individual sales performers?
-- Expected shape: 5 rows, columns employee_name/total_revenue/transaction_count.
SELECT
    e.name                AS employee_name,
    SUM(s.amount)         AS total_revenue,
    COUNT(*)              AS transaction_count
FROM sales_transactions s
JOIN employees e ON e.id = s.employee_id
GROUP BY e.name
ORDER BY total_revenue DESC
LIMIT 5;


-- Query 7: Monthly sales trend for the last 12 months.
-- Business question: is revenue trending up or down month over month?
-- Expected shape: up to 12 rows, columns sale_month/total_revenue/transaction_count, oldest first.
SELECT
    date_trunc('month', sale_date) AS sale_month,
    SUM(amount)                    AS total_revenue,
    COUNT(*)                       AS transaction_count
FROM sales_transactions
WHERE sale_date >= (CURRENT_DATE - INTERVAL '12 months')
GROUP BY sale_month
ORDER BY sale_month;


-- Query 8: Product performance summary.
-- Business question: which products generate the most revenue, and at what
-- average deal size?
-- Expected shape: 6-8 rows (one per product), columns product/total_revenue/transaction_count/avg_deal_size.
SELECT
    product,
    SUM(amount)            AS total_revenue,
    COUNT(*)               AS transaction_count,
    ROUND(AVG(amount), 2)  AS avg_deal_size
FROM sales_transactions
GROUP BY product
ORDER BY total_revenue DESC;


-- Query 9: Employees hired per year, with running cumulative headcount.
-- Business question: how has the company's headcount grown year over year?
-- Expected shape: up to 8 rows (last 8 years), columns hire_year/hires_that_year/cumulative_headcount.
SELECT
    EXTRACT(YEAR FROM hire_date)::int AS hire_year,
    COUNT(*)                          AS hires_that_year,
    SUM(COUNT(*)) OVER (ORDER BY EXTRACT(YEAR FROM hire_date)) AS cumulative_headcount
FROM employees
GROUP BY hire_year
ORDER BY hire_year;


-- Query 10: "Pay-for-performance" check.
-- Business question: are high performers (rounded to the nearest 0.5) paid at
-- least the company median salary, in every department? Flags departments
-- where top performers are underpaid relative to the company as a whole.
-- Expected shape: rows for departments' high-performance buckets (>=4.5),
-- columns department/perf_bucket/avg_salary_in_bucket/company_median_salary/
-- underpaid_high_performer/salary_rank_within_bucket.
WITH perf_buckets AS (
    SELECT
        department,
        ROUND(performance_score * 2) / 2 AS perf_bucket,
        salary
    FROM employees
),
bucket_avg AS (
    SELECT
        department,
        perf_bucket,
        AVG(salary) AS avg_salary_in_bucket,
        COUNT(*)    AS employee_count
    FROM perf_buckets
    GROUP BY department, perf_bucket
),
company_median AS (
    SELECT percentile_cont(0.5) WITHIN GROUP (ORDER BY salary) AS company_median_salary
    FROM employees
)
SELECT
    b.department,
    b.perf_bucket,
    ROUND(b.avg_salary_in_bucket, 2)  AS avg_salary_in_bucket,
    b.employee_count,
    ROUND(cm.company_median_salary, 2) AS company_median_salary,
    (b.avg_salary_in_bucket < cm.company_median_salary) AS underpaid_high_performer,
    RANK() OVER (PARTITION BY b.perf_bucket ORDER BY b.avg_salary_in_bucket DESC) AS salary_rank_within_bucket
FROM bucket_avg b
CROSS JOIN company_median cm
WHERE b.perf_bucket >= 4.5
ORDER BY b.department, b.perf_bucket;
