# DataVault

DataVault is a Python + Supabase (Postgres) analytics system for a fictional
company's HR and sales data. Role-based access control is enforced at two
independent layers: Supabase Row Level Security policies in the database,
and a Python query layer (`AnalyticsClient`) that applies masking, access
checks, and audit logging on top. See `docs/DATA-GOVERNANCE.md` for the full
governance model.

```
databench-analytics/
├── README.md
├── requirements.txt
├── .env.example
├── src/
│   ├── config.py                 # env var loading
│   ├── seed_data.py               # Faker data generation + Supabase upload
│   ├── analytics.py               # role-aware query layer (core deliverable)
│   ├── masking.py                 # masking functions (pure, unit-testable)
│   └── audit_logger.py            # CSV audit logging
├── queries/exploration.sql        # 10 analytics SQL queries
├── sql/
│   ├── 01_schema.sql               # tables + constraints
│   ├── 02_roles_and_rls.sql        # roles, RLS policies, grants
│   └── 03_views.sql                # executive materialized views
├── notebooks/datavault_analysis.ipynb
├── docs/DATA-GOVERNANCE.md
├── logs/                          # audit CSV written here at runtime
└── tests/test_masking_and_access.py
```

## Prerequisites

- Python 3.11+
- A Supabase project (free tier is enough)
- `pip`

## Setup

1. Clone the repo and enter it:
   ```bash
   git clone <repo-url> databench-analytics
   cd databench-analytics
   ```
2. Create and activate a virtual environment:
   ```bash
   python3 -m venv venv
   source venv/bin/activate
   ```
3. Install dependencies:
   ```bash
   pip install -r requirements.txt
   ```
4. Copy the environment template and fill in your Supabase credentials:
   ```bash
   cp .env.example .env
   ```
5. In the Supabase SQL editor, run the files in `sql/` **in order**:
   ```
   sql/01_schema.sql
   sql/02_roles_and_rls.sql
   sql/03_views.sql
   ```
6. Seed the database (creates fake data, uploads it, and creates the three
   per-role Supabase Auth users used for RLS testing):
   ```bash
   python -m src.seed_data
   ```
7. Open the notebook:
   ```bash
   jupyter notebook notebooks/datavault_analysis.ipynb
   ```

## Usage

```python
from src.analytics import AnalyticsClient

hr_client = AnalyticsClient(role="hr_analyst")
employees_df = hr_client.get_employees()          # full, unmasked

sales_client = AnalyticsClient(role="sales_analyst")
masked_df = sales_client.get_employees()           # masked_email + salary_band, no raw salary
sales_df = sales_client.get_sales()                # full sales data

exec_client = AnalyticsClient(role="executive")
summary = exec_client.get_exec_summary()           # {"hr": df, "sales": df} — aggregates only
```

Unknown roles raise `ValueError`. Calls outside a role's permitted resources
raise `PermissionError` before any request reaches the database (and are
denied again at the database level via RLS, defense in depth).

## Tests

```bash
pytest                       # unit tests only (no Supabase env required)
pytest -m integration        # integration tests (requires a live, seeded Supabase project)
```

## Documentation

See [`docs/DATA-GOVERNANCE.md`](docs/DATA-GOVERNANCE.md) for the access
matrix, RLS policy rationale, masking specs, defense-in-depth explanation,
audit log schema, and known limitations.
