"""Reproducible fake-data generation and upload for DataVault.

Generates the `employees` (500 rows) and `sales_transactions` (1000
rows) datasets with a fixed Faker/random seed so query results are
deterministic across runs, dumps local CSV copies to `data/`, and
upserts both tables to Supabase using the service-role key.

This module is the ONLY place in the codebase permitted to use the
Supabase service-role key — `AnalyticsClient` must never touch it.

Usage:
    python -m src.seed_data
"""

import logging
import random
import string
from datetime import datetime, timedelta

import pandas as pd
from faker import Faker
from supabase import Client, create_client

from src.config import ROLE_CREDENTIALS, require_service_role_config

logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")
logger = logging.getLogger(__name__)

SEED = 42
NUM_EMPLOYEES = 500
NUM_SALES = 1000
BATCH_SIZE = 100

DEPARTMENTS = ["Engineering", "Sales", "Marketing", "HR", "Finance", "Support"]

# (low, high) salary ranges per department, nested inside the overall
# 35,000-180,000 bound, so higher-paying departments skew the overall
# distribution realistically without violating the global range.
DEPARTMENT_SALARY_RANGES = {
    "Engineering": (90_000, 180_000),
    "Finance": (60_000, 150_000),
    "Sales": (50_000, 140_000),
    "Marketing": (45_000, 110_000),
    "HR": (40_000, 95_000),
    "Support": (35_000, 80_000),
}

PRODUCTS = [
    "Analytics Suite",
    "Cloud Storage Plus",
    "SecureAuth Pro",
    "DataPipe Connector",
    "Insight Dashboards",
    "API Gateway",
    "Managed Backups",
    "Support Plus",
]

REGIONS = ["North", "South", "East", "West"]


def _slugify_email(first: str, last: str, used: set[str]) -> str:
    """Build a lowercase firstname.lastname@company.com email, deduplicated."""
    base = "".join(ch for ch in first.lower() if ch in string.ascii_lowercase)
    surname = "".join(ch for ch in last.lower() if ch in string.ascii_lowercase)
    candidate = f"{base}.{surname}@company.com"
    suffix = 1
    while candidate in used:
        candidate = f"{base}.{surname}{suffix}@company.com"
        suffix += 1
    used.add(candidate)
    return candidate


def generate_employees(fake: Faker) -> pd.DataFrame:
    """Generate the 500-row employees dataset."""
    used_emails: set[str] = set()
    rows = []
    today = datetime.now()
    for emp_id in range(1, NUM_EMPLOYEES + 1):
        full_name = fake.name()
        name_parts = full_name.split()
        first, last = name_parts[0], name_parts[-1]
        department = random.choice(DEPARTMENTS)
        lo, hi = DEPARTMENT_SALARY_RANGES[department]
        salary = random.randint(lo, hi)
        performance_score = round(min(5.0, max(1.0, random.gauss(3.5, 0.6))), 1)
        hire_date = today - timedelta(days=random.randint(0, 8 * 365))
        rows.append(
            {
                "id": emp_id,
                "name": full_name,
                "email": _slugify_email(first, last, used_emails),
                "salary": salary,
                "department": department,
                "performance_score": performance_score,
                "hire_date": hire_date.date().isoformat(),
            }
        )
    return pd.DataFrame(rows)


def generate_sales(fake: Faker, employees_df: pd.DataFrame) -> pd.DataFrame:
    """Generate the 1000-row sales_transactions dataset.

    Every transaction's employee_id references a Sales-department
    employee only.
    """
    sales_employee_ids = employees_df.loc[
        employees_df["department"] == "Sales", "id"
    ].tolist()
    if not sales_employee_ids:
        raise RuntimeError("No Sales-department employees generated; cannot seed sales.")

    today = datetime.now()
    rows = []
    for txn_id in range(1, NUM_SALES + 1):
        # log-normal-ish: exponentiate a normal draw, then clip to range.
        amount = round(min(50_000.0, max(100.0, random.lognormvariate(8.0, 1.0))), 2)
        sale_date = today - timedelta(days=random.randint(0, 2 * 365))
        rows.append(
            {
                "id": txn_id,
                "employee_id": random.choice(sales_employee_ids),
                "customer_name": fake.company(),
                "product": random.choice(PRODUCTS),
                "amount": amount,
                "region": random.choice(REGIONS),
                "sale_date": sale_date.date().isoformat(),
            }
        )
    return pd.DataFrame(rows)


def upsert_in_batches(client: Client, table: str, df: pd.DataFrame, batch_size: int = BATCH_SIZE) -> None:
    """Upsert a DataFrame to a Supabase table in batches, keyed on `id`."""
    records = df.to_dict(orient="records")
    for start in range(0, len(records), batch_size):
        batch = records[start : start + batch_size]
        client.table(table).upsert(batch, on_conflict="id").execute()
        logger.info("Upserted %d/%d rows into %s", min(start + batch_size, len(records)), len(records), table)


def create_role_auth_users(client: Client) -> None:
    """Create (or update) the three per-role Supabase Auth users.

    Each user's `app_metadata.app_role` claim is what the RLS policies in
    sql/02_roles_and_rls.sql read via `current_app_role()`. This must go
    through the Admin API (service-role key) — app_metadata cannot be set
    safely via a raw SQL insert into auth.users. Idempotent: if a user
    with the given email already exists, its app_role is updated instead
    of erroring.
    """
    for role, creds in ROLE_CREDENTIALS.items():
        if not creds.email or not creds.password:
            logger.warning("Skipping auth user for role '%s': no credentials set in env.", role)
            continue
        try:
            client.auth.admin.create_user(
                {
                    "email": creds.email,
                    "password": creds.password,
                    "email_confirm": True,
                    "app_metadata": {"app_role": role},
                }
            )
            logger.info("Created auth user for role '%s' (%s)", role, creds.email)
        except Exception as exc:  # supabase-py raises on 422 "already registered"
            existing = next(
                (u for u in client.auth.admin.list_users() if u.email == creds.email), None
            )
            if existing is None:
                raise
            client.auth.admin.update_user_by_id(
                existing.id, {"app_metadata": {"app_role": role}}
            )
            logger.info("Updated existing auth user for role '%s' (%s)", role, creds.email)
            logger.debug("create_user raised (expected if user pre-existed): %s", exc)


def main() -> None:
    """Generate, save locally, and upsert both datasets to Supabase."""
    Faker.seed(SEED)
    random.seed(SEED)
    fake = Faker()

    logger.info("Generating employees...")
    employees_df = generate_employees(fake)
    logger.info("Generating sales_transactions...")
    sales_df = generate_sales(fake, employees_df)

    employees_df.to_csv("data/employees.csv", index=False)
    sales_df.to_csv("data/sales_transactions.csv", index=False)
    logger.info("Wrote local CSV copies to data/")

    url, service_key = require_service_role_config()
    client = create_client(url, service_key)

    upsert_in_batches(client, "employees", employees_df)
    upsert_in_batches(client, "sales_transactions", sales_df)
    logger.info("Seed complete: %d employees, %d sales_transactions", len(employees_df), len(sales_df))

    create_role_auth_users(client)


if __name__ == "__main__":
    main()
