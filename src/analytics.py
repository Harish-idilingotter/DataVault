"""Role-aware query layer — the core DataVault deliverable.

`AnalyticsClient` is the single entry point application code should use
to read HR and sales data. It enforces access control at the
application layer (masking + `PermissionError`) *in addition to*
Supabase RLS at the database layer — defense in depth. See
docs/DATA-GOVERNANCE.md for the full rationale.

Each role authenticates to Supabase as its own Auth user (never with
the service-role key), so the database-level RLS policies are actually
exercised on every request, not bypassed.
"""

import logging
from typing import Any

import pandas as pd
from supabase import Client, create_client

from src.audit_logger import log_query
from src.config import VALID_ROLES, require_anon_config, require_role_credentials
from src.masking import mask_email, salary_to_band

logger = logging.getLogger(__name__)

# Which resources each role is permitted to reach. Enforced here *before*
# any network call, and independently enforced again by RLS in Postgres.
_ACCESS_MATRIX: dict[str, dict[str, bool]] = {
    "hr_analyst": {"employees": True, "sales": False, "exec_summary": False},
    "sales_analyst": {"employees": True, "sales": True, "exec_summary": False},
    "executive": {"employees": False, "sales": False, "exec_summary": True},
}

_EMPLOYEE_MASKED_COLUMNS = ["email", "salary"]


class AnalyticsClient:
    """Role-scoped query client for the DataVault employees/sales dataset.

    Args:
        role: One of "hr_analyst", "sales_analyst", "executive".

    Raises:
        ValueError: If `role` is not a recognized application role.
    """

    def __init__(self, role: str) -> None:
        if role not in VALID_ROLES:
            raise ValueError(
                f"Unknown role {role!r}. Valid roles: {', '.join(VALID_ROLES)}"
            )
        self.role = role
        self._client: Client = self._authenticate(role)

    @staticmethod
    def _authenticate(role: str) -> Client:
        """Create a Supabase client and sign in as this role's Auth user."""
        url, anon_key = require_anon_config()
        creds = require_role_credentials(role)
        client = create_client(url, anon_key)
        client.auth.sign_in_with_password(
            {"email": creds.email, "password": creds.password}
        )
        return client

    def get_employees(self) -> pd.DataFrame:
        """Return employee records, masked according to role.

        - hr_analyst: full, unmasked columns (id, name, email, salary,
          department, performance_score, hire_date).
        - sales_analyst: reads the `employees_safe` view instead of the
          raw table (raw table SELECT is denied by RLS for this role);
          returns (id, name, masked_email, salary_band, department) and
          defensively re-applies masking in Python in case the view
          ever changed shape.
        - executive: denied.

        Returns:
            A pandas DataFrame of employee rows, shaped per role.

        Raises:
            PermissionError: If the current role may not read employees.
        """
        query_type = "get_employees"
        if not _ACCESS_MATRIX[self.role]["employees"]:
            log_query(self.role, f"DENIED:{query_type}", 0)
            raise PermissionError(
                f"Role '{self.role}' is not permitted to read employee data."
            )

        if self.role == "hr_analyst":
            response = self._client.table("employees").select("*").execute()
            df = pd.DataFrame(response.data)
            log_query(self.role, query_type, len(df), masked_columns=[])
            return df

        # sales_analyst: query the column-safe view, never the raw table.
        response = self._client.table("employees_safe").select("*").execute()
        df = pd.DataFrame(response.data)
        if "masked_email" in df.columns:
            df["masked_email"] = df["masked_email"].apply(
                lambda e: mask_email(e) if "***" not in str(e) else e
            )
        if "salary" in df.columns:
            df["salary_band"] = df["salary"].apply(salary_to_band)
            df = df.drop(columns=["salary"])
        log_query(self.role, query_type, len(df), masked_columns=_EMPLOYEE_MASKED_COLUMNS)
        return df

    def get_sales(self) -> pd.DataFrame:
        """Return all sales transactions.

        Only `sales_analyst` may call this.

        Returns:
            A pandas DataFrame of sales_transactions rows.

        Raises:
            PermissionError: If the current role may not read sales data.
        """
        query_type = "get_sales"
        if not _ACCESS_MATRIX[self.role]["sales"]:
            log_query(self.role, f"DENIED:{query_type}", 0)
            raise PermissionError(
                f"Role '{self.role}' is not permitted to read sales data."
            )

        response = self._client.table("sales_transactions").select("*").execute()
        df = pd.DataFrame(response.data)
        log_query(self.role, query_type, len(df), masked_columns=[])
        return df

    def get_exec_summary(self) -> dict[str, pd.DataFrame]:
        """Return executive aggregate summaries (never raw rows).

        Calls the `get_exec_hr_summary()` and `get_exec_sales_summary()`
        SECURITY DEFINER RPC functions, which themselves re-check the
        caller's `app_role` JWT claim server-side.

        Only `executive` may call this.

        Returns:
            A dict with keys "hr" and "sales", each a pandas DataFrame
            of aggregate rows.

        Raises:
            PermissionError: If the current role may not read exec summaries.
        """
        query_type = "get_exec_summary"
        if not _ACCESS_MATRIX[self.role]["exec_summary"]:
            log_query(self.role, f"DENIED:{query_type}", 0)
            raise PermissionError(
                f"Role '{self.role}' is not permitted to read executive summaries."
            )

        hr_response = self._client.rpc("get_exec_hr_summary", {}).execute()
        sales_response = self._client.rpc("get_exec_sales_summary", {}).execute()
        hr_df = pd.DataFrame(hr_response.data)
        sales_df = pd.DataFrame(sales_response.data)
        log_query(self.role, query_type, len(hr_df) + len(sales_df), masked_columns=[])
        return {"hr": hr_df, "sales": sales_df}

    def run_query(self, query_type: str) -> Any:
        """Generic dispatcher used by the notebook to call a query by name.

        Args:
            query_type: One of "employees", "sales", "exec_summary".

        Returns:
            Whatever the corresponding `get_*` method returns.

        Raises:
            ValueError: If `query_type` is not recognized.
            PermissionError: Propagated from the underlying method.
        """
        dispatch = {
            "employees": self.get_employees,
            "sales": self.get_sales,
            "exec_summary": self.get_exec_summary,
        }
        if query_type not in dispatch:
            raise ValueError(
                f"Unknown query_type {query_type!r}. Valid: {', '.join(dispatch)}"
            )
        return dispatch[query_type]()
