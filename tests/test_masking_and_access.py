"""Pytest suite proving masking correctness and role-based access control.

Unit tests (masking, role validation, permission matrix, audit logger)
run with no environment/network dependency. Integration tests that hit a
live Supabase project are marked `@pytest.mark.integration` and are
skipped automatically when the required env vars are not set.
"""

import csv
import os

import pytest

from src.analytics import AnalyticsClient
from src.audit_logger import FIELDNAMES, log_query
from src.masking import mask_email, salary_to_band

INTEGRATION_ENV_VARS = (
    "SUPABASE_URL",
    "SUPABASE_ANON_KEY",
    "HR_ANALYST_EMAIL",
    "HR_ANALYST_PASSWORD",
    "SALES_ANALYST_EMAIL",
    "SALES_ANALYST_PASSWORD",
    "EXECUTIVE_EMAIL",
    "EXECUTIVE_PASSWORD",
)
_has_integration_env = all(os.getenv(v) for v in INTEGRATION_ENV_VARS)

requires_env = pytest.mark.skipif(
    not _has_integration_env, reason="Supabase env vars not set; skipping integration test."
)


# ---------------------------------------------------------------------------
# mask_email
# ---------------------------------------------------------------------------
class TestMaskEmail:
    def test_normal_email(self):
        assert mask_email("john.doe@company.com") == "j***@company.com"

    def test_single_char_local_part(self):
        assert mask_email("a@company.com") == "a***@company.com"

    def test_unusual_domain(self):
        assert mask_email("j@mail.sub.example.co.uk") == "j***@mail.sub.example.co.uk"

    def test_invalid_email_raises(self):
        with pytest.raises(ValueError):
            mask_email("not-an-email")


# ---------------------------------------------------------------------------
# salary_to_band
# ---------------------------------------------------------------------------
class TestSalaryToBand:
    @pytest.mark.parametrize(
        "salary,expected",
        [
            (39_999, "<40K"),
            (40_000, "40K-60K"),
            (60_000, "60K-80K"),
            (120_000, "120K+"),
            (200_000, "120K+"),
        ],
    )
    def test_boundaries(self, salary, expected):
        assert salary_to_band(salary) == expected

    def test_negative_salary_raises(self):
        with pytest.raises(ValueError):
            salary_to_band(-1)


# ---------------------------------------------------------------------------
# Role validation
# ---------------------------------------------------------------------------
class TestRoleValidation:
    def test_invalid_role_raises_value_error(self):
        with pytest.raises(ValueError):
            AnalyticsClient(role="superadmin")


# ---------------------------------------------------------------------------
# Access matrix (network mocked out — only permission-gate logic is tested)
# ---------------------------------------------------------------------------
class TestAccessMatrix:
    @pytest.fixture(autouse=True)
    def _mock_authenticate(self, monkeypatch):
        monkeypatch.setattr(AnalyticsClient, "_authenticate", staticmethod(lambda role: object()))

    def test_hr_analyst_cannot_get_sales(self):
        client = AnalyticsClient(role="hr_analyst")
        with pytest.raises(PermissionError):
            client.get_sales()

    def test_executive_cannot_get_employees(self):
        client = AnalyticsClient(role="executive")
        with pytest.raises(PermissionError):
            client.get_employees()

    def test_sales_analyst_cannot_get_exec_summary(self):
        client = AnalyticsClient(role="sales_analyst")
        with pytest.raises(PermissionError):
            client.get_exec_summary()


# ---------------------------------------------------------------------------
# Audit logger
# ---------------------------------------------------------------------------
class TestAuditLogger:
    def test_writes_header_once_and_appends_rows(self, tmp_path):
        log_path = str(tmp_path / "audit_log.csv")

        log_query("hr_analyst", "get_employees", 500, masked_columns=[], log_path=log_path)
        log_query(
            "sales_analyst", "get_employees", 500, masked_columns=["email", "salary"], log_path=log_path
        )

        with open(log_path, newline="", encoding="utf-8") as f:
            reader = csv.reader(f)
            rows = list(reader)

        assert rows[0] == FIELDNAMES
        assert len(rows) == 3  # header + 2 data rows
        assert rows[1][1:] == ["hr_analyst", "get_employees", "500", ""]
        assert rows[2][1:] == ["sales_analyst", "get_employees", "500", "email,salary"]

    def test_denied_query_logged_with_zero_rows(self, tmp_path):
        log_path = str(tmp_path / "audit_log.csv")
        log_query("hr_analyst", "DENIED:get_sales", 0, log_path=log_path)

        with open(log_path, newline="", encoding="utf-8") as f:
            rows = list(csv.reader(f))

        assert rows[1][1:] == ["hr_analyst", "DENIED:get_sales", "0", ""]


# ---------------------------------------------------------------------------
# Integration tests — require a live, seeded Supabase project.
# ---------------------------------------------------------------------------
@pytest.mark.integration
class TestIntegration:
    @requires_env
    def test_sales_analyst_employees_has_no_salary_or_unmasked_email(self):
        client = AnalyticsClient(role="sales_analyst")
        df = client.get_employees()
        assert "salary" not in df.columns
        assert all("***" in email for email in df["masked_email"])

    @requires_env
    def test_sales_analyst_direct_raw_table_query_raises_db_error(self):
        client = AnalyticsClient(role="sales_analyst")
        with pytest.raises(Exception):
            client._client.table("employees").select("*").execute()
