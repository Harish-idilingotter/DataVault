"""Centralized environment configuration for DataVault.

Loads all Supabase connection details and per-role credentials from
environment variables (via a local `.env` file in development). No
secrets are ever hardcoded here.
"""

import os
from dataclasses import dataclass

from dotenv import load_dotenv

load_dotenv()


@dataclass(frozen=True)
class RoleCredentials:
    """Login credentials for a single application role's Supabase Auth user."""

    email: str
    password: str


SUPABASE_URL: str = os.getenv("SUPABASE_URL", "")
SUPABASE_SERVICE_ROLE_KEY: str = os.getenv("SUPABASE_SERVICE_ROLE_KEY", "")
SUPABASE_ANON_KEY: str = os.getenv("SUPABASE_ANON_KEY", "")

ROLE_CREDENTIALS: dict[str, RoleCredentials] = {
    "hr_analyst": RoleCredentials(
        email=os.getenv("HR_ANALYST_EMAIL", ""),
        password=os.getenv("HR_ANALYST_PASSWORD", ""),
    ),
    "sales_analyst": RoleCredentials(
        email=os.getenv("SALES_ANALYST_EMAIL", ""),
        password=os.getenv("SALES_ANALYST_PASSWORD", ""),
    ),
    "executive": RoleCredentials(
        email=os.getenv("EXECUTIVE_EMAIL", ""),
        password=os.getenv("EXECUTIVE_PASSWORD", ""),
    ),
}

VALID_ROLES: tuple[str, ...] = tuple(ROLE_CREDENTIALS.keys())


def require_service_role_config() -> tuple[str, str]:
    """Return (url, service_role_key), raising if either is unset.

    Used exclusively by seed_data.py — the service role key must never
    be used inside AnalyticsClient.
    """
    if not SUPABASE_URL or not SUPABASE_SERVICE_ROLE_KEY:
        raise RuntimeError(
            "SUPABASE_URL and SUPABASE_SERVICE_ROLE_KEY must be set in the "
            "environment (see .env.example) to run seed_data.py."
        )
    return SUPABASE_URL, SUPABASE_SERVICE_ROLE_KEY


def require_anon_config() -> tuple[str, str]:
    """Return (url, anon_key), raising if either is unset.

    Used by AnalyticsClient — every role authenticates as its own user
    on top of the anon key, so Supabase RLS is actually exercised.
    """
    if not SUPABASE_URL or not SUPABASE_ANON_KEY:
        raise RuntimeError(
            "SUPABASE_URL and SUPABASE_ANON_KEY must be set in the "
            "environment (see .env.example) to run AnalyticsClient."
        )
    return SUPABASE_URL, SUPABASE_ANON_KEY


def require_role_credentials(role: str) -> RoleCredentials:
    """Return the RoleCredentials for `role`, raising if unset."""
    creds = ROLE_CREDENTIALS[role]
    if not creds.email or not creds.password:
        raise RuntimeError(
            f"Credentials for role '{role}' are not set in the environment "
            "(see .env.example)."
        )
    return creds
