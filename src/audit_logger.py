"""Append-only CSV security audit logging.

Every AnalyticsClient public method call — allowed or denied — results
in exactly one row here. This is the evidentiary trail that proves
role-based access control was actually exercised, not just configured.

Denied-query convention: `query_type` is prefixed with `DENIED:` and
`rows_returned` is 0 (see docs/DATA-GOVERNANCE.md, Audit Log Schema).
"""

import csv
import os
from datetime import datetime, timezone

AUDIT_LOG_PATH = os.path.join(
    os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "logs", "audit_log.csv"
)

FIELDNAMES = ["timestamp", "role", "query_type", "rows_returned", "masked_columns"]


def log_query(
    role: str,
    query_type: str,
    rows_returned: int,
    masked_columns: list[str] | None = None,
    log_path: str = AUDIT_LOG_PATH,
) -> None:
    """Append one row to the audit log CSV, creating it with a header if absent.

    Args:
        role: The application role that issued the query (e.g. "hr_analyst").
        query_type: The AnalyticsClient method name, e.g. "get_employees".
            Denied attempts must pass a "DENIED:" prefix, e.g.
            "DENIED:get_sales".
        rows_returned: Number of rows returned to the caller. Denied
            queries must pass 0.
        masked_columns: Column names that were masked/dropped for this
            response, if any. Written as a comma-joined string.
        log_path: Destination CSV path (overridable for tests).
    """
    os.makedirs(os.path.dirname(log_path), exist_ok=True)
    file_exists = os.path.isfile(log_path) and os.path.getsize(log_path) > 0

    row = {
        "timestamp": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "role": role,
        "query_type": query_type,
        "rows_returned": rows_returned,
        "masked_columns": ",".join(masked_columns) if masked_columns else "",
    }

    with open(log_path, "a", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=FIELDNAMES, quoting=csv.QUOTE_MINIMAL)
        if not file_exists:
            writer.writeheader()
        writer.writerow(row)
