"""Pure, unit-testable data masking functions.

These functions contain no I/O and no dependency on Supabase — they are
the application-layer half of DataVault's defense-in-depth masking
strategy (the other half being the `employees_safe` SQL view).
"""

SALARY_BAND_EDGES: tuple[int, ...] = (40_000, 60_000, 80_000, 100_000, 120_000)
SALARY_BAND_LABELS: tuple[str, ...] = (
    "<40K",
    "40K-60K",
    "60K-80K",
    "80K-100K",
    "100K-120K",
    "120K+",
)


def mask_email(email: str) -> str:
    """Mask the local part of an email address, keeping the domain intact.

    Keeps the first character of the local part, replaces the rest of the
    local part with `***`, and leaves the domain unchanged.

    >>> mask_email("john.doe@company.com")
    'j***@company.com'
    >>> mask_email("a@company.com")
    'a***@company.com'

    Args:
        email: A well-formed email address (`local@domain`).

    Returns:
        The masked email address.

    Raises:
        ValueError: If `email` does not contain exactly one "@".
    """
    parts = email.split("@")
    if len(parts) != 2 or not parts[0] or not parts[1]:
        raise ValueError(f"Invalid email address: {email!r}")
    local, domain = parts
    return f"{local[0]}***@{domain}"


def salary_to_band(salary: float) -> str:
    """Bucket a salary into a fixed 20K-wide band.

    Bands: <40K, 40K-60K, 60K-80K, 80K-100K, 100K-120K, 120K+.
    Boundaries are inclusive on the lower edge of each band
    (e.g. exactly 40000 falls into "40K-60K", not "<40K").

    >>> salary_to_band(72000)
    '60K-80K'
    >>> salary_to_band(39999)
    '<40K'
    >>> salary_to_band(120000)
    '120K+'

    Args:
        salary: A non-negative salary amount.

    Returns:
        The band label the salary falls into.

    Raises:
        ValueError: If `salary` is negative.
    """
    if salary < 0:
        raise ValueError(f"Salary cannot be negative: {salary!r}")
    for edge, label in zip(SALARY_BAND_EDGES, SALARY_BAND_LABELS):
        if salary < edge:
            return label
    return SALARY_BAND_LABELS[-1]
