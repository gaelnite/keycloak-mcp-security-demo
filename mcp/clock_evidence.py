"""Fresh clock-sync evidence shared by the approval signer and the gateway.

The approval TTL is short (90 seconds in the deployment), so a skewed clock
either rejects live approvals or extends the window an approval stays valid.
Both sides therefore require *evidence*: a timestamped measurement of the
offset to a trusted synchronized time source, with a documented skew budget
below the TTL (default two seconds).

The gateway measures — one bounded, non-retrying HTTP request whose `Date`
header is the trusted reading — and persists the evidence to a shared file.
The signer validates the same file against its own clock before signing.
Missing, stale or excessive evidence disables signing and writing on both
sides; the gateway re-measures at startup and whenever the evidence expires.

The endpoint must be independently synchronized and authenticated with HTTPS.
The signer and the gateway are assumed to share a synchronized host clock family,
which is what makes the gateway's measurement meaningful for the signer too.
"""

from __future__ import annotations

import contextlib
import json
import math
import os
import tempfile
import time
import uuid
from dataclasses import dataclass
from email.utils import parsedate_to_datetime
from typing import Any
from urllib.parse import urlsplit

CLOCK_EVIDENCE_SCHEMA = 1
DEFAULT_MAX_AGE_SECONDS = 120.0
DEFAULT_SKEW_BUDGET_SECONDS = 2.0
MAX_SOURCE_LENGTH = 512
DEFAULT_SOURCE_URL = "https://www.google.com/generate_204"


class ClockEvidenceError(RuntimeError):
    pass


def _validate_source(source_url: str) -> None:
    endpoint = urlsplit(source_url)
    if (endpoint.scheme != "https" or not endpoint.hostname or endpoint.username or endpoint.password
            or endpoint.query or endpoint.fragment or endpoint.hostname in ("localhost", "127.0.0.1", "::1")):
        raise ClockEvidenceError("clock source must be an independent authenticated HTTPS endpoint")


@dataclass(frozen=True)
class ClockEvidence:
    source: str
    observed_at: float
    offset_seconds: float


def _finite_number(value: Any) -> float | None:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return None
    number = float(value)
    return number if math.isfinite(number) else None


def load_evidence(
    path: str,
    *,
    clock: Any = time.time,
    max_age: float = DEFAULT_MAX_AGE_SECONDS,
    skew_budget: float = DEFAULT_SKEW_BUDGET_SECONDS,
    expected_source: str | None = None,
) -> ClockEvidence:
    """Validate the evidence file against this process's clock; raise on any defect."""
    if not math.isfinite(max_age) or not 0 < max_age <= DEFAULT_MAX_AGE_SECONDS:
        raise ClockEvidenceError("clock evidence age limit is invalid")
    if not math.isfinite(skew_budget) or not 0 < skew_budget <= DEFAULT_SKEW_BUDGET_SECONDS:
        raise ClockEvidenceError("clock evidence skew budget is invalid")
    try:
        with open(path, "rb") as handle:
            raw = handle.read(4096)
        document = json.loads(raw)
    except (OSError, ValueError) as exc:
        raise ClockEvidenceError("clock evidence is missing or unreadable") from exc
    if not isinstance(document, dict) or document.get("schema") != CLOCK_EVIDENCE_SCHEMA:
        raise ClockEvidenceError("clock evidence has an unsupported schema")
    source = document.get("source")
    if not isinstance(source, str) or not source or len(source) > MAX_SOURCE_LENGTH:
        raise ClockEvidenceError("clock evidence names no usable time source")
    if expected_source is not None and source != expected_source:
        raise ClockEvidenceError("clock evidence source does not match configuration")
    _validate_source(source)
    observed = _finite_number(document.get("observed_at"))
    offset = _finite_number(document.get("offset_seconds"))
    if observed is None or offset is None:
        raise ClockEvidenceError("clock evidence carries malformed measurements")
    if abs(offset) > skew_budget:
        raise ClockEvidenceError("clock evidence offset exceeds the skew budget")
    now = float(clock())
    if not 0 <= now - observed <= max_age:
        raise ClockEvidenceError("clock evidence is stale")
    return ClockEvidence(source=source, observed_at=observed, offset_seconds=offset)


def write_evidence(path: str, evidence: ClockEvidence) -> None:
    """Persist atomically (temp file, fsync, rename) so a reader never sees a partial file."""
    document = json.dumps(
        {
            "schema": CLOCK_EVIDENCE_SCHEMA,
            "source": evidence.source,
            "observed_at": evidence.observed_at,
            "offset_seconds": evidence.offset_seconds,
        },
        sort_keys=True,
    ).encode()
    directory = os.path.dirname(path) or "."
    descriptor, temporary = tempfile.mkstemp(dir=directory, prefix=".clock-evidence.")
    try:
        with os.fdopen(descriptor, "wb") as handle:
            handle.write(document)
            handle.flush()
            os.fsync(handle.fileno())
            # The evidence is public by design — a source URL, a timestamp and
            # an offset, never a key or a token — and the operator signer reads
            # it under a different uid. mkstemp's private 0600 would lock that
            # reader out; the directory mode is what keeps writes gateway-only.
            os.fchmod(handle.fileno(), 0o644)
        os.replace(temporary, path)
    except OSError:
        with contextlib.suppress(OSError):
            os.unlink(temporary)
        raise
    directory_fd = os.open(directory, os.O_DIRECTORY)
    try:
        os.fsync(directory_fd)
    finally:
        os.close(directory_fd)


def measure(
    source_url: str,
    *,
    clock: Any = time.time,
    skew_budget: float = DEFAULT_SKEW_BUDGET_SECONDS,
    transport: Any = None,
    timeout: float = 3.0,
) -> ClockEvidence:
    """One bounded request to the trusted source; its `Date` header is the reading.

    No redirects, no retries, bounded response: a source that cannot answer
    within the budget produces an error, never a stale or fabricated reading.
    """
    import httpx

    _validate_source(source_url)
    if not math.isfinite(skew_budget) or not 0 < skew_budget <= DEFAULT_SKEW_BUDGET_SECONDS:
        raise ClockEvidenceError("clock evidence skew budget is invalid")
    try:
        started = float(clock())
        with httpx.Client(transport=transport, trust_env=False, follow_redirects=False, timeout=timeout) as client:
            response = client.get(source_url, params={"nonce": uuid.uuid4().hex}, headers={"Cache-Control": "no-cache, no-store", "Pragma": "no-cache"})
            observed = float(clock())
            if response.status_code != 200 and response.status_code != 204:
                raise ClockEvidenceError("the trusted time source returned an unexpected status")
            if response.headers.get("age", "0") != "0" or "hit" in response.headers.get("x-cache", "").lower():
                raise ClockEvidenceError("the trusted time source returned cached evidence")
            date_header = response.headers.get("date")
            if not date_header:
                raise ClockEvidenceError("the trusted time source returned no Date header")
            server_time = parsedate_to_datetime(date_header).timestamp()
    except (httpx.HTTPError, ValueError, TypeError, OverflowError) as exc:
        raise ClockEvidenceError("the trusted time source did not answer") from exc
    rtt = observed - started
    if not math.isfinite(rtt) or not 0 <= rtt <= 1.0:
        raise ClockEvidenceError("clock source round trip exceeded the limit")
    # HTTP dates have one-second precision. Conservatively bound both ends of
    # the possible interval, including network delay.
    offset = server_time + 0.5 - (started + observed) / 2
    if abs(offset) + (rtt + 1.0) / 2 > skew_budget:
        raise ClockEvidenceError("clock offset exceeds the skew budget")
    return ClockEvidence(source=source_url, observed_at=observed, offset_seconds=offset)
