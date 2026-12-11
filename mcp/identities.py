"""Stable OIDC principal identifiers shared by the PEP and the Admin gateway.

Stdlib only, so the offline PEP tests run without the MCP SDK. The derivation is
the one `UserPrincipal.id` has always used: a SHA-256 over the JSON-encoded
`[issuer, subject]` pair, prefixed `oidc:`. The same subject under the same
issuer is always the same id, which is what lets an approval signed against a
human's principal id be re-derived from the exchanged Admin token's verified
claims and compared offline.
"""

from __future__ import annotations

import hashlib
import json


def oidc_entity_id(issuer: str, subject: str) -> str:
    """The `oidc:`-prefixed entity id for one verified issuer/subject pair."""
    origin = json.dumps([issuer, subject]).encode("ascii")
    return "oidc:" + hashlib.sha256(origin).hexdigest()