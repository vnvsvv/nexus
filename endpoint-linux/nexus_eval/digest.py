"""Event digest of the suppression-record interface, revision 3, section 4.

M7's own implementation of the four steps (Python standard library only). It does not
import Core's recorder; the golden vectors in tests/data/recorder_golden_vectors.json
(a copy of PR #25's file) pin the result. It is not `links.canonical`, which uses other
separators and ASCII escapes.
"""

import hashlib
import json
import re
from collections.abc import Mapping
from typing import Any

from nexus_contracts import HostEvent

SHA256_HEX = re.compile(r"[0-9a-f]{64}")


class DigestError(ValueError):
    """The value has no digest: a non-finite number, invalid Unicode, or not JSON."""


def published(event: HostEvent | Mapping[str, Any]) -> Any:
    """Step 1: the published representation of a HostEvent. A mapping is taken as an
    already published representation (as in the golden vectors)."""
    if isinstance(event, HostEvent):
        return event.model_dump(mode="json", by_alias=True, exclude_none=True)
    return event


def canonical_text(value: Any) -> str:
    """Step 2: keys sorted at every level, no whitespace, no ASCII escaping, no NaN or
    infinity, numbers as Python writes them."""
    try:
        return json.dumps(
            value, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False
        )
    except (TypeError, ValueError) as exc:
        raise DigestError(f"no canonical JSON: {exc}") from None


def event_digest(event: HostEvent | Mapping[str, Any]) -> str:
    """Steps 1-4: lowercase hex SHA-256 of the strict UTF-8 bytes of the canonical text."""
    text = canonical_text(published(event))
    try:
        data = text.encode("utf-8")  # step 3, strict: a lone surrogate raises
    except UnicodeEncodeError as exc:
        raise DigestError(f"not valid Unicode text: {exc.reason}") from None
    return hashlib.sha256(data).hexdigest()  # step 4


def digest_matches(event: HostEvent | Mapping[str, Any], claimed: object) -> bool:
    """True only when `claimed` is exactly 64 lowercase hex and equals the event's digest.
    An event without a digest never matches."""
    if not isinstance(claimed, str) or not SHA256_HEX.fullmatch(claimed):
        return False
    try:
        return event_digest(event) == claimed
    except DigestError:
        return False
