"""M7's own event digest (suppression-record interface rev 3, section 4) against the
golden vectors. The vectors file is a byte-identical copy of PR #25's data file (see
tests/data/README.md); M7 does not import Core's recorder."""

import hashlib
import json
from pathlib import Path

import pytest
from nexus_contracts import HostEvent
from nexus_eval.digest import DigestError, canonical_text, digest_matches, event_digest
from nexus_eval.links import canonical

VECTORS_PATH = Path(__file__).parent / "data/recorder_golden_vectors.json"
VECTORS_SHA256 = "5ae085ffe398b9863c8b9522ab4abc51f86bf83effc90a2ff1ea01eb61cdc6be"
VECTORS = json.loads(VECTORS_PATH.read_text(encoding="utf-8"))
POSITIVE = {v["name"]: v for v in VECTORS["positive"]}
NEGATIVE = {v["name"]: v for v in VECTORS["negative"]}
MISMATCH = {v["name"]: v for v in VECTORS["mismatch"]}


def test_vectors_file_is_the_recorded_copy():
    assert hashlib.sha256(VECTORS_PATH.read_bytes()).hexdigest() == VECTORS_SHA256
    assert (VECTORS["format"], VECTORS["version"]) == ("nexus-recorder-digest-golden-vectors", 1)
    assert (len(POSITIVE), len(NEGATIVE), len(MISMATCH)) == (12, 5, 4)


@pytest.mark.parametrize("name", sorted(POSITIVE))
def test_positive_vector_canonical_text_and_digest(name):
    vector = POSITIVE[name]
    assert canonical_text(vector["event"]) == vector["canonical_json"]
    assert event_digest(vector["event"]) == vector["sha256"]
    assert digest_matches(vector["event"], vector["sha256"]) is True


def test_real_host_event_goes_through_step_1():
    """Step 1: the HostEvent's published representation is what gets hashed."""
    vector = POSITIVE["real_host_event_from_fixture"]
    event = HostEvent.model_validate(vector["host_event_input"])
    assert event.model_dump(mode="json", by_alias=True, exclude_none=True) == vector["event"]
    assert event_digest(event) == vector["sha256"]
    assert digest_matches(event, vector["sha256"]) is True


@pytest.mark.parametrize("name", sorted(NEGATIVE))
def test_negative_vector_cannot_be_hashed_and_never_matches(name):
    vector = NEGATIVE[name]
    assert vector["expect"] == "reject"
    value = json.loads(vector["raw_json"])  # Python's json accepts NaN and lone surrogates
    with pytest.raises(DigestError):
        event_digest(value)
    assert digest_matches(value, "0" * 64) is False


@pytest.mark.parametrize("name", sorted(MISMATCH))
def test_mismatch_vector_never_matches(name):
    vector = MISMATCH[name]
    assert vector["expect_match"] is False
    assert digest_matches(vector["event"], vector["claimed_sha256"]) is False


@pytest.mark.parametrize("claimed", [None, 1, b"0" * 64, "0" * 63, "0" * 65, " " + "0" * 63])
def test_claimed_digest_that_is_not_64_lowercase_hex_never_matches(claimed):
    assert digest_matches(POSITIVE["minimal_ascii"]["event"], claimed) is False


def test_links_canonical_is_not_the_digest_form():
    """Rev 3 section 4: M7's links.canonical (default separators, ASCII escapes) must not
    be used for digests; on these vectors it gives other text."""
    for name in ("minimal_ascii", "unicode_astral_and_cjk"):
        event = HostEvent.model_validate(POSITIVE[name]["event"])
        assert canonical(event) != POSITIVE[name]["canonical_json"]
