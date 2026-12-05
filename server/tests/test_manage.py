"""Tests for server/manage.py (review F5)."""

from __future__ import annotations

import pytest
from conftest import requires_db
from sqlalchemy import select

from server import db, manage


def test_gen_token_rejects_trailing_newline() -> None:
    with pytest.raises(SystemExit):
        manage.gen_token("linux-vm-01\n", "linux")


@requires_db
def test_gen_token_rotation_updates_os(engine, monkeypatch) -> None:
    monkeypatch.setattr(db, "get_engine", lambda url=None: engine)
    t1 = manage.gen_token("lab-01", "linux")
    t2 = manage.gen_token("lab-01", "windows")
    assert t1 != t2
    with engine.connect() as conn:
        row = conn.execute(
            select(db.endpoints).where(db.endpoints.c.endpoint_id == "lab-01")
        ).one()
    assert row.os == "windows"
