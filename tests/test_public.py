"""Public contract tests for the Balloon hashing credential flow."""

from __future__ import annotations

import pytest

from balloonhash import (
    decode_params,
    encode_params,
    estimate_cost,
    hash_password,
    open_credential,
    rotate_credential,
    seal_credential,
    verify_credential,
    verify_password,
)

PASSWORD = b"correct horse battery staple"
SALT = bytes(range(16))
SMALL = {"s_cost": 8, "t_cost": 2, "delta": 3}
TINY = {"s_cost": 4, "t_cost": 1, "delta": 8}
WIDE = {"s_cost": 16, "t_cost": 3, "delta": 3}
DIGEST_SMALL = bytes.fromhex(
    "f6ee552c3a760b70d6ed9a9d4c3d61155b0e3287d1767769bea26383b9871c4d"
)
DIGEST_TINY = bytes.fromhex(
    "48995ae405993ef90c7da0f1b839ce76ea1401d99cf4bf8791d3b2f4cf714887"
)


def test_public_parameter_text_is_canonical() -> None:
    assert encode_params(SMALL) == "s=8,t=2,d=3"
    assert decode_params("s=8,t=2,d=3") == SMALL
    assert decode_params(encode_params(WIDE)) == WIDE
    for bad in ("s=08,t=2,d=3", " s=8,t=2,d=3", "s=8,t=2,d=3,x=1", "s=65,t=2,d=3"):
        with pytest.raises(ValueError):
            decode_params(bad)


def test_public_hash_matches_known_answer() -> None:
    assert hash_password(PASSWORD, SALT, SMALL) == DIGEST_SMALL
    assert hash_password(PASSWORD, SALT, TINY) == DIGEST_TINY
    assert hash_password(PASSWORD, SALT, SMALL) == DIGEST_SMALL


def test_public_verification_is_strict() -> None:
    assert verify_password(PASSWORD, SALT, SMALL, DIGEST_SMALL) is True
    assert verify_password(PASSWORD, SALT, SMALL, bytes(32)) is False
    with pytest.raises(ValueError):
        verify_password(PASSWORD, SALT, SMALL, DIGEST_SMALL[:16])
    with pytest.raises(ValueError):
        verify_password(PASSWORD, SALT, SMALL, DIGEST_SMALL + b"\x00")


def test_public_cost_estimate_and_parameter_bounds() -> None:
    assert estimate_cost(SMALL) == 72
    assert estimate_cost(TINY) == 40
    assert estimate_cost(WIDE) == 208
    with pytest.raises(ValueError):
        decode_params("s=4,t=0,d=3")
    with pytest.raises(ValueError):
        encode_params({"s_cost": 8, "t_cost": 2})


def test_public_rotation_stages_are_ordered() -> None:
    state = open_credential(SMALL, PASSWORD, SALT)
    assert state["phase"] == "opened"
    state = seal_credential(state)
    assert state["phase"] == "sealed"
    rotated = rotate_credential(state, WIDE)
    assert rotated["phase"] == "rotated"
    assert rotated["history"] == ["s=8,t=2,d=3", "s=16,t=3,d=3"]
    with pytest.raises(ValueError):
        verify_credential(rotated, DIGEST_SMALL)
    assert rotated["phase"] == "rotated"
    verified = verify_credential(
        rotated, hash_password(PASSWORD, SALT, WIDE)
    )
    assert verified["phase"] == "verified"
    with pytest.raises(ValueError):
        seal_credential(verified)