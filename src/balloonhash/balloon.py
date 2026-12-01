"""Balloon hashing with canonical cost parameters and a staged rotation flow.

The pipeline is fixed: parameters are parsed and range checked, the password
and salt are absorbed into a first buffer slot, the buffer is expanded to the
requested space cost, then mixed for the requested number of rounds, and only
then is the final slot extracted.  Parameter text is canonical, so a decode
followed by an encode reproduces the input byte for byte.
"""

from __future__ import annotations

import hashlib
import hmac
import re

_DIGEST = 32
_MIN_SPACE = 4
_MAX_SPACE = 64
_MIN_TIME = 1
_MAX_TIME = 16
_MIN_DELTA = 1
_MAX_DELTA = 8
_MIN_SALT = 16
_MAX_SALT = 64
_MIN_PASSWORD = 1
_MAX_PASSWORD = 128
_PARAM_PATTERN = re.compile(r"^s=([1-9][0-9]*),t=([1-9][0-9]*),d=([1-9][0-9]*)$")
_PARAM_KEYS = frozenset(("s_cost", "t_cost", "delta"))


def _digest(data):
    return hashlib.sha256(data).digest()


def _counter(value):
    return value.to_bytes(8, "little")


def _validated(params):
    if not isinstance(params, dict) or frozenset(params) != _PARAM_KEYS:
        raise ValueError("invalid params")
    space = params["s_cost"]
    time = params["t_cost"]
    delta = params["delta"]
    for value in (space, time, delta):
        if type(value) is not int:
            raise ValueError("invalid params")
    if not (_MIN_SPACE <= space <= _MAX_SPACE):
        raise ValueError("params out of range")
    if not (_MIN_TIME <= time <= _MAX_TIME):
        raise ValueError("params out of range")
    if not (_MIN_DELTA <= delta <= _MAX_DELTA):
        raise ValueError("params out of range")
    return space, time, delta


def encode_params(params):
    """Render validated cost parameters as canonical text (space, time, delta)."""
    space, time, delta = _validated(params)
    return "s=%d,t=%d,d=%d" % (space, time, delta)


def decode_params(text):
    """Parse canonical cost text; anything non-canonical is rejected."""
    if not isinstance(text, str):
        raise ValueError("invalid params")
    match = _PARAM_PATTERN.fullmatch(text)
    if match is None:
        raise ValueError("invalid params")
    params = {
        "s_cost": int(match.group(1)),
        "t_cost": int(match.group(2)),
        "delta": int(match.group(3)),
    }
    _validated(params)
    return params


def _check_password(password):
    if not isinstance(password, (bytes, bytearray)):
        raise ValueError("invalid password")
    raw = bytes(password)
    if not (_MIN_PASSWORD <= len(raw) <= _MAX_PASSWORD):
        raise ValueError("invalid password")
    return raw


def _check_salt(salt):
    if not isinstance(salt, (bytes, bytearray)):
        raise ValueError("invalid salt")
    raw = bytes(salt)
    if not (_MIN_SALT <= len(raw) <= _MAX_SALT):
        raise ValueError("invalid salt")
    return raw


def hash_password(password, salt, params):
    """Run the four-stage absorb/expand/mix/extract pipeline.

    Each digest is domain separated by a monotonically increasing little
    endian counter, so every intermediate hash consumes a fresh counter.
    """
    space, time, delta = _validated(params)
    password = _check_password(password)
    salt = _check_salt(salt)

    state = [0]

    def step(*parts):
        value = state[0]
        state[0] += 1
        return _digest(_counter(value) + b"".join(parts))

    buffer = [b""] * space
    buffer[0] = step(password, salt)
    for index in range(1, space):
        buffer[index] = step(buffer[index - 1])
    time_bytes = time.to_bytes(4, "little")
    for _round in range(time):
        for index in range(space):
            buffer[index] = step(buffer[index - 1], buffer[index])
            for lane in range(delta):
                choice = step(
                    salt,
                    time_bytes,
                    index.to_bytes(4, "little"),
                    lane.to_bytes(4, "little"),
                )
                other = int.from_bytes(choice, "little") % space
                buffer[index] = step(buffer[index], buffer[other])
    return buffer[-1]


def _check_expected(expected):
    if not isinstance(expected, (bytes, bytearray)):
        raise ValueError("invalid digest")
    raw = bytes(expected)
    if len(raw) != _DIGEST:
        raise ValueError("invalid digest")
    return raw


def verify_password(password, salt, params, expected):
    """Constant-time verification of a 32 byte digest."""
    expected = _check_expected(expected)
    actual = hash_password(password, salt, params)
    return hmac.compare_digest(actual, expected)


def estimate_cost(params):
    """Deterministic work units implied by the cost parameters."""
    space, time, delta = _validated(params)
    return space * (1 + time * (1 + delta))


def open_credential(params, password, salt):
    """Stage 1: validate a credential request and park it as opened."""
    space, time, delta = _validated(params)
    password = _check_password(password)
    salt = _check_salt(salt)
    return {
        "phase": "opened",
        "params": {"s_cost": space, "t_cost": time, "delta": delta},
        "password": password,
        "salt": salt,
        "digest": None,
        "history": [encode_params(params)],
    }


def seal_credential(state):
    """Stage 2: derive the digest for the parked credential."""
    if state.get("phase") != "opened":
        raise ValueError("bad phase")
    sealed = dict(state)
    sealed["digest"] = hash_password(state["password"], state["salt"], state["params"])
    sealed["history"] = list(state["history"])
    sealed["phase"] = "sealed"
    return sealed


def rotate_credential(state, params):
    """Stage 3: re-derive under new parameters, appending to history."""
    if state.get("phase") not in ("sealed", "rotated"):
        raise ValueError("bad phase")
    space, time, delta = _validated(params)
    new_params = {"s_cost": space, "t_cost": time, "delta": delta}
    rotated = dict(state)
    rotated["params"] = new_params
    rotated["digest"] = hash_password(state["password"], state["salt"], new_params)
    rotated["history"] = list(state["history"]) + [encode_params(new_params)]
    rotated["phase"] = "rotated"
    return rotated


def verify_credential(state, expected):
    """Stage 4: verify; a mismatch raises and leaves the input untouched."""
    if state.get("phase") != "rotated":
        raise ValueError("bad phase")
    if not verify_password(state["password"], state["salt"], state["params"], expected):
        raise ValueError("verification failed")
    verified = dict(state)
    verified["history"] = list(state["history"])
    verified["phase"] = "verified"
    return verified