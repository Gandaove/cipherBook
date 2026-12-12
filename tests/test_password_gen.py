"""Unit tests for password generation and strength scoring."""

from __future__ import annotations

import string

import pytest

from cipherbook.core.password_gen import (
    AMBIGUOUS_CHARS,
    PasswordOptions,
    evaluate_password_strength,
    generate_password,
)


def test_generate_password_respects_pools_and_length() -> None:
    opts = PasswordOptions(
        length=24,
        use_upper=True,
        use_lower=True,
        use_digits=True,
        use_symbols=True,
        exclude_ambiguous=True,
    )
    pwd = generate_password(opts)
    assert len(pwd) == 24
    assert any(c in string.ascii_uppercase for c in pwd)
    assert any(c in string.ascii_lowercase for c in pwd)
    assert any(c in string.digits for c in pwd)
    assert not any(c in AMBIGUOUS_CHARS for c in pwd)


def test_generate_password_requires_at_least_one_pool() -> None:
    with pytest.raises(ValueError):
        generate_password(
            PasswordOptions(
                length=12,
                use_upper=False,
                use_lower=False,
                use_digits=False,
                use_symbols=False,
            )
        )


def test_strength_monotonicity() -> None:
    weak = evaluate_password_strength("12345")
    medium = evaluate_password_strength("HelloWorld12")
    strong = evaluate_password_strength("K9#mP!vQ7$xL2@zR8^nT")
    assert weak.score < medium.score < strong.score
    assert weak.label == "极弱"
    assert strong.label in {"强", "极强"}
