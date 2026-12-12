"""Cryptographically random password generator and strength evaluator."""

from __future__ import annotations

import math
import secrets
import string
from dataclasses import dataclass

from cipherbook.core.i18n import t

AMBIGUOUS_CHARS = frozenset("0O1lI|`'\"")
SYMBOLS = "!@#$%^&*()-_=+[]{};:,.?/"


@dataclass(slots=True)
class PasswordOptions:
    """Configuration for generating random passwords."""

    length: int = 20
    use_upper: bool = True
    use_lower: bool = True
    use_digits: bool = True
    use_symbols: bool = True
    exclude_ambiguous: bool = True


@dataclass(slots=True)
class PasswordStrength:
    """Evaluated password strength score and label."""

    score: int
    label: str
    entropy_bits: float


def _filter_pool(chars: str, exclude_ambiguous: bool) -> str:
    if not exclude_ambiguous:
        return chars
    return "".join(ch for ch in chars if ch not in AMBIGUOUS_CHARS)


def generate_password(options: PasswordOptions | None = None) -> str:
    """Generate a cryptographically random password satisfying selected character pools."""
    opts = options or PasswordOptions()
    length = max(4, min(128, opts.length))

    pools: list[str] = []
    if opts.use_upper:
        pools.append(_filter_pool(string.ascii_uppercase, opts.exclude_ambiguous))
    if opts.use_lower:
        pools.append(_filter_pool(string.ascii_lowercase, opts.exclude_ambiguous))
    if opts.use_digits:
        pools.append(_filter_pool(string.digits, opts.exclude_ambiguous))
    if opts.use_symbols:
        pools.append(_filter_pool(SYMBOLS, opts.exclude_ambiguous))

    pools = [p for p in pools if p]
    if not pools:
        raise ValueError("At least one character set must be enabled.")

    combined = "".join(pools)
    # 先从每个启用的字符集中各取 1 个随机字符，确保结果满足复杂度要求，再补齐剩余长度
    chars: list[str] = [secrets.choice(pool) for pool in pools[:length]]
    while len(chars) < length:
        chars.append(secrets.choice(combined))

    # 使用密码学安全的 secrets.randbelow 执行 Fisher-Yates 洗牌打乱顺序
    for i in range(len(chars) - 1, 0, -1):
        j = secrets.randbelow(i + 1)
        chars[i], chars[j] = chars[j], chars[i]

    return "".join(chars)


def evaluate_password_strength(password: str) -> PasswordStrength:
    """Estimate password entropy bits and normalize into a 0-100 score."""
    if not password:
        return PasswordStrength(score=0, label=t("strength.very_weak"), entropy_bits=0.0)

    charset_size = 0
    if any(ch.islower() for ch in password):
        charset_size += 26
    if any(ch.isupper() for ch in password):
        charset_size += 26
    if any(ch.isdigit() for ch in password):
        charset_size += 10
    if any(not ch.isalnum() for ch in password):
        charset_size += 32

    charset_size = max(charset_size, 16)
    unique_ratio = len(set(password)) / len(password)
    effective_len = len(password) * (0.4 + 0.6 * unique_ratio)
    entropy_bits = round(effective_len * math.log2(charset_size), 1)

    # Map ~0..128+ bits smoothly into 0..100
    score = int(min(100, round((entropy_bits / 110.0) * 100)))
    if len(password) < 6:
        score = min(score, 20)

    if score < 25:
        label = t("strength.very_weak")
    elif score < 50:
        label = t("strength.weak")
    elif score < 70:
        label = t("strength.medium")
    elif score < 88:
        label = t("strength.strong")
    else:
        label = t("strength.very_strong")

    return PasswordStrength(score=score, label=label, entropy_bits=entropy_bits)
