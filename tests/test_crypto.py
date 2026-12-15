"""Unit tests for envelope encryption, key slots, keyfiles, and recovery keys."""

from __future__ import annotations

from pathlib import Path

import pytest

from cipherbook.core.crypto import (
    AuthMode,
    Credentials,
    KdfParams,
    SlotType,
    compute_header_mac,
    decrypt_payload,
    encrypt_payload,
    generate_dek,
    generate_keyfile,
    generate_recovery_key,
    hash_keyfile,
    is_valid_recovery_key,
    normalize_recovery_key,
    unwrap_dek,
    verify_header_mac,
    wrap_dek,
    zero_bytes,
)
from cipherbook.core.exceptions import AuthenticationError, VaultCorruptedError

FAST_KDF = KdfParams(time_cost=1, memory_cost=8192, parallelism=1)


def test_dek_generation_and_zeroing() -> None:
    dek = generate_dek()
    assert len(dek) == 32
    assert any(b != 0 for b in dek)
    zero_bytes(dek)
    assert all(b == 0 for b in dek)


@pytest.mark.parametrize("mode", [AuthMode.PASSWORD, AuthMode.KEYFILE, AuthMode.PASSWORD_AND_KEYFILE])
def test_primary_slot_wrap_and_unwrap(tmp_path: Path, mode: AuthMode) -> None:
    keyfile = tmp_path / "test.cbkey"
    generate_keyfile(keyfile)
    assert keyfile.is_file()

    creds = Credentials(
        auth_mode=mode,
        password="correct-horse-battery" if mode != AuthMode.KEYFILE else None,
        keyfile_path=keyfile if mode != AuthMode.PASSWORD else None,
    )
    dek = generate_dek()
    slot = wrap_dek(dek, "vault-123", creds, SlotType.PRIMARY, kdf=FAST_KDF)
    unwrapped = unwrap_dek(slot, "vault-123", creds)
    assert bytes(unwrapped) == bytes(dek)

    # Wrong password or keyfile should raise AuthenticationError
    other_kf = tmp_path / "other.cbkey"
    generate_keyfile(other_kf)
    wrong_creds = Credentials(
        auth_mode=mode,
        password="wrong-password" if mode != AuthMode.KEYFILE else None,
        keyfile_path=other_kf if mode != AuthMode.PASSWORD else None,
    )
    with pytest.raises(AuthenticationError):
        unwrap_dek(slot, "vault-123", wrong_creds)


def test_recovery_key_format_and_slot_roundtrip() -> None:
    rec = generate_recovery_key()
    assert is_valid_recovery_key(rec)
    assert len(normalize_recovery_key(rec)) == 32

    # Case-insensitive and dash-optional normalization
    messy = rec.lower().replace("-", " ")
    assert is_valid_recovery_key(messy)
    assert not is_valid_recovery_key("INVALID-KEY")

    dek = generate_dek()
    slot = wrap_dek(
        dek,
        "vault-abc",
        Credentials(auth_mode=AuthMode.RECOVERY_KEY, recovery_key=rec),
        SlotType.RECOVERY,
        kdf=FAST_KDF,
    )
    unwrapped = unwrap_dek(
        slot,
        "vault-abc",
        Credentials(auth_mode=AuthMode.RECOVERY_KEY, recovery_key=messy),
    )
    assert bytes(unwrapped) == bytes(dek)


def test_payload_and_header_mac_tamper_detection() -> None:
    dek = generate_dek()
    plaintext = b"super-secret-compressed-payload"
    nonce, ciphertext = encrypt_payload(dek, plaintext, "v-1", "zstd")
    assert decrypt_payload(dek, nonce, ciphertext, "v-1", "zstd") == plaintext

    # Flip one bit in ciphertext
    tampered = bytearray(ciphertext)
    tampered[0] ^= 0x01
    with pytest.raises(VaultCorruptedError):
        decrypt_payload(dek, nonce, bytes(tampered), "v-1", "zstd")

    # Wrong AAD
    with pytest.raises(VaultCorruptedError):
        decrypt_payload(dek, nonce, ciphertext, "v-2", "zstd")

    header = {"vault_id": "v-1", "vault_name": "Demo", "hint": "my hint"}
    header["header_mac"] = compute_header_mac(dek, header)
    assert verify_header_mac(dek, header)

    tampered_header = dict(header)
    tampered_header["vault_name"] = "Evil"
    assert not verify_header_mac(dek, tampered_header)


def test_argon2id_default_128m_and_keyfile_hash_credentials() -> None:
    params = KdfParams()
    assert params.name == "argon2id"
    assert params.memory_cost == 131072  # 128 MiB

    raw_kf = b"raw-keyfile-payload-123"
    kf_digest = hash_keyfile(raw_kf)
    dek = generate_dek()

    slot = wrap_dek(
        dek,
        "vault-kf-hash",
        Credentials(
            auth_mode=AuthMode.PASSWORD_AND_KEYFILE,
            password="pw123",
            keyfile_hash=kf_digest,
        ),
        SlotType.PRIMARY,
        kdf=FAST_KDF,
    )
    unwrapped = unwrap_dek(
        slot,
        "vault-kf-hash",
        Credentials(
            auth_mode=AuthMode.PASSWORD_AND_KEYFILE,
            password="pw123",
            keyfile_bytes=raw_kf,
        ),
    )
    assert bytes(unwrapped) == bytes(dek)
