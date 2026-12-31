"""Unit tests for .cbk v2 container lifecycle, compression, backups, and slot updates."""

from __future__ import annotations

from pathlib import Path

import pytest

from cipherbook.core.container import (
    _parse_container_bytes,
    create_vault_file,
    inspect_vault_header,
    open_vault_file,
    open_vault_with_recovery,
    rotate_dek_and_save,
    save_vault_session,
    update_vault_slots,
)
from cipherbook.core.crypto import (
    AuthMode,
    Credentials,
    KdfParams,
    SlotType,
    generate_keyfile,
    generate_recovery_key,
    wrap_dek,
)
from cipherbook.core.exceptions import AuthenticationError, VaultCorruptedError
from cipherbook.core.models import FieldKind, VaultNode

FAST_KDF = KdfParams(time_cost=1, memory_cost=8192, parallelism=1)


def test_container_roundtrip_and_zstd_compression(tmp_path: Path) -> None:
    vault_path = tmp_path / "vault.cbk"
    creds = Credentials(auth_mode=AuthMode.PASSWORD, password="MasterPassword!23")
    session, rec_key = create_vault_file(
        path=vault_path,
        vault_name="主保险库",
        primary_creds=creds,
        hint="常用长口令",
        enable_recovery=True,
        kdf_params=FAST_KDF,
    )
    assert rec_key is not None
    assert vault_path.is_file()

    # Add highly compressible file (50 KB of repeated text)
    big_text = ("CipherBook-Zstd-Test-Line\n" * 2000).encode("utf-8")
    grp = VaultNode.make_group("文档")
    grp.children.append(VaultNode.make_field("PIN", "8848", FieldKind.SECRET))
    grp.children.append(VaultNode.make_file("大文本", "notes.txt", big_text))
    session.vault.add_child(session.vault.root.id, grp)
    session.dirty = True
    save_vault_session(session, create_backup=True)

    assert vault_path.with_name("vault.cbk.bak").is_file()
    # Compressed container must be drastically smaller than raw 50 KB payload
    assert vault_path.stat().st_size < len(big_text) // 5

    session.lock()

    header = inspect_vault_header(vault_path)
    assert header.vault_name == "主保险库"
    assert header.hint == "常用长口令"
    assert header.primary_auth_mode == AuthMode.PASSWORD
    assert header.has_recovery_slot is True

    reopened = open_vault_file(vault_path, creds)
    assert reopened.vault.stats()["files"] == 1
    reopened_file = next(
        n for n in reopened.vault.iter_nodes() if n.name == "大文本"
    )
    assert reopened_file.data == big_text
    reopened.lock()


def test_fast_header_slot_rotation_preserves_ciphertext_payload(tmp_path: Path) -> None:
    vault_path = tmp_path / "rotate.cbk"
    old_creds = Credentials(auth_mode=AuthMode.PASSWORD, password="old-password")
    session, rec_key = create_vault_file(
        path=vault_path,
        vault_name="RotateTest",
        primary_creds=old_creds,
        enable_recovery=True,
        kdf_params=FAST_KDF,
    )
    assert rec_key is not None
    session.vault.add_child(
        session.vault.root.id,
        VaultNode.make_field("Key", "Value-123", FieldKind.TEXT),
    )
    session.dirty = True
    save_vault_session(session, create_backup=False)
    session.lock()

    # Simulate user forgetting password -> unlock with recovery key -> reset primary slot
    recovered = open_vault_with_recovery(vault_path, rec_key)
    _, payload_before = _parse_container_bytes(vault_path.read_bytes())

    new_creds = Credentials(auth_mode=AuthMode.PASSWORD, password="brand-new-password")
    new_primary = wrap_dek(
        recovered.dek,
        recovered.vault.vault_id,
        new_creds,
        SlotType.PRIMARY,
        kdf=FAST_KDF,
    )
    assert recovered.recovery_slot is not None
    update_vault_slots(recovered, [new_primary, recovered.recovery_slot], create_backup=False)
    recovered.lock()

    _, payload_after = _parse_container_bytes(vault_path.read_bytes())
    assert payload_before == payload_after

    # New password works, recovery key still works
    s2 = open_vault_file(vault_path, new_creds)
    assert any(n.name == "Key" and n.value == "Value-123" for n in s2.vault.iter_nodes())
    s2.lock()


def test_tampered_vault_header_rejected(tmp_path: Path) -> None:
    vault_path = tmp_path / "tamper.cbk"
    creds = Credentials(auth_mode=AuthMode.PASSWORD, password="pw")
    session, _ = create_vault_file(
        path=vault_path,
        vault_name="Tamper",
        primary_creds=creds,
        enable_recovery=False,
        kdf_params=FAST_KDF,
    )
    session.lock()

    raw = bytearray(vault_path.read_bytes())
    # Corrupt last byte of ciphertext
    raw[-1] ^= 0xFF
    vault_path.write_bytes(bytes(raw))

    with pytest.raises(VaultCorruptedError):
        open_vault_file(vault_path, creds)


def test_session_auth_material_and_dek_rotation_with_recovery(tmp_path: Path) -> None:
    vault_path = tmp_path / "dek_rot.cbk"
    kf1 = tmp_path / "kf1.cbkey"
    kf2 = tmp_path / "kf2.cbkey"
    generate_keyfile(kf1)
    generate_keyfile(kf2)

    creds1 = Credentials(
        auth_mode=AuthMode.PASSWORD_AND_KEYFILE,
        password="FirstPassword!1",
        keyfile_path=kf1,
    )
    session, rec1 = create_vault_file(
        path=vault_path,
        vault_name="RotateDEK",
        primary_creds=creds1,
        enable_recovery=True,
        kdf_params=FAST_KDF,
    )
    assert rec1 is not None
    assert session.has_session_password_verifier is True
    assert session.verify_password("FirstPassword!1") is True
    assert session.verify_password("WrongPassword") is False
    assert session.session_keyfile_hash is not None

    session.vault.add_child(
        session.vault.root.id,
        VaultNode.make_field("Token", "secret-val", FieldKind.SECRET),
    )
    session.dirty = True
    save_vault_session(session, create_backup=False)
    old_dek_bytes = bytes(session.dek)
    _, payload_before = _parse_container_bytes(vault_path.read_bytes())

    creds2 = Credentials(
        auth_mode=AuthMode.PASSWORD_AND_KEYFILE,
        password="SecondPassword!2",
        keyfile_path=kf2,
    )
    rec2 = generate_recovery_key()
    rotate_dek_and_save(
        session,
        creds2,
        new_recovery_key=rec2,
        create_backup=False,
        kdf_params=FAST_KDF,
    )

    # New DEK, fresh ciphertext, updated session auth verifier
    assert bytes(session.dek) != old_dek_bytes
    _, payload_after = _parse_container_bytes(vault_path.read_bytes())
    assert payload_before != payload_after
    assert session.verify_password("SecondPassword!2") is True
    assert session.verify_password("FirstPassword!1") is False

    # lock() scrubs DEK + session HMAC + keyfile hash
    session.lock()
    assert not any(session.dek)
    assert session.has_session_password_verifier is False
    assert session.session_keyfile_hash is None

    # Old credentials & old recovery key fail; new primary creds & new recovery key succeed
    with pytest.raises(AuthenticationError):
        open_vault_file(vault_path, creds1)
    with pytest.raises(AuthenticationError):
        open_vault_with_recovery(vault_path, rec1)

    reopened = open_vault_file(vault_path, creds2)
    assert any(n.name == "Token" and n.value == "secret-val" for n in reopened.vault.iter_nodes())
    reopened.lock()

    rec_session = open_vault_with_recovery(vault_path, rec2)
    assert any(n.name == "Token" and n.value == "secret-val" for n in rec_session.vault.iter_nodes())
    rec_session.lock()


def test_default_kdf_128m_on_create_and_64m_compat(tmp_path: Path) -> None:
    legacy_64m_path = tmp_path / "legacy64.cbk"
    creds = Credentials(auth_mode=AuthMode.PASSWORD, password="CompatPass!1")
    s_legacy, _ = create_vault_file(
        path=legacy_64m_path,
        vault_name="Legacy64",
        primary_creds=creds,
        enable_recovery=False,
        kdf_params=KdfParams(memory_cost=65536),
    )
    assert s_legacy.primary_slot is not None
    assert s_legacy.primary_slot.kdf.memory_cost == 65536
    s_legacy.lock()

    reopened_64 = open_vault_file(legacy_64m_path, creds)
    assert reopened_64.vault.name == "Legacy64"
    reopened_64.lock()

    modern_128m_path = tmp_path / "modern128.cbk"
    s_modern, _ = create_vault_file(
        path=modern_128m_path,
        vault_name="Modern128",
        primary_creds=creds,
        enable_recovery=False,
    )
    assert s_modern.primary_slot is not None
    assert s_modern.primary_slot.kdf.memory_cost == 131072
    s_modern.lock()
