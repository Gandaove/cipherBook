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
    save_vault_session,
    update_vault_slots,
)
from cipherbook.core.crypto import AuthMode, Credentials, KdfParams, SlotType, wrap_dek
from cipherbook.core.exceptions import VaultCorruptedError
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
