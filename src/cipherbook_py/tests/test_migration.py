"""Tests for scripts/migrate_security_upgrade.py (pre-hardening -> hardened migration)."""

from __future__ import annotations

import base64
import importlib.util
import sys
from pathlib import Path

import pytest

from cipherbook.core.container import (
    _build_container_bytes,
    _compress_vault,
    _parse_container_bytes,
    create_vault_file,
    inspect_vault_header,
    open_vault_file,
    open_vault_with_recovery,
)
from cipherbook.core.crypto import (
    AuthMode,
    Credentials,
    KdfParams,
    SlotType,
    compute_header_mac,
    encrypt_payload,
    generate_dek,
    wrap_dek,
)
from cipherbook.core.exceptions import AuthenticationError, InvalidVaultFormatError
from cipherbook.core.models import FieldKind, Vault, VaultNode

_SCRIPT_PATH = Path(__file__).resolve().parent.parent.parent.parent / "scripts" / "migrate_security_upgrade.py"
_SPEC = importlib.util.spec_from_file_location("migrate_security_upgrade", _SCRIPT_PATH)
assert _SPEC is not None and _SPEC.loader is not None
mig_mod = importlib.util.module_from_spec(_SPEC)
sys.modules["migrate_security_upgrade"] = mig_mod
_SPEC.loader.exec_module(mig_mod)

FAST_KDF = KdfParams(time_cost=1, memory_cost=8192, parallelism=1)


def _write_legacy_text_keyfile(path: Path) -> bytes:
    """Create a pre-hardening .cbkey with the old ASCII comment header."""
    encoded = base64.b64encode(b"legacy-keyfile-entropy-0123456789abcdef" * 2).decode("ascii")
    payload = (
        "# Cipher Book Keyfile\n"
        "# Keep this file safe and private. Losing it may prevent vault access.\n"
        f"{encoded}\n"
    ).encode("utf-8")
    path.write_bytes(payload)
    return payload


def test_migrate_2fa_vault_and_legacy_text_keyfile_inplace(tmp_path: Path) -> None:
    vault_path = tmp_path / "legacy_2fa.cbk"
    kf_path = tmp_path / "legacy.cbkey"
    legacy_kf_bytes = _write_legacy_text_keyfile(kf_path)
    assert mig_mod.is_legacy_keyfile(kf_path) is True

    vault = Vault.new("Legacy2FA", hint="secret-ish hint")
    grp = VaultNode.make_group("Accounts")
    fld = VaultNode.make_field("Token", "abc-secret-999", FieldKind.SECRET)
    doc = VaultNode.make_file("key.bin", "key.bin", b"\x01\x02\x03\x04", "application/octet-stream")
    vault.add_child(vault.root.id, grp)
    vault.add_child(grp.id, fld)
    vault.add_child(grp.id, doc)

    creds = Credentials(auth_mode=AuthMode.PASSWORD_AND_KEYFILE, password="MasterPwd!1", keyfile_path=kf_path)
    sess, rec_key = create_vault_file(
        vault_path,
        vault.name,
        creds,
        hint=vault.hint,
        enable_recovery=True,
        kdf_params=FAST_KDF,
        initial_vault=vault,
    )
    assert rec_key is not None
    orig_cbk_bytes = vault_path.read_bytes()
    sess.lock()

    res = mig_mod.migrate_vault(
        vault_path,
        password="MasterPwd!1",
        keyfile_path=kf_path,
        clear_hint=True,
        kdf_params=FAST_KDF,
    )

    assert res.keyfile_upgraded is True
    assert res.hint_cleared is True
    assert res.vault_backup is not None and res.vault_backup.read_bytes() == orig_cbk_bytes
    assert res.keyfile_backup is not None and res.keyfile_backup.read_bytes() == legacy_kf_bytes

    # Upgraded .cbkey is 64-byte opaque binary without plaintext header
    new_kf_bytes = kf_path.read_bytes()
    assert len(new_kf_bytes) == 64
    assert b"# Cipher Book Keyfile" not in new_kf_bytes
    assert mig_mod.is_legacy_keyfile(kf_path) is False

    # Old keyfile can no longer open migrated vault; new keyfile + password works cleanly
    with pytest.raises(AuthenticationError):
        open_vault_file(
            vault_path,
            Credentials(
                auth_mode=AuthMode.PASSWORD_AND_KEYFILE,
                password="MasterPwd!1",
                keyfile_path=res.keyfile_backup,
            ),
        )

    reopened = open_vault_file(
        vault_path,
        Credentials(auth_mode=AuthMode.PASSWORD_AND_KEYFILE, password="MasterPwd!1", keyfile_path=kf_path),
    )
    try:
        assert reopened.vault.hint == ""
        assert reopened.vault.find_by_id(fld.id).value == "abc-secret-999"
        assert reopened.vault.find_by_id(doc.id).data == b"\x01\x02\x03\x04"
    finally:
        reopened.lock()

    # Existing Emergency Recovery Key continues to unlock the migrated vault
    recovered = open_vault_with_recovery(vault_path, rec_key)
    try:
        assert recovered.vault.find_by_id(fld.id).value == "abc-secret-999"
    finally:
        recovered.lock()

    assert inspect_vault_header(vault_path).hint == ""


def test_migrate_password_vault_to_separate_output_preserves_source(tmp_path: Path) -> None:
    src_path = tmp_path / "src.cbk"
    out_path = tmp_path / "migrated.cbk"
    creds = Credentials(auth_mode=AuthMode.PASSWORD, password="PwdOnly!2")
    sess, _ = create_vault_file(src_path, "PwdOnly", creds, enable_recovery=False, kdf_params=FAST_KDF)
    sess.vault.add_child(sess.vault.root.id, VaultNode.make_field("Note", "hello", FieldKind.TEXT))
    mig_mod.save_vault_session(sess, create_backup=False)
    orig_bytes = src_path.read_bytes()
    sess.lock()

    res = mig_mod.migrate_vault(src_path, password="PwdOnly!2", output_vault_path=out_path, kdf_params=FAST_KDF)
    assert res.target_vault == out_path.resolve()
    assert res.vault_backup is None
    assert src_path.read_bytes() == orig_bytes
    assert out_path.read_bytes() != orig_bytes  # fresh nonce & MAC

    reopened = open_vault_file(out_path, creds)
    try:
        assert reopened.vault.stats()["fields"] == 1
    finally:
        reopened.lock()


def test_rescue_pre_hardening_vault_with_out_of_bounds_kdf(tmp_path: Path) -> None:
    """Old experimental vaults with memory_cost < 8192 are rescued and upgraded to hardened bounds."""
    legacy_path = tmp_path / "old_low_kdf.cbk"
    creds = Credentials(auth_mode=AuthMode.PASSWORD, password="OldVault!3")
    low_kdf = KdfParams(time_cost=1, memory_cost=4096, parallelism=1)

    vault = Vault.new("LowKdfVault")
    vault.add_child(vault.root.id, VaultNode.make_field("Secret", "rescue-me", FieldKind.SECRET))
    dek = generate_dek()
    slot = wrap_dek(dek, vault.vault_id, creds, SlotType.PRIMARY, kdf=low_kdf)
    compressed = _compress_vault(vault)
    nonce, ciphertext = encrypt_payload(dek, compressed, vault.vault_id, "zstd")
    header = {
        "format_version": 2,
        "vault_id": vault.vault_id,
        "vault_name": vault.name,
        "hint": "",
        "created_at": vault.created_at,
        "updated_at": vault.updated_at,
        "compression": "zstd",
        "payload_nonce": base64.b64encode(nonce).decode("ascii"),
        "key_slots": [slot.to_dict()],
    }
    header["header_mac"] = compute_header_mac(dek, header)
    legacy_path.write_bytes(_build_container_bytes(header, ciphertext))

    # Hardened open rejects out-of-bounds KDF directly
    with pytest.raises(InvalidVaultFormatError):
        open_vault_file(legacy_path, creds)

    # Migration rescues it cleanly and upgrades KDF to FAST_KDF
    res = mig_mod.migrate_vault(legacy_path, password="OldVault!3", kdf_params=FAST_KDF)
    assert res.kdf_upgraded is True

    reopened = open_vault_file(legacy_path, creds)
    try:
        assert reopened.kdf_params.memory_cost == FAST_KDF.memory_cost
        fields = [c for c in reopened.vault.root.children if c.node_type.value == "field"]
        assert len(fields) == 1 and fields[0].value == "rescue-me"
    finally:
        reopened.lock()
