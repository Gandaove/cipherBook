"""Adversarial security, tampering, cryptanalysis, UI bypass, and memory-scrubbing tests."""

from __future__ import annotations

import base64
import hashlib
import os
import struct
import time
from pathlib import Path

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

import pytest
from PySide6.QtWidgets import QApplication

import cipherbook.core.container as container_mod
from cipherbook.core.container import (
    CONTAINER_VERSION,
    HEADER_PREFIX_FMT,
    HEADER_PREFIX_SIZE,
    _build_container_bytes,
    _parse_container_bytes,
    create_vault_file,
    open_vault_file,
    save_vault_session,
    update_vault_slots,
)
from cipherbook.core.crypto import (
    AuthMode,
    Credentials,
    KdfParams,
    SlotType,
    generate_keyfile,
)
from cipherbook.core.exceptions import (
    AuthenticationError,
    InvalidVaultFormatError,
    VaultCorruptedError,
)
from cipherbook.core.models import FieldKind, Vault, VaultNode, export_node_to_dir
from cipherbook.services.settings import SettingsManager
from cipherbook.ui.main_window import MainWindow
from cipherbook.ui.theme import apply_app_theme, configure_app_font

FAST_KDF = KdfParams(time_cost=1, memory_cost=8192, parallelism=1)


@pytest.fixture(scope="module")
def qapp() -> QApplication:
    app = QApplication.instance()
    if app is None:
        app = QApplication([])
    configure_app_font(app)
    apply_app_theme("light")
    return app


def _make_populated_vault(vault_name: str = "SecVault") -> tuple[Vault, VaultNode, VaultNode]:
    vault = Vault.new(vault_name, hint="not-a-secret-hint")
    grp = VaultNode.make_group("ProductionSecrets")
    secret_field = VaultNode.make_field(
        "RootToken",
        "TOP_SECRET_VALUE_XYZ_987654",
        FieldKind.SECRET,
        note="private_memo_marker_alpha",
        tags=["prod_tag_marker"],
    )
    attachment = VaultNode.make_file(
        "secret_doc.bin",
        "secret_doc.bin",
        b"BINARY_ATTACHMENT_SECRET_PAYLOAD_0123456789" * 4,
        "application/octet-stream",
    )
    vault.add_child(vault.root.id, grp)
    vault.add_child(grp.id, secret_field)
    vault.add_child(grp.id, attachment)
    return vault, secret_field, attachment


def _sha256_file(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


# ---------------------------------------------------------------------------
# 1. Manual .cbk Container File Tampering & Structural Attacks
# ---------------------------------------------------------------------------
def test_cbk_header_framing_tampering_rejected(tmp_path: Path) -> None:
    vault_path = tmp_path / "framing.cbk"
    creds = Credentials(auth_mode=AuthMode.PASSWORD, password="VaultPassword!1")
    vault, _, _ = _make_populated_vault()
    session, _ = create_vault_file(
        vault_path,
        vault.name,
        creds,
        hint="public_hint",
        kdf_params=FAST_KDF,
        initial_vault=vault,
    )
    session.lock()
    raw = bytearray(vault_path.read_bytes())

    # 1) Too small
    bad = tmp_path / "small.cbk"
    bad.write_bytes(raw[:8])
    with pytest.raises(InvalidVaultFormatError):
        open_vault_file(bad, creds)

    # 2) Bad magic
    bad_magic = bytearray(raw)
    bad_magic[0] ^= 0xFF
    bad.write_bytes(bytes(bad_magic))
    with pytest.raises(InvalidVaultFormatError):
        open_vault_file(bad, creds)

    # 3) Version downgrade / upgrade
    bad_ver = bytearray(raw)
    struct.pack_into(">H", bad_ver, 8, CONTAINER_VERSION + 1)
    bad.write_bytes(bytes(bad_ver))
    with pytest.raises(InvalidVaultFormatError):
        open_vault_file(bad, creds)

    # 4) Oversized header length (> MAX_HEADER_BYTES) triggers Pre-JSON guard
    bad_hlen = bytearray(raw)
    struct.pack_into(">I", bad_hlen, 10, container_mod.MAX_HEADER_BYTES + 1)
    bad.write_bytes(bytes(bad_hlen))
    with pytest.raises(InvalidVaultFormatError):
        open_vault_file(bad, creds)

    # 5) Truncated JSON header
    _, _, hdr_len = struct.unpack(HEADER_PREFIX_FMT, raw[:HEADER_PREFIX_SIZE])
    bad.write_bytes(bytes(raw[: HEADER_PREFIX_SIZE + hdr_len // 2]))
    with pytest.raises(InvalidVaultFormatError):
        open_vault_file(bad, creds)

    # 6) Truncated ciphertext & appended trailing bytes
    bad.write_bytes(bytes(raw[:-5]))
    with pytest.raises(VaultCorruptedError):
        open_vault_file(bad, creds)

    bad.write_bytes(bytes(raw) + b"\x00\x01\x02")
    with pytest.raises(VaultCorruptedError):
        open_vault_file(bad, creds)


def test_cbk_all_cryptographic_field_bit_flips_rejected(tmp_path: Path) -> None:
    vault_path = tmp_path / "bitflip.cbk"
    creds = Credentials(auth_mode=AuthMode.PASSWORD, password="VaultPassword!2")
    session, _ = create_vault_file(
        vault_path, "BitFlip", creds, hint="original", kdf_params=FAST_KDF
    )
    session.lock()
    raw = vault_path.read_bytes()
    header, ciphertext = _parse_container_bytes(raw)
    tamper_path = tmp_path / "tampered.cbk"

    # Flip bit in ciphertext
    ct_flip = bytearray(ciphertext)
    ct_flip[len(ct_flip) // 2] ^= 0x01
    tamper_path.write_bytes(_build_container_bytes(header, bytes(ct_flip)))
    with pytest.raises(VaultCorruptedError):
        open_vault_file(tamper_path, creds)

    # Flip bit in base64-encoded binary fields inside header
    def _flip_b64(val: str) -> str:
        buf = bytearray(base64.b64decode(val))
        buf[0] ^= 0x01
        return base64.b64encode(bytes(buf)).decode("ascii")

    # Tampering wrapped_dek / salt / wrap_nonce -> AuthenticationError (unwrap fails)
    for key in ("wrapped_dek", "salt", "wrap_nonce"):
        h = {**header, "key_slots": [dict(header["key_slots"][0])]}
        h["key_slots"][0][key] = _flip_b64(h["key_slots"][0][key])
        tamper_path.write_bytes(_build_container_bytes(h, ciphertext))
        with pytest.raises(AuthenticationError):
            open_vault_file(tamper_path, creds)

    # Tampering payload_nonce or header_mac -> VaultCorruptedError
    for key in ("payload_nonce", "header_mac"):
        h = dict(header)
        h[key] = _flip_b64(h[key])
        tamper_path.write_bytes(_build_container_bytes(h, ciphertext))
        with pytest.raises(VaultCorruptedError):
            open_vault_file(tamper_path, creds)

    # Tampering public header metadata -> detected by header HMAC!
    for field_name, fake_val in (
        ("vault_name", "EvilVault"),
        ("hint", "ModifiedHint"),
        ("vault_id", "00000000-0000-0000-0000-000000000000"),
    ):
        h = dict(header)
        h[field_name] = fake_val
        tamper_path.write_bytes(_build_container_bytes(h, ciphertext))
        with pytest.raises((AuthenticationError, VaultCorruptedError)):
            open_vault_file(tamper_path, creds)


# ---------------------------------------------------------------------------
# 2. Manual .cbkey Keyfile Opaqueness & Tampering
# ---------------------------------------------------------------------------
@pytest.mark.parametrize("mode", [AuthMode.KEYFILE, AuthMode.PASSWORD_AND_KEYFILE])
def test_keyfile_is_opaque_binary_and_any_modification_fails(tmp_path: Path, mode: AuthMode) -> None:
    kf = tmp_path / "master.cbkey"
    raw_kf = generate_keyfile(kf)

    # No plaintext metadata or comments in generated .cbkey
    assert len(raw_kf) == 64
    for marker in (b"# Cipher", b"Cipher Book", b"Keyfile", b"BEGIN"):
        assert marker not in raw_kf

    vault_path = tmp_path / "kf_vault.cbk"
    pwd = "Strong2FAPassword!" if mode == AuthMode.PASSWORD_AND_KEYFILE else None
    creds = Credentials(auth_mode=mode, password=pwd, keyfile_path=kf)
    sess, _ = create_vault_file(vault_path, "KFTamper", creds, kdf_params=FAST_KDF)
    sess.lock()

    # 1) Single-bit flip in .cbkey
    tampered_kf = tmp_path / "tampered.cbkey"
    flipped = bytearray(raw_kf)
    flipped[17] ^= 0x80
    tampered_kf.write_bytes(bytes(flipped))
    with pytest.raises(AuthenticationError):
        open_vault_file(vault_path, Credentials(auth_mode=mode, password=pwd, keyfile_path=tampered_kf))

    # 2) Trailing newline / byte appended to .cbkey
    tampered_kf.write_bytes(raw_kf + b"\n")
    with pytest.raises(AuthenticationError):
        open_vault_file(vault_path, Credentials(auth_mode=mode, password=pwd, keyfile_path=tampered_kf))

    # 3) Truncated .cbkey & empty .cbkey
    tampered_kf.write_bytes(raw_kf[:-1])
    with pytest.raises(AuthenticationError):
        open_vault_file(vault_path, Credentials(auth_mode=mode, password=pwd, keyfile_path=tampered_kf))

    tampered_kf.write_bytes(b"")
    with pytest.raises(AuthenticationError):
        open_vault_file(vault_path, Credentials(auth_mode=mode, password=pwd, keyfile_path=tampered_kf))


# ---------------------------------------------------------------------------
# 3. External Cryptanalysis, Replay/Transplant, and DoS Hardening
# ---------------------------------------------------------------------------
def test_no_plaintext_leakage_and_ind_cpa_nondeterminism(tmp_path: Path) -> None:
    password = "SameMasterPassword!99"
    creds = Credentials(auth_mode=AuthMode.PASSWORD, password=password)

    v1, _, _ = _make_populated_vault("VaultAlpha")
    v2, _, _ = _make_populated_vault("VaultAlpha")
    v2.vault_id = v1.vault_id  # Even with identical content and vault_id, ciphertexts must differ

    p1 = tmp_path / "v1.cbk"
    p2 = tmp_path / "v2.cbk"
    s1, _ = create_vault_file(p1, v1.name, creds, hint="pub", enable_recovery=False, kdf_params=FAST_KDF, initial_vault=v1)
    s2, _ = create_vault_file(p2, v2.name, creds, hint="pub", enable_recovery=False, kdf_params=FAST_KDF, initial_vault=v2)
    s1.lock()
    s2.lock()

    raw1 = p1.read_bytes()
    raw2 = p2.read_bytes()

    # No sensitive node strings, field names, filenames, or binary bytes appear in .cbk
    for sensitive in (
        b"ProductionSecrets",
        b"RootToken",
        b"TOP_SECRET_VALUE_XYZ_987654",
        b"private_memo_marker_alpha",
        b"prod_tag_marker",
        b"secret_doc.bin",
        b"BINARY_ATTACHMENT_SECRET_PAYLOAD",
        password.encode("utf-8"),
    ):
        assert sensitive not in raw1
        assert sensitive not in raw2

    h1, c1 = _parse_container_bytes(raw1)
    h2, c2 = _parse_container_bytes(raw2)
    assert c1 != c2
    assert h1["payload_nonce"] != h2["payload_nonce"]
    assert h1["header_mac"] != h2["header_mac"]
    assert h1["key_slots"][0]["salt"] != h2["key_slots"][0]["salt"]
    assert h1["key_slots"][0]["wrap_nonce"] != h2["key_slots"][0]["wrap_nonce"]
    assert h1["key_slots"][0]["wrapped_dek"] != h2["key_slots"][0]["wrapped_dek"]


def test_cross_vault_transplant_downgrade_and_replay_attacks_rejected(tmp_path: Path) -> None:
    creds = Credentials(auth_mode=AuthMode.PASSWORD, password="SharedPassword!1")
    p_a = tmp_path / "a.cbk"
    p_b = tmp_path / "b.cbk"
    sa, _ = create_vault_file(p_a, "VaultA", creds, enable_recovery=True, kdf_params=FAST_KDF)
    sb, rec_b = create_vault_file(p_b, "VaultB", creds, enable_recovery=False, kdf_params=FAST_KDF)
    assert rec_b is None
    vault_b_id = sb.vault.vault_id
    sa.lock()
    sb.lock()

    ha, ca = _parse_container_bytes(p_a.read_bytes())
    hb, cb = _parse_container_bytes(p_b.read_bytes())
    attack = tmp_path / "attack.cbk"

    # 1) Cross-vault ciphertext transplant: header A + ciphertext B
    attack.write_bytes(_build_container_bytes(ha, cb))
    with pytest.raises(VaultCorruptedError):
        open_vault_file(attack, creds)

    # 2) Cross-vault KeySlot transplant into Vault B even with same password (slot AAD binds vault_id)
    hb_transplant = {**hb, "key_slots": ha["key_slots"]}
    attack.write_bytes(_build_container_bytes(hb_transplant, cb))
    with pytest.raises(AuthenticationError):
        open_vault_file(attack, creds)

    # 3) Recovery slot -> Primary slot role swap attack
    rec_slot_raw = dict(next(s for s in ha["key_slots"] if s["slot_type"] == SlotType.RECOVERY.value))
    rec_slot_raw["slot_type"] = SlotType.PRIMARY.value
    ha_role_swap = {**ha, "key_slots": [rec_slot_raw]}
    attack.write_bytes(_build_container_bytes(ha_role_swap, ca))
    with pytest.raises(AuthenticationError):
        open_vault_file(attack, creds)

    # 4) Auth-mode downgrade attack on 2FA vault (password_and_keyfile -> password)
    kf = tmp_path / "2fa.cbkey"
    generate_keyfile(kf)
    creds_2fa = Credentials(auth_mode=AuthMode.PASSWORD_AND_KEYFILE, password="MyPwd", keyfile_path=kf)
    p_2fa = tmp_path / "2fa.cbk"
    s_2fa, _ = create_vault_file(p_2fa, "TwoFA", creds_2fa, enable_recovery=False, kdf_params=FAST_KDF)
    s_2fa.lock()
    h2fa, c2fa = _parse_container_bytes(p_2fa.read_bytes())
    downgraded_slot = dict(h2fa["key_slots"][0])
    downgraded_slot["auth_mode"] = AuthMode.PASSWORD.value
    attack.write_bytes(_build_container_bytes({**h2fa, "key_slots": [downgraded_slot]}, c2fa))
    with pytest.raises(AuthenticationError):
        open_vault_file(attack, Credentials(auth_mode=AuthMode.PASSWORD, password="MyPwd"))

    # 5) Stale header / rotated header replay mix attack
    p_rot = tmp_path / "rot.cbk"
    s_rot, _ = create_vault_file(p_rot, "RotVault", creds, enable_recovery=False, kdf_params=FAST_KDF)
    old_bytes = p_rot.read_bytes()
    s_rot.vault.add_child(s_rot.vault.root.id, VaultNode.make_field("NewKey", "NewSecret", FieldKind.TEXT))
    save_vault_session(s_rot, create_backup=False)
    new_bytes = p_rot.read_bytes()
    s_rot.lock()

    h_old, c_old = _parse_container_bytes(old_bytes)
    h_new, c_new = _parse_container_bytes(new_bytes)
    attack.write_bytes(_build_container_bytes(h_old, c_new))
    with pytest.raises(VaultCorruptedError):
        open_vault_file(attack, creds)
    attack.write_bytes(_build_container_bytes(h_new, c_old))
    with pytest.raises(VaultCorruptedError):
        open_vault_file(attack, creds)


def test_malicious_kdf_dos_parameters_and_zstd_bomb_rejected(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    creds = Credentials(auth_mode=AuthMode.PASSWORD, password="DosGuard!1")
    vault_path = tmp_path / "dos.cbk"
    s, _ = create_vault_file(vault_path, "DosVault", creds, enable_recovery=False, kdf_params=FAST_KDF)
    s.lock()
    header, ciphertext = _parse_container_bytes(vault_path.read_bytes())
    bad_path = tmp_path / "malicious_kdf.cbk"

    # Malicious KDF parameters must fail validation BEFORE Argon2id is ever called
    for bad_kdf in (
        {"name": "argon2id", "time_cost": 3, "memory_cost": 10_000_000, "parallelism": 2, "hash_len": 32},
        {"name": "argon2id", "time_cost": 0, "memory_cost": 8192, "parallelism": 1, "hash_len": 32},
        {"name": "argon2id", "time_cost": 999, "memory_cost": 8192, "parallelism": 1, "hash_len": 32},
        {"name": "argon2id", "time_cost": 1, "memory_cost": 8192, "parallelism": 0, "hash_len": 32},
        {"name": "argon2id", "time_cost": 1, "memory_cost": 8192, "parallelism": 1, "hash_len": 16},
        {"name": "scrypt", "time_cost": 1, "memory_cost": 8192, "parallelism": 1, "hash_len": 32},
        {"name": "argon2id", "time_cost": True, "memory_cost": 8192, "parallelism": 1, "hash_len": 32},
    ):
        slot = dict(header["key_slots"][0])
        slot["kdf"] = bad_kdf
        bad_path.write_bytes(_build_container_bytes({**header, "key_slots": [slot]}, ciphertext))
        with pytest.raises(InvalidVaultFormatError):
            open_vault_file(bad_path, creds)

    # Zstd decompression bomb capped cleanly via streaming reader limit
    big_vault = Vault.new("BombVault")
    big_vault.add_child(
        big_vault.root.id,
        VaultNode.make_file("zeros.bin", "zeros.bin", b"\x00" * 65536, "application/octet-stream"),
    )
    bomb_path = tmp_path / "bomb.cbk"
    sb, _ = create_vault_file(
        bomb_path, "BombVault", creds, enable_recovery=False, kdf_params=FAST_KDF, initial_vault=big_vault
    )
    sb.lock()

    monkeypatch.setattr(container_mod, "MAX_DECOMPRESSED_BYTES", 4096)
    with pytest.raises(VaultCorruptedError, match="maximum allowed size"):
        open_vault_file(bomb_path, creds)


# ---------------------------------------------------------------------------
# 4. Client UI Bypass Attempts, Brute-Force Throttling, RAM Scrub & Export Safety
# ---------------------------------------------------------------------------
def test_ui_bypass_attempt_and_locked_session_save_blocked(
    tmp_path: Path, qapp: QApplication
) -> None:
    creds = Credentials(auth_mode=AuthMode.PASSWORD, password="RealMasterPassword!1")
    vault_path = tmp_path / "victim.cbk"
    vault, secret_node, file_node = _make_populated_vault("Victim")
    sess, rec_key = create_vault_file(
        vault_path,
        "Victim",
        creds,
        enable_recovery=True,
        kdf_params=FAST_KDF,
        initial_vault=vault,
    )
    assert rec_key is not None
    original_hash = _sha256_file(vault_path)
    sess.lock()

    # Forcing UI stack directly to workspaceView without unlocking yields no data and cannot overwrite vault
    win = MainWindow(SettingsManager(tmp_path / "settings.json"))
    try:
        win.stack.setCurrentWidget(win.workspaceView)
        qapp.processEvents()
        assert win._session is None
        assert win.workspaceView.save_now() is False
        assert _sha256_file(vault_path) == original_hash

        # Locked VaultSession cannot overwrite encrypted container with zeroed DEK
        with pytest.raises(VaultCorruptedError):
            save_vault_session(sess, create_backup=False)
        with pytest.raises(VaultCorruptedError):
            update_vault_slots(sess, sess.key_slots, create_backup=False)
        assert _sha256_file(vault_path) == original_hash
    finally:
        win.close()


def test_post_lock_scrubs_ram_indexes_clipboard_and_inputs(
    tmp_path: Path, qapp: QApplication
) -> None:
    creds = Credentials(auth_mode=AuthMode.PASSWORD, password="ScrubTest!1")
    vault_path = tmp_path / "scrub.cbk"
    vault, secret_node, file_node = _make_populated_vault("ScrubVault")
    sess, _ = create_vault_file(
        vault_path,
        "ScrubVault",
        creds,
        enable_recovery=False,
        kdf_params=FAST_KDF,
        initial_vault=vault,
    )

    win = MainWindow(SettingsManager(tmp_path / "settings.json"))
    try:
        win._on_vault_unlocked(sess)
        win.workspaceView._copy_to_clipboard("TOP_SECRET_VALUE_XYZ_987654", is_secret=True)
        assert QApplication.clipboard().text() == "TOP_SECRET_VALUE_XYZ_987654"

        # Simulate leftover input in unlock view
        win.unlockView.openPwdEdit.setText("SensitiveLeftover")
        win._lock_vault(clear_clipboard=True)
        qapp.processEvents()

        # Verify zeroed DEK, empty tree/indexes, scrubbed node fields, cleared UI & clipboard
        assert all(b == 0 for b in sess.dek)
        assert vault.root.children == []
        assert vault._node_index == {}
        assert vault._parent_index == {}
        assert secret_node.value == ""
        assert secret_node.note == ""
        assert secret_node.tags == []
        assert file_node.data == b""
        assert win._session is None
        assert win.stack.currentWidget() is win.unlockView
        assert win.unlockView.openPwdEdit.text() == ""
        assert QApplication.clipboard().text() == ""
    finally:
        win.close()


def test_unlock_brute_force_cooldown_throttling(
    tmp_path: Path, qapp: QApplication, monkeypatch: pytest.MonkeyPatch
) -> None:
    creds = Credentials(auth_mode=AuthMode.PASSWORD, password="TruePassword!9")
    vault_path = tmp_path / "bruteforce.cbk"
    sess, _ = create_vault_file(
        vault_path, "BruteVault", creds, enable_recovery=False, kdf_params=FAST_KDF
    )
    sess.lock()

    win = MainWindow(SettingsManager(tmp_path / "settings.json"))
    try:
        uv = win.unlockView
        uv.openPathEdit.setText(str(vault_path))
        uv._inspect_current_path()

        warnings: list[tuple[str, str]] = []
        monkeypatch.setattr(
            "cipherbook.ui.unlock_view.InfoBar.warning",
            lambda title, content, **kwargs: warnings.append((title, content)),
        )
        monkeypatch.setattr(
            "cipherbook.ui.unlock_view.InfoBar.error",
            lambda *args, **kwargs: None,
        )

        # 5 wrong attempts trigger cooldown
        for i in range(5):
            uv.openPwdEdit.setText(f"wrong-{i}")
            uv._unlock_vault()

        assert uv._failed_attempts == 5
        assert uv._cooldown_until > time.monotonic()

        # 6th immediate attempt must be short-circuited BEFORE calling open_vault_file
        called = False

        def _should_not_run(*args, **kwargs):
            nonlocal called
            called = True
            raise AssertionError("open_vault_file should not be called during cooldown")

        monkeypatch.setattr("cipherbook.ui.unlock_view.open_vault_file", _should_not_run)
        uv.openPwdEdit.setText("TruePassword!9")
        uv._unlock_vault()
        assert called is False
        assert len(warnings) >= 1
        assert win._session is None
    finally:
        win.close()


def test_export_path_traversal_and_reserved_names_confined(tmp_path: Path) -> None:
    evil_group = VaultNode.make_group("../../EscapeRoot")
    evil_file = VaultNode.make_file("../../outside.txt", "..\\..\\outside.txt", b"payload", "text/plain")
    reserved_file = VaultNode.make_file("CON", "CON", b"reserved", "text/plain")
    evil_field = VaultNode.make_field("../secret", "abc", FieldKind.SECRET)
    evil_group.children.extend([evil_file, reserved_file, evil_field])

    dest_dir = tmp_path / "safe_export"
    exported = export_node_to_dir(evil_group, dest_dir)
    assert len(exported) >= 3

    dest_resolved = dest_dir.resolve()
    for path in exported:
        resolved = path.resolve()
        assert dest_resolved in resolved.parents
    assert not (tmp_path / "outside.txt").exists()
    assert not (tmp_path.parent / "outside.txt").exists()
