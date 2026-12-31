"""Binary .cbk v2 container serialization, Zstd compression, atomic writes, and slot updates."""

from __future__ import annotations

import base64
import hashlib
import hmac
import html
import io
import json
import os
import secrets
import shutil
import struct
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import msgpack
import zstandard as zstd

from cipherbook.core.crypto import (
    DEK_SIZE,
    NONCE_SIZE,
    SALT_SIZE,
    AuthMode,
    Credentials,
    KdfParams,
    KeySlot,
    SlotType,
    _resolve_keyfile_hash,
    compute_header_mac,
    decrypt_payload,
    encrypt_payload,
    generate_dek,
    generate_recovery_key,
    unwrap_dek,
    verify_header_mac,
    wrap_dek,
    zero_bytes,
)
from cipherbook.core.exceptions import (
    InvalidVaultFormatError,
    SlotNotFoundError,
    VaultCorruptedError,
)
from cipherbook.core.i18n import t
from cipherbook.core.models import Vault, format_local_time

CONTAINER_MAGIC = b"CBKV2\x00\x00\x00"
CONTAINER_VERSION = 2
HEADER_PREFIX_FMT = ">8sHI"
HEADER_PREFIX_SIZE = struct.calcsize(HEADER_PREFIX_FMT)
DEFAULT_COMPRESSION = "zstd"
ZSTD_LEVEL = 6
MAX_HEADER_BYTES = 2 * 1024 * 1024
MAX_DECOMPRESSED_BYTES = 512 * 1024 * 1024


@dataclass(slots=True)
class VaultHeaderInfo:
    """Public metadata inspected from a .cbk header prior to unlocking."""

    vault_id: str
    vault_name: str
    hint: str
    created_at: str
    updated_at: str
    primary_auth_mode: AuthMode
    has_recovery_slot: bool
    key_slots: list[KeySlot]
    compression: str


@dataclass(slots=True)
class VaultSession:
    """Unlocked vault session holding the decrypted tree and DEK in memory."""

    path: Path
    vault: Vault
    dek: bytearray
    key_slots: list[KeySlot]
    compression: str = DEFAULT_COMPRESSION
    dirty: bool = False
    kdf_params: KdfParams = field(default_factory=KdfParams)
    _pwd_hmac_salt: bytearray = field(default_factory=bytearray, init=False, repr=False, compare=False)
    _pwd_hmac: bytearray = field(default_factory=bytearray, init=False, repr=False, compare=False)
    _keyfile_hash: bytearray = field(default_factory=bytearray, init=False, repr=False, compare=False)

    @property
    def primary_slot(self) -> KeySlot | None:
        return next((s for s in self.key_slots if s.slot_type == SlotType.PRIMARY), None)

    @property
    def recovery_slot(self) -> KeySlot | None:
        return next((s for s in self.key_slots if s.slot_type == SlotType.RECOVERY), None)

    @property
    def has_recovery_slot(self) -> bool:
        return self.recovery_slot is not None

    @property
    def has_session_password_verifier(self) -> bool:
        return bool(self._pwd_hmac_salt and self._pwd_hmac)

    @property
    def session_keyfile_hash(self) -> bytes | None:
        return bytes(self._keyfile_hash) if len(self._keyfile_hash) == 32 else None

    def set_session_auth_material(self, creds: Credentials | None) -> None:
        """Store non-reversible session-only RAM verifiers (HMAC/SHA-256) for settings checks."""
        zero_bytes(self._pwd_hmac_salt)
        zero_bytes(self._pwd_hmac)
        zero_bytes(self._keyfile_hash)
        self._pwd_hmac_salt.clear()
        self._pwd_hmac.clear()
        self._keyfile_hash.clear()
        if creds is None:
            return
        if creds.auth_mode in (AuthMode.PASSWORD, AuthMode.PASSWORD_AND_KEYFILE) and creds.password:
            salt = secrets.token_bytes(SALT_SIZE)
            digest = hmac.new(salt, creds.password.encode("utf-8"), hashlib.sha256).digest()
            self._pwd_hmac_salt = bytearray(salt)
            self._pwd_hmac = bytearray(digest)
        if creds.auth_mode in (AuthMode.KEYFILE, AuthMode.PASSWORD_AND_KEYFILE):
            self._keyfile_hash = bytearray(_resolve_keyfile_hash(creds))

    def verify_password(self, candidate: str) -> bool:
        """Constant-time instant check against the session-only password HMAC verifier."""
        if not candidate or not self.has_session_password_verifier:
            return False
        candidate_hmac = hmac.new(
            bytes(self._pwd_hmac_salt), candidate.encode("utf-8"), hashlib.sha256
        ).digest()
        return hmac.compare_digest(candidate_hmac, bytes(self._pwd_hmac))

    def lock(self) -> None:
        """Zero sensitive key material and recursively scrub all decrypted node data in memory."""
        zero_bytes(self.dek)
        zero_bytes(self._pwd_hmac_salt)
        zero_bytes(self._pwd_hmac)
        zero_bytes(self._keyfile_hash)
        self._pwd_hmac_salt.clear()
        self._pwd_hmac.clear()
        self._keyfile_hash.clear()

        def _scrub_node(node) -> None:
            for child in node.children:
                _scrub_node(child)
            node.value = ""
            node.note = ""
            node.filename = ""
            node.data = b""
            node.tags.clear()
            node.children.clear()

        _scrub_node(self.vault.root)
        self.vault._node_index.clear()
        self.vault._parent_index.clear()
        self.dirty = False


def _parse_container_bytes(raw: bytes) -> tuple[dict[str, Any], bytes]:
    # 二进制容器布局：[8B Magic][2B Version][4B HeaderLen][JSON Header][GCM Ciphertext]
    if len(raw) < HEADER_PREFIX_SIZE:
        raise InvalidVaultFormatError("File is too small to be a Cipher Book container.")
    magic, version, header_len = struct.unpack(HEADER_PREFIX_FMT, raw[:HEADER_PREFIX_SIZE])
    if magic != CONTAINER_MAGIC:
        raise InvalidVaultFormatError("Invalid file signature (not a Cipher Book vault).")
    if version != CONTAINER_VERSION:
        raise InvalidVaultFormatError(f"Unsupported container version: {version}")
    header_end = HEADER_PREFIX_SIZE + header_len
    if header_len <= 0 or header_len > MAX_HEADER_BYTES or header_end > len(raw):
        raise InvalidVaultFormatError("Corrupted or oversized container header length.")

    try:
        header = json.loads(raw[HEADER_PREFIX_SIZE:header_end].decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise InvalidVaultFormatError("Corrupted container header JSON.") from exc

    if not isinstance(header, dict):
        raise InvalidVaultFormatError("Container header must be a JSON object.")

    ciphertext = raw[header_end:]
    return header, ciphertext


def _build_container_bytes(header: dict[str, Any], ciphertext: bytes) -> bytes:
    header_bytes = json.dumps(header, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode(
        "utf-8"
    )
    prefix = struct.pack(HEADER_PREFIX_FMT, CONTAINER_MAGIC, CONTAINER_VERSION, len(header_bytes))
    return prefix + header_bytes + ciphertext


def _atomic_write(path: Path, data: bytes, create_backup: bool = False) -> None:
    # 先写入同目录临时文件并 fsync 落盘，再按需备份旧文件并原子替换，防止中途崩溃损坏原库
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp_path = path.with_name(f".{path.name}.{os.getpid()}.tmp")
    try:
        with tmp_path.open("wb") as fh:
            fh.write(data)
            fh.flush()
            os.fsync(fh.fileno())
        if create_backup and path.exists():
            bak_path = path.with_name(f"{path.name}.bak")
            shutil.copy2(path, bak_path)
        os.replace(tmp_path, path)
    finally:
        if tmp_path.exists():
            try:
                tmp_path.unlink()
            except OSError:
                pass


def _compress_vault(vault: Vault) -> bytes:
    # 先用 MessagePack 紧凑序列化（原生支持二进制附件），再用 Zstd 高压缩率压缩
    packed = msgpack.packb(vault.to_dict(), use_bin_type=True)
    compressor = zstd.ZstdCompressor(level=ZSTD_LEVEL)
    return compressor.compress(packed)


def _decompress_vault(compressed: bytes, compression: str) -> Vault:
    if compression != DEFAULT_COMPRESSION:
        raise InvalidVaultFormatError(f"Unsupported compression algorithm: {compression}")
    try:
        # 流式解压并严格限制最大解压体积，防御 Zstd 解压炸弹耗尽内存
        dctx = zstd.ZstdDecompressor()
        chunks: list[bytes] = []
        total = 0
        with dctx.stream_reader(io.BytesIO(compressed)) as reader:
            while chunk := reader.read(65536):
                total += len(chunk)
                if total > MAX_DECOMPRESSED_BYTES:
                    raise VaultCorruptedError("Decrypted vault payload exceeds maximum allowed size.")
                chunks.append(chunk)
        raw_packed = b"".join(chunks)
        data = msgpack.unpackb(raw_packed, raw=False)
        return Vault.from_dict(data)
    except VaultCorruptedError:
        raise
    except Exception as exc:
        raise VaultCorruptedError("Failed to decompress or parse decrypted vault payload.") from exc


def _build_header_dict(
    vault: Vault,
    key_slots: list[KeySlot],
    compression: str,
    payload_nonce: bytes,
    dek: bytes | bytearray,
) -> dict[str, Any]:
    header: dict[str, Any] = {
        "format_version": CONTAINER_VERSION,
        "vault_id": vault.vault_id,
        "vault_name": vault.name,
        "hint": vault.hint,
        "created_at": vault.created_at,
        "updated_at": vault.updated_at,
        "compression": compression,
        "payload_nonce": base64.b64encode(payload_nonce).decode("ascii"),
        "key_slots": [slot.to_dict() for slot in key_slots],
    }
    header["header_mac"] = compute_header_mac(dek, header)
    return header


def inspect_vault_header(path: Path) -> VaultHeaderInfo:
    """Read public vault metadata and key slot descriptors without unlocking."""
    path = Path(path)
    if not path.is_file():
        raise FileNotFoundError(f"Vault file not found: {path}")
    header, _ = _parse_container_bytes(path.read_bytes())

    try:
        slots = [KeySlot.from_dict(item) for item in header["key_slots"]]
        primary = next((s for s in slots if s.slot_type == SlotType.PRIMARY), None)
        if primary is None:
            raise InvalidVaultFormatError("Vault header has no primary key slot.")
        has_recovery = any(s.slot_type == SlotType.RECOVERY for s in slots)
        return VaultHeaderInfo(
            vault_id=str(header["vault_id"]),
            vault_name=str(header.get("vault_name", "CipherBook")),
            hint=str(header.get("hint", "")),
            created_at=str(header.get("created_at", "")),
            updated_at=str(header.get("updated_at", "")),
            primary_auth_mode=primary.auth_mode,
            has_recovery_slot=has_recovery,
            key_slots=slots,
            compression=str(header.get("compression", DEFAULT_COMPRESSION)),
        )
    except KeyError as exc:
        raise InvalidVaultFormatError("Missing required field in vault header.") from exc


def create_vault_file(
    path: Path,
    vault_name: str,
    primary_creds: Credentials,
    hint: str = "",
    enable_recovery: bool = True,
    kdf_params: KdfParams | None = None,
    initial_vault: Vault | None = None,
) -> tuple[VaultSession, str | None]:
    """Create a brand-new .cbk container file and return an unlocked session + optional recovery key."""
    path = Path(path)
    effective_kdf = kdf_params or KdfParams()
    vault = initial_vault or Vault.new(name=vault_name, hint=hint)
    if initial_vault is not None:
        vault.name = vault_name.strip() or vault.name
        vault.hint = hint.strip()

    dek = generate_dek()
    slots: list[KeySlot] = [
        wrap_dek(dek, vault.vault_id, primary_creds, SlotType.PRIMARY, kdf=effective_kdf)
    ]

    recovery_key: str | None = None
    if enable_recovery:
        recovery_key = generate_recovery_key()
        rec_creds = Credentials(auth_mode=AuthMode.RECOVERY_KEY, recovery_key=recovery_key)
        slots.append(
            wrap_dek(dek, vault.vault_id, rec_creds, SlotType.RECOVERY, kdf=effective_kdf)
        )

    compressed = _compress_vault(vault)
    payload_nonce, ciphertext = encrypt_payload(dek, compressed, vault.vault_id, DEFAULT_COMPRESSION)
    header = _build_header_dict(vault, slots, DEFAULT_COMPRESSION, payload_nonce, dek)
    _atomic_write(path, _build_container_bytes(header, ciphertext), create_backup=False)

    session = VaultSession(
        path=path,
        vault=vault,
        dek=dek,
        key_slots=slots,
        compression=DEFAULT_COMPRESSION,
        dirty=False,
        kdf_params=effective_kdf,
    )
    session.set_session_auth_material(primary_creds)
    return session, recovery_key


def _open_with_slot_type(path: Path, creds: Credentials, slot_type: SlotType) -> VaultSession:
    path = Path(path)
    if not path.is_file():
        raise FileNotFoundError(f"Vault file not found: {path}")

    header, ciphertext = _parse_container_bytes(path.read_bytes())
    try:
        vault_id = str(header["vault_id"])
        compression = str(header.get("compression", DEFAULT_COMPRESSION))
        payload_nonce = base64.b64decode(header["payload_nonce"], validate=True)
        slots = [KeySlot.from_dict(item) for item in header["key_slots"]]
    except (KeyError, ValueError, TypeError) as exc:
        raise InvalidVaultFormatError("Malformed header fields in vault container.") from exc

    if len(payload_nonce) != NONCE_SIZE or len(ciphertext) < 16:
        raise InvalidVaultFormatError("Invalid payload nonce or ciphertext length.")

    target_slot = next((s for s in slots if s.slot_type == slot_type), None)
    if target_slot is None:
        raise SlotNotFoundError(f"No {slot_type.value} slot found in vault header.")

    dek = unwrap_dek(target_slot, vault_id, creds)
    # 解出 DEK 后先校验文件头 HMAC，再解密正文，确保任何头字段与密文篡改都能被拦截
    if not verify_header_mac(dek, header):
        zero_bytes(dek)
        raise VaultCorruptedError("Vault header MAC verification failed (header tampered or corrupted).")

    try:
        compressed = decrypt_payload(dek, payload_nonce, ciphertext, vault_id, compression)
        vault = _decompress_vault(compressed, compression)
    except Exception:
        zero_bytes(dek)
        raise

    session = VaultSession(
        path=path,
        vault=vault,
        dek=dek,
        key_slots=slots,
        compression=compression,
        dirty=False,
        kdf_params=target_slot.kdf,
    )
    if slot_type == SlotType.PRIMARY:
        session.set_session_auth_material(creds)
    return session


def open_vault_file(path: Path, creds: Credentials) -> VaultSession:
    """Unlock a .cbk container using its primary credentials."""
    return _open_with_slot_type(path, creds, SlotType.PRIMARY)


def open_vault_with_recovery(path: Path, recovery_key: str) -> VaultSession:
    """Unlock a .cbk container using its recovery key slot."""
    creds = Credentials(auth_mode=AuthMode.RECOVERY_KEY, recovery_key=recovery_key)
    return _open_with_slot_type(path, creds, SlotType.RECOVERY)


def _ensure_unlocked_session(session: VaultSession) -> None:
    if len(session.dek) != DEK_SIZE or not any(session.dek):
        raise VaultCorruptedError("Cannot save a locked vault session (DEK has been zeroed).")


def save_vault_session(session: VaultSession, create_backup: bool = True) -> None:
    """Serialize, compress, encrypt, and atomically write the full vault."""
    _ensure_unlocked_session(session)
    session.vault.touch()
    compressed = _compress_vault(session.vault)
    payload_nonce, ciphertext = encrypt_payload(
        session.dek,
        compressed,
        session.vault.vault_id,
        session.compression,
    )
    header = _build_header_dict(
        session.vault,
        session.key_slots,
        session.compression,
        payload_nonce,
        session.dek,
    )
    _atomic_write(session.path, _build_container_bytes(header, ciphertext), create_backup=create_backup)
    session.dirty = False


def update_vault_slots(
    session: VaultSession,
    new_slots: list[KeySlot],
    create_backup: bool = True,
) -> None:
    """Update key slots and header metadata without re-encrypting large payloads."""
    _ensure_unlocked_session(session)
    session.key_slots = list(new_slots)
    if session.dirty or not session.path.is_file():
        save_vault_session(session, create_backup=create_backup)
        return

    # 仅重新封装文件头与 MAC，直接复用原密文正文，实现大附件保险库毫秒级改密/轮换恢复码
    header, ciphertext = _parse_container_bytes(session.path.read_bytes())
    payload_nonce = base64.b64decode(header["payload_nonce"], validate=True)
    session.vault.touch()
    new_header = _build_header_dict(
        session.vault,
        session.key_slots,
        session.compression,
        payload_nonce,
        session.dek,
    )
    _atomic_write(
        session.path,
        _build_container_bytes(new_header, ciphertext),
        create_backup=create_backup,
    )


def rotate_dek_and_save(
    session: VaultSession,
    new_primary_creds: Credentials,
    *,
    new_recovery_key: str | None = None,
    create_backup: bool = True,
    kdf_params: KdfParams | None = None,
) -> None:
    """Generate a fresh DEK, re-wrap all active slots, and re-encrypt the entire vault."""
    _ensure_unlocked_session(session)
    if session.has_recovery_slot and not new_recovery_key:
        raise ValueError("A new recovery key is required when rotating DEK with recovery enabled.")

    effective_kdf = kdf_params or KdfParams()
    new_dek = generate_dek()
    new_slots: list[KeySlot] = [
        wrap_dek(
            new_dek,
            session.vault.vault_id,
            new_primary_creds,
            SlotType.PRIMARY,
            kdf=effective_kdf,
        )
    ]
    if new_recovery_key:
        rec_creds = Credentials(auth_mode=AuthMode.RECOVERY_KEY, recovery_key=new_recovery_key)
        new_slots.append(
            wrap_dek(
                new_dek,
                session.vault.vault_id,
                rec_creds,
                SlotType.RECOVERY,
                kdf=effective_kdf,
            )
        )

    old_dek = session.dek
    old_slots = session.key_slots
    old_kdf = session.kdf_params
    try:
        session.dek = new_dek
        session.key_slots = new_slots
        session.kdf_params = effective_kdf
        save_vault_session(session, create_backup=create_backup)
    except Exception:
        session.dek = old_dek
        session.key_slots = old_slots
        session.kdf_params = old_kdf
        zero_bytes(new_dek)
        raise

    zero_bytes(old_dek)
    session.set_session_auth_material(new_primary_creds)


def render_recovery_card_text(
    vault_name: str,
    vault_id: str,
    recovery_key: str,
    created_at: str,
) -> str:
    """Generate a clean plain-text emergency recovery card."""
    formatted_time = format_local_time(created_at)
    return (
        "============================================================\n"
        f"{t('card.text.banner')}\n"
        "============================================================\n"
        f"{t('card.label.vault_name')} : {vault_name}\n"
        f"{t('card.label.vault_id')} : {vault_id}\n"
        f"{t('card.label.created_at')} : {formatted_time}\n"
        "------------------------------------------------------------\n"
        f"{t('card.label.recovery_key')}:\n\n"
        f"    {recovery_key}\n\n"
        "------------------------------------------------------------\n"
        f"{t('card.text.tips_title')}\n"
        f"{t('card.text.tip1')}\n"
        f"{t('card.text.tip2')}\n"
        f"{t('card.text.tip3')}\n"
        "============================================================\n"
    )


def render_recovery_card_html(
    vault_name: str,
    vault_id: str,
    recovery_key: str,
    created_at: str,
) -> str:
    """Generate a print-ready HTML emergency recovery card."""
    safe_name = html.escape(vault_name)
    safe_id = html.escape(vault_id)
    safe_key = html.escape(recovery_key)
    safe_time = html.escape(format_local_time(created_at))
    safe_title = html.escape(t("card.html.title", name=vault_name))
    return f"""<!DOCTYPE html>
<html lang="{t('card.html.lang')}">
<head>
<meta charset="utf-8">
<title>{safe_title}</title>
<style>
  body {{
    font-family: "Segoe UI", "Microsoft YaHei UI", sans-serif;
    background: #f3f5f8;
    color: #1f2937;
    padding: 36px;
  }}
  .card {{
    max-width: 820px;
    margin: 0 auto;
    background: #ffffff;
    border: 1px solid #d1d5db;
    border-radius: 14px;
    padding: 32px;
    box-shadow: 0 8px 24px rgba(0, 0, 0, 0.06);
  }}
  .badge {{
    display: inline-block;
    background: #e0f2fe;
    color: #0369a1;
    font-weight: 600;
    font-size: 12px;
    padding: 4px 10px;
    border-radius: 999px;
  }}
  h1 {{ margin: 12px 0 6px; font-size: 24px; }}
  .meta {{ color: #4b5563; font-size: 14px; line-height: 1.7; margin-bottom: 22px; }}
  .key-box {{
    background: #0f172a;
    color: #f8fafc;
    font-family: Consolas, "Cascadia Mono", monospace;
    font-size: clamp(13px, 1.9vw, 18px);
    letter-spacing: 0.6px;
    text-align: center;
    padding: 20px 16px;
    border-radius: 10px;
    margin: 18px 0 24px;
    white-space: nowrap;
    overflow-x: auto;
  }}
  @media print {{
    body {{ padding: 12px; background: #ffffff; }}
    .card {{ max-width: 100%; box-shadow: none; }}
    .key-box {{ font-size: 14px; letter-spacing: 0.4px; white-space: nowrap; overflow: visible; }}
  }}
  .tips {{
    background: #fffbeb;
    border-left: 4px solid #f59e0b;
    padding: 14px 18px;
    border-radius: 6px;
    font-size: 13px;
    line-height: 1.7;
    color: #78350f;
  }}
</style>
</head>
<body>
  <div class="card">
    <span class="badge">{t('card.html.badge')}</span>
    <h1>{safe_name}</h1>
    <div class="meta">
      <div><strong>{t('card.label.vault_id')}：</strong>{safe_id}</div>
      <div><strong>{t('card.label.created_at')}：</strong>{safe_time}</div>
    </div>
    <div><strong>{t('card.label.recovery_key')}：</strong></div>
    <div class="key-box">{safe_key}</div>
    <div class="tips">
      <strong>{t('card.html.tips_title')}</strong><br>
      {t('card.html.tip1')}<br>
      {t('card.html.tip2')}<br>
      {t('card.html.tip3')}
    </div>
  </div>
</body>
</html>
"""
