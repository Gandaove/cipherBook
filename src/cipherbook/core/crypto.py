"""Modern envelope encryption, Argon2id key derivation, and key slot management."""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import secrets
import struct
import uuid
from dataclasses import dataclass, field
from enum import StrEnum
from pathlib import Path
from typing import Any

from argon2.low_level import Type, hash_secret_raw
from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from cipherbook.core.exceptions import AuthenticationError, InvalidVaultFormatError, VaultCorruptedError

DEK_SIZE = 32
SALT_SIZE = 32
NONCE_SIZE = 12
KEYFILE_CHUNK_SIZE = 65536
BASE32_ALPHABET = frozenset("ABCDEFGHIJKLMNOPQRSTUVWXYZ234567")

# 防止恶意篡改 KDF 参数导致的内存耗尽或拒绝服务攻击（Pre-MAC DoS）
MIN_KDF_TIME_COST = 1
MAX_KDF_TIME_COST = 32
MIN_KDF_MEMORY_COST = 8192
MAX_KDF_MEMORY_COST = 1048576
MIN_KDF_PARALLELISM = 1
MAX_KDF_PARALLELISM = 16
REQUIRED_HASH_LEN = 32
MIN_WRAPPED_DEK_SIZE = DEK_SIZE + 16


class AuthMode(StrEnum):
    """Supported credential modes for key slots."""

    PASSWORD = "password"
    KEYFILE = "keyfile"
    PASSWORD_AND_KEYFILE = "password_and_keyfile"
    RECOVERY_KEY = "recovery_key"


class SlotType(StrEnum):
    """Logical role of a key slot inside the container header."""

    PRIMARY = "primary"
    RECOVERY = "recovery"


@dataclass(slots=True)
class KdfParams:
    """Parameters for Argon2id key derivation."""

    name: str = "argon2id"
    time_cost: int = 3
    memory_cost: int = 131072
    parallelism: int = 2
    hash_len: int = 32

    def to_dict(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "time_cost": self.time_cost,
            "memory_cost": self.memory_cost,
            "parallelism": self.parallelism,
            "hash_len": self.hash_len,
        }

    @classmethod
    def from_dict(cls, raw: dict[str, Any]) -> KdfParams:
        if not isinstance(raw, dict):
            raise InvalidVaultFormatError("Malformed KDF parameters in vault header.")
        name = str(raw.get("name", "argon2id"))
        if name != "argon2id":
            raise InvalidVaultFormatError(f"Unsupported KDF algorithm: {name}")
        try:
            raw_time = raw["time_cost"]
            raw_mem = raw["memory_cost"]
            raw_par = raw["parallelism"]
            raw_hash = raw.get("hash_len", REQUIRED_HASH_LEN)
            if any(isinstance(v, bool) for v in (raw_time, raw_mem, raw_par, raw_hash)):
                raise InvalidVaultFormatError("Invalid boolean KDF parameter.")
            time_cost = int(raw_time)
            memory_cost = int(raw_mem)
            parallelism = int(raw_par)
            hash_len = int(raw_hash)
        except (KeyError, ValueError, TypeError) as exc:
            raise InvalidVaultFormatError("Malformed KDF parameters in vault header.") from exc

        if not (MIN_KDF_TIME_COST <= time_cost <= MAX_KDF_TIME_COST):
            raise InvalidVaultFormatError(f"Out-of-bounds KDF time_cost: {time_cost}")
        if not (MIN_KDF_MEMORY_COST <= memory_cost <= MAX_KDF_MEMORY_COST):
            raise InvalidVaultFormatError(f"Out-of-bounds KDF memory_cost: {memory_cost}")
        if not (MIN_KDF_PARALLELISM <= parallelism <= MAX_KDF_PARALLELISM):
            raise InvalidVaultFormatError(f"Out-of-bounds KDF parallelism: {parallelism}")
        if hash_len != REQUIRED_HASH_LEN:
            raise InvalidVaultFormatError(f"Unsupported KDF hash_len: {hash_len}")

        return cls(
            name=name,
            time_cost=time_cost,
            memory_cost=memory_cost,
            parallelism=parallelism,
            hash_len=hash_len,
        )


@dataclass(slots=True)
class Credentials:
    """User-supplied credentials used to wrap or unwrap a key slot."""

    auth_mode: AuthMode
    password: str | None = None
    keyfile_path: Path | None = None
    keyfile_bytes: bytes | None = None
    keyfile_hash: bytes | None = None
    recovery_key: str | None = None

    def __post_init__(self) -> None:
        if isinstance(self.auth_mode, str):
            self.auth_mode = AuthMode(self.auth_mode)
        if self.keyfile_path is not None and not isinstance(self.keyfile_path, Path):
            self.keyfile_path = Path(self.keyfile_path)
        if self.keyfile_hash is not None:
            self.keyfile_hash = bytes(self.keyfile_hash)
            if len(self.keyfile_hash) != 32:
                raise ValueError("keyfile_hash must be 32 bytes (SHA-256).")

        has_pwd = bool(self.password)
        has_kf = (
            self.keyfile_bytes is not None
            or self.keyfile_path is not None
            or self.keyfile_hash is not None
        )
        has_rec = bool(self.recovery_key and self.recovery_key.strip())

        if self.auth_mode == AuthMode.PASSWORD and not has_pwd:
            raise ValueError("Password is required for PASSWORD auth mode.")
        if self.auth_mode == AuthMode.KEYFILE and not has_kf:
            raise ValueError("Keyfile path or bytes is required for KEYFILE auth mode.")
        if self.auth_mode == AuthMode.PASSWORD_AND_KEYFILE and not (has_pwd and has_kf):
            raise ValueError("Both password and keyfile are required for PASSWORD_AND_KEYFILE.")
        if self.auth_mode == AuthMode.RECOVERY_KEY and not has_rec:
            raise ValueError("Recovery key is required for RECOVERY_KEY auth mode.")


@dataclass(slots=True)
class KeySlot:
    """Encrypted DEK entry inside the vault header."""

    slot_id: str
    slot_type: SlotType
    auth_mode: AuthMode
    kdf: KdfParams
    salt: bytes
    wrap_nonce: bytes
    wrapped_dek: bytes

    def to_dict(self) -> dict[str, Any]:
        return {
            "slot_id": self.slot_id,
            "slot_type": self.slot_type.value,
            "auth_mode": self.auth_mode.value,
            "kdf": self.kdf.to_dict(),
            "salt": base64.b64encode(self.salt).decode("ascii"),
            "wrap_nonce": base64.b64encode(self.wrap_nonce).decode("ascii"),
            "wrapped_dek": base64.b64encode(self.wrapped_dek).decode("ascii"),
        }

    @classmethod
    def from_dict(cls, raw: dict[str, Any]) -> KeySlot:
        try:
            salt = base64.b64decode(raw["salt"], validate=True)
            wrap_nonce = base64.b64decode(raw["wrap_nonce"], validate=True)
            wrapped_dek = base64.b64decode(raw["wrapped_dek"], validate=True)
            slot = cls(
                slot_id=str(raw["slot_id"]),
                slot_type=SlotType(raw["slot_type"]),
                auth_mode=AuthMode(raw["auth_mode"]),
                kdf=KdfParams.from_dict(raw["kdf"]),
                salt=salt,
                wrap_nonce=wrap_nonce,
                wrapped_dek=wrapped_dek,
            )
        except (KeyError, ValueError, TypeError) as exc:
            raise InvalidVaultFormatError("Malformed key slot in vault header.") from exc

        if (
            len(slot.salt) != SALT_SIZE
            or len(slot.wrap_nonce) != NONCE_SIZE
            or len(slot.wrapped_dek) < MIN_WRAPPED_DEK_SIZE
        ):
            raise InvalidVaultFormatError("Invalid cryptographic field lengths in key slot.")
        return slot


def generate_dek() -> bytearray:
    """Generate a random 256-bit Data Encryption Key."""
    return bytearray(secrets.token_bytes(DEK_SIZE))


def zero_bytes(buf: bytearray | None) -> None:
    """Best-effort overwrite of mutable key material in memory."""
    if buf is None:
        return
    # 逐字节覆写 0，在锁定或退出时主动擦除内存中的明文密钥
    for idx in range(len(buf)):
        buf[idx] = 0


def hash_keyfile(path_or_bytes: Path | bytes) -> bytes:
    """Compute SHA-256 digest of a keyfile without loading large files whole."""
    digest = hashlib.sha256()
    if isinstance(path_or_bytes, (bytes, bytearray, memoryview)):
        digest.update(path_or_bytes)
        return digest.digest()

    path = Path(path_or_bytes)
    if not path.is_file():
        raise FileNotFoundError(f"Keyfile does not exist: {path}")
    with path.open("rb") as fh:
        while chunk := fh.read(KEYFILE_CHUNK_SIZE):
            digest.update(chunk)
    return digest.digest()


def generate_keyfile(target_path: Path) -> bytes:
    """Create a pure binary 512-bit opaque .cbkey file with zero plaintext metadata."""
    # 直接生成 64 字节高熵随机二进制密钥文件，不保留任何明文注释头，防止文件身份特征泄露
    payload = secrets.token_bytes(64)
    target_path = Path(target_path)
    target_path.parent.mkdir(parents=True, exist_ok=True)
    target_path.write_bytes(payload)
    return payload


def generate_recovery_key() -> str:
    """Generate a 160-bit Base32 recovery key formatted as 8x4 hyphenated groups."""
    raw = secrets.token_bytes(20)
    b32 = base64.b32encode(raw).decode("ascii")  # 32 chars
    groups = [b32[i : i + 4] for i in range(0, len(b32), 4)]
    return "-".join(groups)


def normalize_recovery_key(key: str) -> str:
    """Remove whitespace and hyphens and normalize to uppercase."""
    return "".join(ch for ch in key.strip().upper() if ch not in {"-", " ", "\t", "\r", "\n"})


def is_valid_recovery_key(key: str) -> bool:
    """Validate that a recovery key has 32 RFC 4648 Base32 characters."""
    norm = normalize_recovery_key(key)
    return len(norm) == 32 and all(ch in BASE32_ALPHABET for ch in norm)


def _resolve_keyfile_hash(creds: Credentials) -> bytes:
    if creds.keyfile_hash is not None:
        return bytes(creds.keyfile_hash)
    if creds.keyfile_bytes is not None:
        return hash_keyfile(creds.keyfile_bytes)
    if creds.keyfile_path is not None:
        return hash_keyfile(creds.keyfile_path)
    raise ValueError("No keyfile source provided in credentials.")


def _build_secret_material(creds: Credentials) -> bytes:
    # 使用固定域分离前缀区分不同认证模式，避免不同凭据拼接产生哈希碰撞
    if creds.auth_mode == AuthMode.PASSWORD:
        assert creds.password is not None
        return b"pwd:" + creds.password.encode("utf-8")

    if creds.auth_mode == AuthMode.KEYFILE:
        return b"kf:" + _resolve_keyfile_hash(creds)

    if creds.auth_mode == AuthMode.PASSWORD_AND_KEYFILE:
        assert creds.password is not None
        pwd_bytes = creds.password.encode("utf-8")
        kf_hash = _resolve_keyfile_hash(creds)
        # 显式编码密码长度，消除“密码+密钥文件”拼接边界歧义
        return b"pwd+kf:" + struct.pack(">I", len(pwd_bytes)) + pwd_bytes + kf_hash

    if creds.auth_mode == AuthMode.RECOVERY_KEY:
        assert creds.recovery_key is not None
        norm = normalize_recovery_key(creds.recovery_key)
        if not is_valid_recovery_key(norm):
            raise AuthenticationError("Invalid recovery key format.")
        return b"rec:" + norm.encode("ascii")

    raise ValueError(f"Unsupported auth mode: {creds.auth_mode}")


def derive_kek(creds: Credentials, salt: bytes, kdf: KdfParams) -> bytes:
    """Derive a 256-bit Key Encryption Key using Argon2id."""
    # 通过抗 GPU 暴力破解的 Argon2id 慢哈希从用户凭据派生封装密钥 KEK
    secret = _build_secret_material(creds)
    return hash_secret_raw(
        secret=secret,
        salt=salt,
        time_cost=kdf.time_cost,
        memory_cost=kdf.memory_cost,
        parallelism=kdf.parallelism,
        hash_len=kdf.hash_len,
        type=Type.ID,
    )


def _slot_aad(vault_id: str, slot_id: str, slot_type: SlotType, auth_mode: AuthMode) -> bytes:
    return f"cbk-v2:slot:{vault_id}:{slot_id}:{slot_type.value}:{auth_mode.value}".encode("utf-8")


def wrap_dek(
    dek: bytes | bytearray,
    vault_id: str,
    creds: Credentials,
    slot_type: SlotType,
    kdf: KdfParams | None = None,
) -> KeySlot:
    """Wrap the DEK using a KEK derived from credentials."""
    # 信封加密核心：用凭据派生的 KEK 配合槽位上下文 AAD 加密保护同一份随机 DEK
    effective_kdf = kdf or KdfParams()
    slot_id = str(uuid.uuid4())
    salt = secrets.token_bytes(SALT_SIZE)
    wrap_nonce = secrets.token_bytes(NONCE_SIZE)
    kek = derive_kek(creds, salt, effective_kdf)
    aad = _slot_aad(vault_id, slot_id, slot_type, creds.auth_mode)
    wrapped = AESGCM(kek).encrypt(wrap_nonce, bytes(dek), aad)
    return KeySlot(
        slot_id=slot_id,
        slot_type=slot_type,
        auth_mode=creds.auth_mode,
        kdf=effective_kdf,
        salt=salt,
        wrap_nonce=wrap_nonce,
        wrapped_dek=wrapped,
    )


def unwrap_dek(slot: KeySlot, vault_id: str, creds: Credentials) -> bytearray:
    """Unwrap the DEK from a key slot, raising AuthenticationError on failure."""
    if creds.auth_mode != slot.auth_mode:
        raise AuthenticationError(
            f"Auth mode mismatch: expected {slot.auth_mode.value}, got {creds.auth_mode.value}."
        )
    kek = derive_kek(creds, slot.salt, slot.kdf)
    aad = _slot_aad(vault_id, slot.slot_id, slot.slot_type, slot.auth_mode)
    try:
        # GCM 认证标签校验失败即说明密码/密钥文件错误，无需明文存储口令哈希
        raw_dek = AESGCM(kek).decrypt(slot.wrap_nonce, slot.wrapped_dek, aad)
    except InvalidTag as exc:
        raise AuthenticationError("Incorrect credentials or recovery key.") from exc
    return bytearray(raw_dek)


def payload_aad(vault_id: str, compression: str) -> bytes:
    """Bind immutable container identity and compression algorithm into payload AAD."""
    return f"cbk-v2:payload:{vault_id}:{compression}".encode("utf-8")


def encrypt_payload(
    dek: bytes | bytearray,
    plaintext: bytes,
    vault_id: str,
    compression: str,
) -> tuple[bytes, bytes]:
    """Encrypt compressed vault payload with AES-256-GCM."""
    # 每次写入均生成全新 96-bit 随机 Nonce，并将 vault_id 与压缩方式写入 AAD 防替换
    nonce = secrets.token_bytes(NONCE_SIZE)
    aad = payload_aad(vault_id, compression)
    ciphertext = AESGCM(bytes(dek)).encrypt(nonce, plaintext, aad)
    return nonce, ciphertext


def decrypt_payload(
    dek: bytes | bytearray,
    nonce: bytes,
    ciphertext: bytes,
    vault_id: str,
    compression: str,
) -> bytes:
    """Decrypt and authenticate vault payload with AES-256-GCM."""
    aad = payload_aad(vault_id, compression)
    try:
        return AESGCM(bytes(dek)).decrypt(nonce, ciphertext, aad)
    except InvalidTag as exc:
        raise VaultCorruptedError("Vault payload authentication failed (file tampered or corrupted).") from exc


def _header_mac_subkey(dek: bytes | bytearray) -> bytes:
    return hashlib.sha256(b"cbk-v2:header-mac:" + bytes(dek)).digest()


def compute_header_mac(dek: bytes | bytearray, header_without_mac: dict[str, Any]) -> str:
    """Compute HMAC-SHA256 over canonicalized header JSON using a DEK-derived subkey."""
    # 使用由 DEK 派生的独立子密钥对规范化后的文件头做 HMAC，防止明文头字段被篡改
    clean_header = {k: v for k, v in header_without_mac.items() if k != "header_mac"}
    canonical = json.dumps(clean_header, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode(
        "utf-8"
    )
    mac = hmac.new(_header_mac_subkey(dek), canonical, hashlib.sha256).digest()
    return base64.b64encode(mac).decode("ascii")


def verify_header_mac(dek: bytes | bytearray, header_dict: dict[str, Any]) -> bool:
    """Verify the header MAC in constant time."""
    stored_mac = header_dict.get("header_mac")
    if not isinstance(stored_mac, str) or not stored_mac:
        return False
    expected_mac = compute_header_mac(dek, header_dict)
    # 常量时间比对，避免时序侧信道泄露
    return hmac.compare_digest(stored_mac, expected_mac)
