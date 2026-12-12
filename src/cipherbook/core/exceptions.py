"""Core exception hierarchy for CipherBook."""


class CipherBookError(Exception):
    """Base exception for all CipherBook domain errors."""


class InvalidVaultFormatError(CipherBookError):
    """Raised when a file is not a valid CipherBook container."""


class AuthenticationError(CipherBookError):
    """Raised when credentials or recovery key fail verification."""


class VaultCorruptedError(CipherBookError):
    """Raised when payload or header authentication fails."""


class SlotNotFoundError(CipherBookError):
    """Raised when the requested key slot does not exist in the vault."""


class NodeNotFoundError(CipherBookError):
    """Raised when a tree node ID cannot be found in the vault."""


class InvalidTreeOperationError(CipherBookError):
    """Raised when a tree mutation would break invariants (e.g., cycles or removing root)."""
