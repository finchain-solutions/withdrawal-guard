"""Ed25519 keys and domain-separated, canonical statements."""
import hashlib
import json

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

DOMAIN = "wdguard/v1"


def canonical(data) -> str:
    return json.dumps(data, sort_keys=True, separators=(",", ":"), ensure_ascii=True, allow_nan=False)


def digest(data) -> str:
    return hashlib.sha256(canonical(data).encode()).hexdigest()


def statement(kind: str, data: dict) -> bytes:
    """What gets signed. The kind is part of the bytes: an approval can never be replayed as an unfreeze."""
    return f"{DOMAIN}\n{kind}\n{canonical(data)}".encode()


class Key:
    def __init__(self, secret_hex: str | None = None):
        self._key = Ed25519PrivateKey.from_private_bytes(bytes.fromhex(secret_hex)) if secret_hex \
            else Ed25519PrivateKey.generate()

    @property
    def secret(self) -> str:
        return self._key.private_bytes_raw().hex()

    @property
    def public(self) -> str:
        return self._key.public_key().public_bytes_raw().hex()

    def sign(self, message: bytes) -> str:
        return self._key.sign(message).hex()


def sign_statement(key: Key, kind: str, data: dict) -> str:
    return key.sign(statement(kind, data))


def verify_statement(public_hex: str, kind: str, data: dict, signature_hex: str) -> bool:
    try:
        Ed25519PublicKey.from_public_bytes(bytes.fromhex(public_hex)).verify(
            bytes.fromhex(signature_hex), statement(kind, data))
        return True
    except (InvalidSignature, ValueError, TypeError):
        return False


def count_valid(approvers: dict, kind: str, data: dict, approvals: list) -> set:
    """Names of distinct known approvers whose signature over this exact statement is valid."""
    return {a["approver"] for a in approvals
            if isinstance(a, dict) and isinstance(a.get("approver"), str) and a["approver"] in approvers
            and verify_statement(approvers[a["approver"]], kind, data, a.get("signature"))}
