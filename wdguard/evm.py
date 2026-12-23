"""Strict decoder for unsigned EVM transactions.

It recognises two things only: a native transfer and an ERC-20 transfer(). Everything else is refused, including
EIP-7702 account delegation, contract calls, approvals and contract creation. A transaction that cannot be explained
in full is never signed.
"""
from dataclasses import dataclass

TRANSFER = bytes.fromhex("a9059cbb")


class Undecodable(ValueError):
    pass


@dataclass(frozen=True)
class Transfer:
    chain_id: int
    nonce: int
    contract: str | None  # None for the native coin
    to: str
    amount: int
    max_fee: int  # the most the network fee can cost, in wei

    @property
    def meaning(self) -> tuple:
        """Everything except the fee: a fee bump keeps the meaning."""
        return self.chain_id, self.nonce, self.contract, self.to, self.amount


def _item(b: bytes, i: int):
    """Decode one RLP item at i, return (value, next index). Non-canonical encodings are refused."""
    if i >= len(b):
        raise Undecodable("truncated")
    p = b[i]
    if p < 0x80:
        return b[i:i + 1], i + 1
    is_list = p >= 0xC0
    base = 0xC0 if is_list else 0x80
    n, start = p - base, i + 1
    if n > 55:
        width = n - 55
        raw = b[start:start + width]
        if len(raw) != width or raw[0] == 0 or int.from_bytes(raw, "big") < 56:
            raise Undecodable("non-canonical length")
        n, start = int.from_bytes(raw, "big"), start + width
    end = start + n
    if end > len(b):
        raise Undecodable("truncated")
    if not is_list:
        if n == 1 and b[start] < 0x80:
            raise Undecodable("non-canonical byte")
        return b[start:end], end
    out, j = [], start
    while j < end:
        v, j = _item(b, j)
        out.append(v)
    if j != end:
        raise Undecodable("list length mismatch")
    return out, end


def _int(v, bits: int = 256) -> int:
    if not isinstance(v, bytes) or v[:1] == b"\0" or len(v) * 8 > bits:
        raise Undecodable("bad integer")
    return int.from_bytes(v, "big")


def decode(raw: bytes) -> Transfer:
    try:
        return _decode(raw)
    except RecursionError:
        raise Undecodable("nested too deeply") from None


def _decode(raw: bytes) -> Transfer:
    if not raw:
        raise Undecodable("empty transaction")
    if raw[0] == 4:
        raise Undecodable("EIP-7702 delegation hands control of the wallet to other code")
    if raw[0] == 2:
        fields, end = _item(raw, 1)
        if end != len(raw) or not isinstance(fields, list) or len(fields) != 9:
            raise Undecodable("not an unsigned EIP-1559 transaction")
        chain, nonce, tip, fee, gas, to, value, data, access = fields
        if access != []:
            raise Undecodable("access lists are not needed for a transfer")
        if _int(tip) > _int(fee):
            raise Undecodable("tip above the fee cap")
    elif raw[0] >= 0xC0:
        fields, end = _item(raw, 0)
        if end != len(raw) or len(fields) != 9:
            raise Undecodable("not an unsigned EIP-155 transaction")
        nonce, fee, gas, to, value, data, chain, r, s = fields
        if r != b"" or s != b"":
            raise Undecodable("already signed")
    else:
        raise Undecodable(f"transaction type {raw[0]} is not allowed")
    if not isinstance(to, bytes) or len(to) != 20:
        raise Undecodable("contract creation is not allowed")
    if not isinstance(data, bytes):
        raise Undecodable("bad data field")
    chain_id, amount, max_fee = _int(chain, 64), _int(value), _int(fee) * _int(gas, 64)
    if chain_id == 0:
        raise Undecodable("chain id is required")
    if data == b"":
        return Transfer(chain_id, _int(nonce, 64), None, "0x" + to.hex(), amount, max_fee)
    if data[:4] != TRANSFER or len(data) != 68 or data[4:16] != bytes(12):
        raise Undecodable(f"only transfer() is allowed, got selector 0x{data[:4].hex()}")
    if amount:
        raise Undecodable("a token transfer must not carry native value")
    return Transfer(chain_id, _int(nonce, 64), "0x" + to.hex(), "0x" + data[16:36].hex(),
                    int.from_bytes(data[36:], "big"), max_fee)


# Encoding is only needed to build test and demo transactions.
def _rlp(v) -> bytes:
    if isinstance(v, int):
        v = v.to_bytes((v.bit_length() + 7) // 8, "big")
    base, body = (0xC0, b"".join(map(_rlp, v))) if isinstance(v, list) else (0x80, v)
    if base == 0x80 and len(body) == 1 and body[0] < 0x80:
        return body
    if len(body) < 56:
        return bytes([base + len(body)]) + body
    size = len(body).to_bytes((len(body).bit_length() + 7) // 8, "big")
    return bytes([base + 55 + len(size)]) + size + body


def encode_transfer(chain_id: int, nonce: int, contract: str | None, to: str, amount: int,
                    fee: int = 2_000_000_000, tip: int = 1_000_000_000, gas: int = 65_000) -> bytes:
    target = bytes.fromhex(to[2:])
    if contract:
        data = TRANSFER + bytes(12) + target + amount.to_bytes(32, "big")
        target, amount = bytes.fromhex(contract[2:]), 0
    else:
        data = b""
    return b"\x02" + _rlp([chain_id, nonce, tip, fee, gas, target, amount, data, []])
