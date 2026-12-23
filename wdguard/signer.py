"""The last check, on the signer's side. Run it where the wallet key lives, on a different host from the guard.

The gate pins the guard's key AND the approvers' keys, decodes the transaction itself and keeps its own spending cap.
If the guard is taken over, the thief still cannot forge the people's signatures and cannot pass the caps.
"""
import hashlib
import sqlite3
import threading
import time

from . import evm
from .crypto import count_valid, verify_statement


class Refused(Exception):
    pass


class SignerGate:
    """limits = {asset: {"chain_id", "contract", "auto_max", "auto_daily_max",
    "approvals", "daily_max", "max_fee"}}, amounts in base units, max_fee in wei.

    A transfer above auto_max, or one that would bring transfers without human approval above auto_daily_max in
    24 hours, needs at least `approvals` human signatures. daily_max is a hard 24-hour cap for everything.
    frozen: optional callable that asks the guard whether signing is frozen. If it fails, nothing is signed.
    """

    def __init__(self, deployment: str, wallet: str, guard_key: str, approvers: dict, limits: dict,
                 path: str = ":memory:", clock=time.time, frozen=None):
        if len(set(approvers.values())) != len(approvers):
            raise ValueError("approver keys must be different")
        for a in limits.values():
            if set(a) != {"chain_id", "contract", "auto_max", "auto_daily_max", "approvals", "daily_max", "max_fee"} \
                    or not 1 <= a["approvals"] <= len(approvers):
                raise ValueError("bad signer limits")
        self.deployment, self.wallet, self.guard_key = deployment, wallet, guard_key
        self.approvers, self.limits, self.now, self.frozen = approvers, limits, clock, frozen
        self._lock = threading.Lock()
        self.db = sqlite3.connect(path, check_same_thread=False, isolation_level=None)
        self.db.execute("""CREATE TABLE IF NOT EXISTS signed (chain_id INTEGER, nonce INTEGER, withdrawal TEXT,
            asset TEXT, units TEXT, meaning TEXT, human INTEGER, at REAL, PRIMARY KEY (chain_id, nonce))""")
        self.db.execute("CREATE UNIQUE INDEX IF NOT EXISTS one_nonce_per_withdrawal ON signed (withdrawal)")

    def check(self, envelope: dict, unsigned_tx: bytes) -> evm.Transfer:
        """Return the decoded transfer if it may be signed, otherwise raise Refused. Sign only what this accepts."""
        try:
            return self._check(envelope["permit"], envelope["signature"], unsigned_tx)
        except evm.Undecodable as exc:
            raise Refused(f"cannot explain the transaction: {exc}") from None
        except (KeyError, TypeError, ValueError, AttributeError) as exc:
            raise Refused(f"malformed permit: {type(exc).__name__}") from None

    def _check(self, p, signature, raw):
        now = self.now()
        if not verify_statement(self.guard_key, "permit", p, signature):
            raise Refused("the permit is not signed by the guard")
        w = p["withdrawal"]
        if w["deployment"] != self.deployment or p["wallet"] != self.wallet:
            raise Refused("the permit is for another deployment or wallet")
        if not p["issued_at"] - 60 <= now < p["expires_at"] or p["expires_at"] - p["issued_at"] > 3600:
            raise Refused("the permit has expired or is not valid yet")
        if hashlib.sha256(raw).hexdigest() != p["tx_sha256"]:
            raise Refused("the permit is for another transaction")
        tx = evm.decode(raw)
        limit = self.limits.get(w["asset"])
        if limit is None:
            raise Refused("this signer does not handle the asset")
        if (tx.chain_id, tx.contract, tx.to, tx.amount) != (limit["chain_id"], limit["contract"], w["to"], int(w["units"])):
            raise Refused("the transaction does not do what was approved")
        if tx.max_fee > limit["max_fee"]:
            raise Refused("the network fee is above the signer's cap")
        people = count_valid(self.approvers, "withdrawal", w, p["approvals"])
        human = len(people) >= limit["approvals"]
        if tx.amount > limit["auto_max"] and not human:
            raise Refused(f"{len(people)} of {limit['approvals']} human approvals")
        if self.frozen is not None:
            try:
                stop = self.frozen()
            except Exception:
                stop = True
            if stop:
                raise Refused("frozen, or the guard cannot be reached")
        with self._lock:
            self.db.execute("BEGIN IMMEDIATE")
            try:
                self._spend(w, tx, limit, human, now)
            except BaseException:
                self.db.execute("ROLLBACK")
                raise
            self.db.execute("COMMIT")
        return tx

    def _spend(self, w, tx, limit, human, now):
        meaning = repr(tx.meaning)
        rows = self.db.execute("SELECT withdrawal, meaning FROM signed WHERE withdrawal=? OR (chain_id=? AND nonce=?)",
                               (w["id"], tx.chain_id, tx.nonce)).fetchall()
        if rows:
            if rows != [(w["id"], meaning)]:
                raise Refused("already signed with another nonce or for another withdrawal")
            return  # the same transfer with a new fee: at most one of the two can be mined
        day = self.db.execute("SELECT units, human FROM signed WHERE asset=? AND at>?",
                              (w["asset"], now - 86400)).fetchall()
        if sum(int(u) for u, _ in day) + tx.amount > limit["daily_max"]:
            raise Refused("above the signer's own 24-hour cap")
        if not human and sum(int(u) for u, h in day if not h) + tx.amount > limit["auto_daily_max"]:
            raise Refused("above the signer's 24-hour cap for transfers without human approval")
        self.db.execute("INSERT INTO signed VALUES (?,?,?,?,?,?,?,?)",
                        (tx.chain_id, tx.nonce, w["id"], w["asset"], str(tx.amount), meaning, int(human), now))
