"""The guard decides which withdrawals may be signed. It never holds a wallet key.

Life of a withdrawal:   pending -> permitted -> sent      (or cancelled)
A permit is issued only for the exact transaction bytes, after every rule is checked again at that moment.
"""
import hashlib
import json
import logging
import secrets
import time
from contextlib import contextmanager
from decimal import Decimal

from . import evm
from .crypto import Key, canonical, count_valid, digest, sign_statement, verify_statement
from .policy import NAME, Policy, PolicyError, address
from .store import Store

log = logging.getLogger(__name__)
# One credential has one scope. Nothing can both add an address and withdraw to it.
SCOPES = ("withdraw", "address", "confirm", "approve", "watch", "admin")
DAY, HOUR = 86400, 3600


class Denied(Exception):
    def __init__(self, message: str, status: int = 409, blockers: list | None = None, strike: tuple | None = None):
        super().__init__(message)
        self.status, self.blockers, self.strike = status, blockers or [], strike


def withdrawal_claim(deployment: str, w: dict) -> dict:
    """What people approve and the signer checks. Any change to it voids every approval."""
    return {"deployment": deployment, "id": w["id"], "customer": w["customer"], "asset": w["asset"],
            "to": w["address"], "units": str(w["units"]), "created_at": int(w["created_at"])}


class Guard:
    def __init__(self, store: Store, key: Key, policy: Policy | None = None, clock=time.time, on_alert=None):
        self.store, self.key, self.now = store, key, clock
        self.on_alert = on_alert or (lambda a: log.warning("ALERT %s", canonical(a)))
        with store.transaction():
            row = store.one("SELECT doc FROM policies WHERE status='active'")
            if row is None:
                if policy is None:
                    raise PolicyError("no active policy: initialise the guard with one")
                store.run("INSERT INTO policies (hash, doc, status, proposed_at, active_from) VALUES (?,?,'active',?,?)",
                          (policy.hash, canonical(policy.doc), self.now(), self.now()))
                self._audit("policy.initialised", "setup", {"hash": policy.hash})
            elif policy is not None and policy.hash != digest(json.loads(row["doc"])):
                # Editing the file on the server must not quietly loosen the limits.
                raise PolicyError("the policy file differs from the active policy: use propose_policy()")

    # -- helpers ------------------------------------------------------------------------------------------------
    @property
    def policy(self) -> Policy:
        return Policy(json.loads(self.store.one("SELECT doc FROM policies WHERE status='active'")["doc"]))

    def _audit(self, kind, actor, data, ref=None):
        self.store.audit(kind, actor, data, self.now(), ref)

    def _alert(self, kind, data):
        try:
            self.on_alert({"alert": kind, "at": self.now(), **data})
        except Exception:  # a broken pager must not undo a freeze
            log.exception("alert delivery failed")

    # -- credentials --------------------------------------------------------------------------------------------
    def add_credential(self, name: str, scope: str, owner: str, ttl_days: int = 90) -> str:
        """Local administration only (CLI on the guard host), never exposed over HTTP."""
        if scope not in SCOPES:
            raise PolicyError(f"scope must be one of {', '.join(SCOPES)}")
        if not NAME.fullmatch(name) or not NAME.fullmatch(owner) or not 1 <= ttl_days <= 365:
            raise PolicyError("bad credential name, owner or lifetime")
        token = secrets.token_urlsafe(32)
        with self._tx():
            if self.store.one("SELECT 1 FROM credentials WHERE id=?", (name,)):
                raise PolicyError("this credential name was already used")
            self.store.run("INSERT INTO credentials VALUES (?,?,?,?,?,'active')", (
                name, hashlib.sha256(token.encode()).hexdigest(), scope, owner, self.now() + ttl_days * DAY))
            self._audit("credential.added", "setup", {"scope": scope, "owner": owner}, name)
        return token

    def _auth(self, token, *scopes) -> dict:
        h = hashlib.sha256(token.encode() if isinstance(token, str) else b"").hexdigest()
        cred = self.store.one("SELECT * FROM credentials WHERE token_hash=?", (h,))
        if cred is None or cred["status"] != "active" or cred["expires_at"] <= self.now():
            raise Denied("invalid, suspended or expired credential", 401)
        if cred["scope"] not in scopes:
            with self._tx():
                self._deny(cred, f"scope {cred['scope']} used for a {scopes[0]} action", 403)
        return cred

    def suspend_credential(self, token: str, name: str, reason: str) -> None:
        cred = self._auth(token, "watch")
        with self._tx():
            if self.store.run("UPDATE credentials SET status='suspended' WHERE id=?", (name,)).rowcount != 1:
                raise Denied("no such credential", 404)
            self._audit("credential.suspended", cred["id"], {"reason": reason}, name)

    # -- denials, freezes and the circuit breaker ----------------------------------------------------------------
    @contextmanager
    def _tx(self):
        """A transaction that remembers refusals. The refusal rolls the work back, then is recorded on its own."""
        try:
            with self.store.transaction():
                yield
        except Denied as exc:
            if exc.strike:
                cred, subject, tripwire = exc.strike
                exc.strike = None
                self._record_strike(cred, subject, str(exc), tripwire)
            raise

    def _deny(self, cred, reason, status=409, customer=None, tripwire=False):
        """Refuse and count it. Refusals a customer can cause count against that customer only, so nobody can
        freeze the platform by asking for too much. All others count against the credential."""
        raise Denied(reason, status, strike=(cred, f"customer:{customer}" if customer else f"credential:{cred['id']}",
                                             tripwire))

    def _record_strike(self, cred, subject, reason, tripwire):
        with self.store.transaction():
            p, now = self.policy, self.now()
            self.store.run("INSERT INTO denials VALUES (?,?,?)", (now, subject, reason))
            self._audit("denied", cred["id"], {"subject": subject, "reason": reason})
            n = self.store.one("SELECT COUNT(*) n FROM denials WHERE subject=? AND at>?",
                               (subject, now - p.breaker_window))["n"]
            if not tripwire and n < p.breaker_denials:
                return
            why = reason if tripwire else f"{n} refusals in {p.breaker_window} s, last: {reason}"
            if subject.startswith("customer:"):
                self._freeze(subject, why, "guard")
            else:
                self.store.run("UPDATE credentials SET status='suspended' WHERE id=?", (cred["id"],))
                self._audit("credential.suspended", "guard", {"reason": why}, cred["id"])
                self._freeze("global", why, "guard")

    def _freeze(self, scope, reason, actor) -> str:
        with self.store.transaction():
            open_ = self.store.one("SELECT id FROM freezes WHERE scope=? AND lifted_at IS NULL", (scope,))
            if open_:
                self._audit("freeze.repeated", actor, {"reason": reason}, open_["id"])
                return open_["id"]
            fid = "frz_" + secrets.token_hex(8)
            self.store.run("INSERT INTO freezes VALUES (?,?,?,?,?,NULL)", (fid, scope, reason, actor, self.now()))
            self._audit("freeze.on", actor, {"scope": scope, "reason": reason}, fid)
        self._alert("freeze", {"id": fid, "scope": scope, "reason": reason, "actor": actor})
        return fid

    def freeze(self, token: str, scope: str, reason: str) -> str:
        """One person is enough to stop. Scope: global, asset:X, wallet:X or customer:X."""
        cred = self._auth(token, "watch", "admin", "approve")
        kind, _, name = scope.partition(":") if isinstance(scope, str) else ("", "", "")
        if scope != "global" and (kind not in ("asset", "wallet", "customer") or not NAME.fullmatch(name)):
            raise Denied("scope must be global, asset:X, wallet:X or customer:X", 400)
        return self._freeze(scope, str(reason), cred["id"])

    def unfreeze(self, token: str, freeze_id: str, evidence: str, approvals: list) -> None:
        """Starting again needs a quorum that signed the containment evidence."""
        cred = self._auth(token, "admin")
        with self._tx():
            p = self.policy
            f = self.store.one("SELECT * FROM freezes WHERE id=? AND lifted_at IS NULL", (freeze_id,))
            if f is None:
                raise Denied("no such open freeze", 404)
            if not isinstance(evidence, str) or len(evidence.strip()) < 20:
                raise Denied("describe how the incident was contained (20 characters or more)", 400)
            who = count_valid(p.approvers, "unfreeze", self.unfreeze_claim(f, evidence), approvals)
            if len(who) < p.unfreeze_quorum:
                raise Denied(f"{len(who)} of {p.unfreeze_quorum} valid approvals", 403)
            self.store.run("UPDATE freezes SET lifted_at=? WHERE id=?", (self.now(), freeze_id))
            self._audit("freeze.off", cred["id"], {"evidence": evidence, "approvers": sorted(who)}, freeze_id)

    def unfreeze_claim(self, f: dict, evidence: str) -> dict:
        return {"deployment": self.policy.deployment, "freeze": f["id"], "scope": f["scope"], "evidence": evidence}

    def freezes(self) -> list:
        return self.store.rows("SELECT * FROM freezes WHERE lifted_at IS NULL ORDER BY at")

    def _frozen(self, *scopes) -> list:
        return [f"frozen: {f['scope']} ({f['reason']})" for f in self.freezes() if f["scope"] in ("global", *scopes)]

    # -- policy changes ------------------------------------------------------------------------------------------
    def policy_claim(self, new: Policy) -> dict:
        # The current hash is included, so old signatures cannot bring back an earlier policy.
        return {"deployment": self.policy.deployment, "from": self.policy.hash, "to": new.hash}

    def propose_policy(self, token: str, doc: dict, approvals: list) -> dict:
        cred = self._auth(token, "admin")
        new = Policy(doc)
        with self._tx():
            p = self.policy
            if new.deployment != p.deployment:
                raise Denied("the deployment name cannot change", 400)
            who = count_valid(p.approvers, "policy", self.policy_claim(new), approvals)
            if len(who) < p.change_quorum:
                self._deny(cred, f"policy change has {len(who)} of {p.change_quorum} valid approvals", 403)
            start = self.now() + p.change_delay
            self.store.run("UPDATE policies SET status='cancelled' WHERE status='waiting'")
            self.store.run("INSERT INTO policies (hash, doc, status, proposed_at, active_from) VALUES (?,?,'waiting',?,?)",
                           (new.hash, canonical(doc), self.now(), start))
            self._audit("policy.proposed", cred["id"], {"hash": new.hash, "approvers": sorted(who), "from": start})
        self._alert("policy_change", {"hash": new.hash, "active_from": start})
        return {"hash": new.hash, "active_from": start}

    def cancel_policy(self, token: str) -> None:
        cred = self._auth(token, "admin", "watch", "approve")
        with self._tx():
            if not self.store.run("UPDATE policies SET status='cancelled' WHERE status='waiting'").rowcount:
                raise Denied("no policy change is waiting", 404)
            self._audit("policy.cancelled", cred["id"], {})

    def activate_policy(self, token: str) -> str:
        cred = self._auth(token, "admin")
        with self._tx():
            row = self.store.one("SELECT * FROM policies WHERE status='waiting'")
            if row is None:
                raise Denied("no policy change is waiting", 404)
            if row["active_from"] > self.now():
                raise Denied("the delay has not passed yet", 409)
            if self._frozen():
                raise Denied("policy cannot change during a global freeze", 409)
            self.store.run("UPDATE policies SET status='old' WHERE status='active'")
            self.store.run("UPDATE policies SET status='active' WHERE id=?", (row["id"],))
            self._audit("policy.activated", cred["id"], {"hash": row["hash"]})
            return row["hash"]

    # -- address book --------------------------------------------------------------------------------------------
    def add_address(self, token: str, customer: str, addr: str) -> dict:
        cred = self._auth(token, "address")
        customer, addr = self._name(customer), address(addr)
        with self._tx():
            p = self.policy
            row = self.store.one("SELECT * FROM addresses WHERE customer=? AND address=?", (customer, addr))
            if row and row["status"] == "active":
                return {"address": addr, "usable_from": row["usable_from"]}
            for other in self.store.rows("SELECT address FROM addresses WHERE customer=? AND address<>?",
                                         (customer, addr)):
                a = other["address"]
                if a[2:6] == addr[2:6] and a[-4:] == addr[-4:]:
                    self._deny(cred, f"{addr} imitates the known address {a} (address poisoning)",
                               customer=customer)
            start = self.now() + p.address_hold
            self.store.run("INSERT OR REPLACE INTO addresses VALUES (?,?,?,'active')", (customer, addr, start))
            self._audit("address.added", cred["id"], {"customer": customer, "address": addr, "usable_from": start})
        return {"address": addr, "usable_from": start}

    def remove_address(self, token: str, customer: str, addr: str) -> None:
        cred = self._auth(token, "address")
        with self._tx():
            if not self.store.run("UPDATE addresses SET status='removed' WHERE customer=? AND address=?",
                                  (self._name(customer), address(addr))).rowcount:
                raise Denied("no such address", 404)
            self._audit("address.removed", cred["id"], {"customer": customer, "address": addr.lower()})

    @staticmethod
    def _name(v) -> str:
        if not isinstance(v, str) or not NAME.fullmatch(v):
            raise Denied("ids use letters, digits, dot, dash and underscore (64 at most)", 400)
        return v

    # -- withdrawals ---------------------------------------------------------------------------------------------
    def create(self, token: str, id: str, customer: str, asset: str, to: str, amount: str) -> dict:
        cred = self._auth(token, "withdraw")
        id, customer, to = self._name(id), self._name(customer), address(to)
        with self._tx():
            p, now = self.policy, self.now()
            units = p.units(asset, amount)
            same = self.store.one("SELECT * FROM withdrawals WHERE id=?", (id,))
            if same:
                if (same["customer"], same["asset"], same["address"], same["units"]) != (customer, asset, to, str(units)):
                    self._deny(cred, "this id was already used for a different withdrawal")
                return self.view(id)
            frozen = self._frozen(f"asset:{asset}", f"customer:{customer}")
            if frozen:
                raise Denied("withdrawals are frozen", 423, frozen)
            known = self.store.one("SELECT * FROM addresses WHERE customer=? AND address=? AND status='active'",
                                   (customer, to))
            if known is None:
                self._deny(cred, "the address is not in the customer's address book", customer=customer)
            usd = p.usd(asset, units)
            if usd > p.limits["per_withdrawal_usd"]:
                self._deny(cred, "above the limit for one withdrawal", customer=customer)
            by_customer = self._sum("customer=? AND created_at>? AND status<>'cancelled'", (customer, now - DAY))
            if by_customer + usd > p.limits["customer_24h_usd"]:
                self._deny(cred, "above the customer's 24-hour limit", customer=customer)
            # Splitting one theft into small pieces, or over many accounts, must not avoid the checks for large ones.
            by_address = self._sum("address=? AND created_at>? AND status<>'cancelled'", (to, now - DAY))
            tier = max(by_customer, by_address) + usd
            self.store.run("""INSERT INTO withdrawals (id, customer, asset, address, units, usd, tier_usd, created_at,
                              created_by, status) VALUES (?,?,?,?,?,?,?,?,?,'pending')""",
                           (id, customer, asset, to, str(units), str(usd), str(tier), now, cred["id"]))
            self._audit("withdrawal.created", cred["id"], {"customer": customer, "asset": asset, "to": to,
                                                           "units": str(units), "tier_usd": str(tier)}, id)
            return self.view(id)

    def _sum(self, where, params) -> Decimal:
        return sum((Decimal(r["usd"]) for r in self.store.rows(f"SELECT usd FROM withdrawals WHERE {where}", params)),
                   Decimal(0))

    def _get(self, id) -> dict:
        w = self.store.one("SELECT * FROM withdrawals WHERE id=?", (id,)) if isinstance(id, str) else None
        if w is None:
            raise Denied("no such withdrawal", 404)
        return w

    def claim(self, id: str) -> dict:
        return withdrawal_claim(self.policy.deployment, self._get(id))

    def _approvals(self, w, p) -> list:
        """Stored approvals that are still valid under the current list of approvers."""
        rows = self.store.rows("SELECT approver, signature FROM approvals WHERE withdrawal_id=? ORDER BY approver",
                               (w["id"],))
        good = count_valid(p.approvers, "withdrawal", withdrawal_claim(p.deployment, w), rows)
        return [r for r in rows if r["approver"] in good]

    def _blockers(self, w, p, now, wallet=None) -> list:
        """Everything that stops this withdrawal right now. Recomputed on every call, never cached."""
        out = self._frozen(f"asset:{w['asset']}", f"customer:{w['customer']}", *([f"wallet:{wallet}"] if wallet else []))
        a = self.store.one("SELECT * FROM addresses WHERE customer=? AND address=? AND status='active'",
                           (w["customer"], w["address"]))
        if a is None:
            out.append("the address was removed")
        elif a["usable_from"] > now:
            out.append(f"new address: usable in {int(a['usable_from'] - now)} s")
        if w["asset"] not in p.assets:
            return out + ["the policy no longer lists this asset"]
        usd = p.usd(w["asset"], int(w["units"]))  # at today's policy price
        if usd > p.limits["per_withdrawal_usd"]:
            out.append("above the current limit for one withdrawal")
        tier = max(Decimal(w["tier_usd"]), usd)
        if tier >= p.large_from:
            left = w["created_at"] + p.cooling_off - now
            if left > 0:
                out.append(f"cooling off: {int(left)} s left")
            if p.reconfirm and not w["confirmed_by"]:
                out.append("the customer must confirm again")
        need, have = p.approvals_for(tier), len(self._approvals(w, p))
        if have < need:
            out.append(f"approvals: {have} of {need}")
        return out

    def view(self, id: str) -> dict:
        w, p = self._get(id), self.policy
        out = {k: w[k] for k in ("id", "customer", "asset", "address", "units", "usd", "tier_usd", "status", "tx_hash")}
        out["blockers"] = self._blockers(w, p, self.now()) if w["status"] == "pending" else []
        out["claim"] = withdrawal_claim(p.deployment, w)
        return out

    def get(self, token: str, id: str) -> dict:
        self._auth(token, *SCOPES)
        return self.view(id)

    def confirm(self, token: str, id: str) -> dict:
        """The customer confirms a large withdrawal again, through a separate channel with its own credential."""
        cred = self._auth(token, "confirm")
        with self._tx():
            w, p = self._get(id), self.policy
            if w["status"] != "pending":
                raise Denied(f"the withdrawal is {w['status']}")
            if Decimal(w["tier_usd"]) >= p.large_from and w["created_at"] + p.cooling_off > self.now():
                raise Denied("confirm after the cooling-off period, not before")
            self.store.run("UPDATE withdrawals SET confirmed_by=? WHERE id=?", (cred["id"], id))
            self._audit("withdrawal.confirmed", cred["id"], {}, id)
            return self.view(id)

    def approve(self, token: str, id: str, approver: str, signature: str) -> dict:
        cred = self._auth(token, "approve")
        with self._tx():
            w, p = self._get(id), self.policy
            if w["status"] not in ("pending", "permitted"):  # the signer may ask for more people than the guard
                raise Denied(f"the withdrawal is {w['status']}")
            creator = self.store.one("SELECT owner FROM credentials WHERE id=?", (w["created_by"],))["owner"]
            if approver == creator:
                self._deny(cred, "the owner of the creating credential cannot approve", 403)
            if not isinstance(approver, str) or approver not in p.approvers or not verify_statement(
                    p.approvers[approver], "withdrawal", withdrawal_claim(p.deployment, w), signature):
                self._deny(cred, "unknown approver or bad signature", 403)
            self.store.run("INSERT OR IGNORE INTO approvals VALUES (?,?,?,?)", (id, approver, signature, self.now()))
            self._audit("withdrawal.approved", cred["id"], {"approver": approver}, id)
            return self.view(id)

    def cancel(self, token: str, id: str, reason: str) -> dict:
        cred = self._auth(token, "withdraw", "confirm", "approve", "watch")
        with self._tx():
            if self._get(id)["status"] != "pending":
                raise Denied("only a pending withdrawal can be cancelled: a permit may already have been used")
            self.store.run("UPDATE withdrawals SET status='cancelled' WHERE id=?", (id,))
            self._audit("withdrawal.cancelled", cred["id"], {"reason": str(reason)}, id)
            return self.view(id)

    # -- the permit ----------------------------------------------------------------------------------------------
    def permit(self, token: str, id: str, wallet: str, unsigned_tx: str) -> dict:
        """Check everything again and permit exactly these transaction bytes, once, for a few minutes."""
        cred = self._auth(token, "withdraw")
        try:
            raw = bytes.fromhex(unsigned_tx.removeprefix("0x"))
        except (ValueError, AttributeError):
            raise Denied("unsigned_tx must be hex", 400) from None
        with self._tx():
            w, p, now = self._get(id), self.policy, self.now()
            if w["status"] not in ("pending", "permitted"):
                raise Denied(f"the withdrawal is {w['status']}")
            asset = p.asset(w["asset"])
            if not isinstance(wallet, str) or asset["chain_id"] not in p.wallets.get(wallet, ()):
                self._deny(cred, "this wallet may not send on that chain", 403)
            want = (asset["chain_id"], asset["contract"], w["address"], int(w["units"]))
            # An honest backend never fails these two checks: someone is trying to have something else signed.
            try:
                tx = evm.decode(raw)
            except evm.Undecodable as exc:
                self._deny(cred, f"the transaction cannot be explained: {exc} ({id})", 403, tripwire=True)
            if (tx.chain_id, tx.contract, tx.to, tx.amount) != want:
                self._deny(cred, f"the transaction does not match the withdrawal {id}", 403, tripwire=True)
            return self._issue(cred, w, p, now, wallet, tx, raw)

    def _issue(self, cred, w, p, now, wallet, tx, raw):
        if tx.max_fee > p.max_fee[tx.chain_id]:
            self._deny(cred, "the network fee is above the cap")
        blockers = self._blockers(w, p, now, wallet)
        if blockers:
            raise Denied("not ready", 409, blockers)
        if w["status"] == "permitted":
            # A replacement may only raise the fee: same wallet and nonce, so at most one of them can be mined.
            if (wallet, tx.nonce) != (w["wallet"], w["nonce"]):
                self._deny(cred, "a replacement must keep the wallet and the nonce, or the customer is paid twice")
        else:
            taken = self.store.one("SELECT id FROM withdrawals WHERE wallet=? AND chain_id=? AND nonce=?",
                                   (wallet, tx.chain_id, tx.nonce))
            if taken:
                raise Denied(f"nonce {tx.nonce} belongs to withdrawal {taken['id']}")
            self._global_limits(w, p, now)
            self.store.run("""UPDATE withdrawals SET status='permitted', permitted_at=?, wallet=?, chain_id=?, nonce=?
                              WHERE id=?""", (now, wallet, tx.chain_id, tx.nonce, w["id"]))
        body = {"withdrawal": withdrawal_claim(p.deployment, w), "wallet": wallet, "chain_id": tx.chain_id,
                "contract": tx.contract, "nonce": tx.nonce, "tx_sha256": hashlib.sha256(raw).hexdigest(),
                "tier_usd": w["tier_usd"], "issued_at": int(now), "expires_at": int(now) + p.permit_ttl,
                "approvals": self._approvals(w, p)}
        self._audit("permit.issued", cred["id"], {k: body[k] for k in ("wallet", "nonce", "tx_sha256")}, w["id"])
        return {"permit": body, "signature": sign_statement(self.key, "permit", body)}

    def _global_limits(self, w, p, now):
        """The last wall. Honest traffic can reach it on a busy day, so it stops and alerts but does not freeze."""
        hit = None
        if self.store.one("SELECT COUNT(*) n FROM withdrawals WHERE permitted_at>?", (now - HOUR,))["n"] \
                >= p.limits["global_1h_count"]:
            hit = "global_1h_count"
        for name, window in (("global_1h_usd", HOUR), ("global_24h_usd", DAY)):
            if self._sum("permitted_at>?", (now - window,)) + Decimal(w["usd"]) > p.limits[name]:
                hit = name
        if hit:
            self._alert("limit", {"limit": hit, "withdrawal": w["id"]})
            raise Denied(f"above {hit}: wait, or cancel", 429)

    # -- chain watcher -------------------------------------------------------------------------------------------
    def observe(self, token: str, tx_hash: str, wallet: str, chain_id: int, nonce: int, contract: str | None,
                to: str | None, units: str) -> dict:
        """Report every transaction a wallet sends. One the guard did not permit freezes everything."""
        cred = self._auth(token, "watch")
        if not isinstance(tx_hash, str) or len(tx_hash) != 66 or type(chain_id) is not int or type(nonce) is not int:
            raise Denied("bad outflow report", 400)
        seen = {"wallet": wallet, "chain_id": chain_id, "nonce": nonce, "contract": contract and contract.lower(),
                "to": (to or "").lower(), "units": str(units)}
        with self._tx():
            old = self.store.one("SELECT matched FROM outflows WHERE tx_hash=?", (tx_hash.lower(),))
            if old:
                return {"matched": bool(old["matched"])}
            p = self.policy
            w = self.store.one("SELECT * FROM withdrawals WHERE wallet=? AND chain_id=? AND nonce=?",
                               (wallet, chain_id, nonce))
            ok = w is not None and w["status"] == "permitted" and w["asset"] in p.assets and (
                seen["contract"], seen["to"], seen["units"]) == (p.asset(w["asset"])["contract"], w["address"], w["units"])
            self.store.run("INSERT INTO outflows VALUES (?,?,?)", (tx_hash.lower(), int(ok), canonical(seen)))
            if ok:
                self.store.run("UPDATE withdrawals SET status='sent', tx_hash=? WHERE id=?", (tx_hash.lower(), w["id"]))
                self._audit("withdrawal.sent", cred["id"], {"tx": tx_hash}, w["id"])
            else:
                self._audit("outflow.unknown", cred["id"], seen, tx_hash)
                self._freeze("global", f"outflow without a permit: {tx_hash}", "guard")
        return {"matched": ok}
