"""Attack drill: play thefts against a throwaway guard and signer and show what stops each one."""
import copy
import hashlib

from .crypto import Key, sign_statement
from .evm import encode_transfer
from .guard import DAY, Denied, Guard, withdrawal_claim
from .policy import Policy
from .signer import Refused, SignerGate
from .store import Store

USDC = "0x833589fcd6edb6e08f4c7c32d4f71b54bda02913"
CUSTOMER = "0x" + "a1" * 20
THIEF = "0x" + "66" * 20


def sample_policy(approvers: dict) -> dict:
    return {
        "deployment": "drill",
        "wallets": {"hot-1": [8453]},
        "assets": {"USDC": {"chain_id": 8453, "contract": USDC, "decimals": 6, "usd_price": "1"},
                   "ETH": {"chain_id": 8453, "contract": None, "decimals": 18, "usd_price": "3000"}},
        "limits": {"per_withdrawal_usd": "250000", "customer_24h_usd": "500000", "global_1h_usd": "300000",
                   "global_24h_usd": "1000000", "global_1h_count": 100},
        "new_address_hold_s": DAY,
        "large": {"from_usd": "10000", "cooling_off_s": DAY, "reconfirm": True},
        "approvals": [{"from_usd": "10000", "approvers": 1}, {"from_usd": "100000", "approvers": 2}],
        "approvers": approvers,
        "change": {"approvers": 2, "delay_s": DAY},
        "unfreeze": {"approvers": 2},
        "breaker": {"denials": 5, "window_s": 600},
        "max_fee_native": {"8453": "0.01"},
        "permit_ttl_s": 300,
    }


class World:
    """A guard, a signer, people and a clock that tests can move."""

    def __init__(self):
        self.t = 1_800_000_000.0
        self.people = {n: Key() for n in ("alice", "bob", "carol")}
        self.guard_key, self.alerts = Key(), []
        self.store = Store()
        self.guard = Guard(self.store, self.guard_key, Policy(sample_policy(
            {n: k.public for n, k in self.people.items()})), clock=lambda: self.t, on_alert=self.alerts.append)
        self.tok = {s: self.guard.add_credential(f"{s}-key", s, "ops") for s in
                    ("withdraw", "address", "confirm", "approve", "watch", "admin")}
        self.gate = self.new_gate()

    def new_gate(self, **kw):
        return SignerGate("drill", "hot-1", self.guard_key.public, {n: k.public for n, k in self.people.items()}, {
            "USDC": {"chain_id": 8453, "contract": USDC, "auto_max": 10_000 * 10 ** 6, "auto_daily_max": 50_000 * 10 ** 6,
                     "approvals": 1, "daily_max": 400_000 * 10 ** 6, "max_fee": 10 ** 16}},
            clock=lambda: self.t, **kw)

    def address(self, customer="C1", addr=CUSTOMER):
        self.guard.add_address(self.tok["address"], customer, addr)
        self.t += DAY + 1

    def create(self, id="W1", amount="500", to=CUSTOMER, customer="C1"):
        return self.guard.create(self.tok["withdraw"], id, customer, "USDC", to, amount)

    def sign(self, name, id):
        return sign_statement(self.people[name], "withdrawal", self.guard.claim(id))

    def approve(self, id, *names):
        for n in names:
            self.guard.approve(self.tok["approve"], id, n, self.sign(n, id))

    def permit(self, id, raw):
        return self.guard.permit(self.tok["withdraw"], id, "hot-1", raw.hex())

    def approvals(self, kind, claim, *names):
        return [{"approver": n, "signature": sign_statement(self.people[n], kind, claim)} for n in names]


def usdc(amount, nonce=0, to=CUSTOMER, fee=2_000_000_000):
    return encode_transfer(8453, nonce, USDC, to, amount * 10 ** 6, fee=fee)


def _stolen_backend_key(w):
    w.create("W1", "500", to=THIEF)


def _whitelist_then_withdraw(w):
    w.guard.add_address(w.tok["address"], "C1", THIEF)  # the thief also has the address key
    w.create("W1", "9000", to=THIEF)
    w.permit("W1", usdc(9000, to=THIEF))


def _swapped_destination(w):
    w.address()
    w.create()
    w.permit("W1", usdc(500, to=THIEF))


def _delegation(w):
    w.address()
    w.create()
    w.permit("W1", b"\x04" + usdc(500)[1:])


def _split(w):
    w.address("C1", THIEF)
    for i in range(3):
        w.create(f"W{i}", "4000", to=THIEF)
    w.permit("W2", usdc(4000, nonce=2, to=THIEF))


def _replayed_permit(w):
    w.address()
    w.create()
    raw = usdc(500)
    env = w.permit("W1", raw)
    w.gate.check(env, raw)
    w.gate.check(env, usdc(500, nonce=1))


def _double_payment(w):
    w.address()
    w.create()
    w.permit("W1", usdc(500))
    w.permit("W1", usdc(500, nonce=1))


def _guard_taken_over(w):
    raw = usdc(200_000, to=THIEF)
    claim = withdrawal_claim("drill", {"id": "X", "customer": "C1", "asset": "USDC", "address": THIEF,
                                       "units": 200_000 * 10 ** 6, "created_at": w.t})
    body = {"withdrawal": claim, "wallet": "hot-1", "chain_id": 8453, "contract": USDC, "nonce": 0,
            "tx_sha256": hashlib.sha256(raw).hexdigest(), "tier_usd": "1", "issued_at": int(w.t),
            "expires_at": int(w.t) + 300, "approvals": []}
    w.gate.check({"permit": body, "signature": sign_statement(w.guard_key, "permit", body)}, raw)


def _loosen_policy(w):
    doc = copy.deepcopy(w.guard.policy.doc)
    doc["limits"]["global_1h_usd"] = "999999999"
    w.guard.propose_policy(w.tok["admin"], doc, w.approvals("policy", w.guard.policy_claim(Policy(doc)), "alice"))


def _bypass(w):
    if not w.guard.observe(w.tok["watch"], "0x" + "ee" * 32, "hot-1", 8453, 7, USDC, THIEF, "1")["matched"]:
        w.address()
        w.create()


ATTACKS = [
    ("Backend key stolen, money sent to the thief", _stolen_backend_key),
    ("Address and backend keys stolen, thief's address added", _whitelist_then_withdraw),
    ("Backend hacked, destination swapped in the transaction", _swapped_destination),
    ("Backend asks to sign an EIP-7702 delegation", _delegation),
    ("Large theft split into small withdrawals", _split),
    ("An old permit used for a second transaction", _replayed_permit),
    ("The same withdrawal paid twice with a new nonce", _double_payment),
    ("The guard itself is taken over", _guard_taken_over),
    ("One insider tries to raise the limits", _loosen_policy),
    ("Wallet key leaked, transfer made around the guard", _bypass),
]


def run(out=print) -> bool:
    """Return True if every attack was stopped."""
    ok = True
    for title, attack in ATTACKS:
        w = World()
        try:
            attack(w)
            ok, result, why = False, "NOT STOPPED", ""
        except (Denied, Refused) as exc:
            who = "signer" if isinstance(exc, Refused) else "guard"
            result, why = f"stopped by the {who}", "; ".join([str(exc), *getattr(exc, "blockers", [])])
        frozen = "  [all withdrawals frozen]" if any(f["scope"] == "global" for f in w.guard.freezes()) else ""
        out(f"- {title}\n    {result}: {why}{frozen}")
    w = World()
    w.address()
    w.create("OK", "50000")
    w.t += DAY
    w.guard.confirm(w.tok["confirm"], "OK")
    w.approve("OK", "alice")
    raw = usdc(50_000)
    tx = w.gate.check(w.permit("OK", raw), raw)
    w.guard.observe(w.tok["watch"], "0x" + "11" * 32, "hot-1", 8453, 0, USDC, tx.to, str(tx.amount))
    out(f"- An honest large withdrawal of 50,000 USDC\n    {w.guard.view('OK')['status']}")
    good = w.store.verify_audit()
    out(f"Audit log: {good['entries']} entries, chain {'intact' if good['ok'] else 'BROKEN'}")
    return ok and good["ok"] and w.guard.view("OK")["status"] == "sent"
