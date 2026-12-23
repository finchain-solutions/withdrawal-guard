"""The policy: one validated JSON document. Changing it later needs a quorum and a delay (see guard.py)."""
import re
from decimal import ROUND_CEILING, Context, Decimal

from .crypto import digest

ADDRESS = re.compile(r"0x[0-9a-f]{40}")
EXACT = Context(prec=200)  # the default 28 digits would silently round very large token amounts
NAME = re.compile(r"[A-Za-z0-9._-]{1,64}")


class PolicyError(ValueError):
    pass


def _need(cond, msg):
    if not cond:
        raise PolicyError(msg)


def _keys(obj, name, *keys):
    _need(isinstance(obj, dict), f"{name} must be an object")
    _need(set(obj) == set(keys), f"{name}: expected exactly {sorted(keys)}, got {sorted(obj)}")


def dec(v, name="amount") -> Decimal:
    """Money comes as a plain decimal string. Floats, exponents, signs and NaN are refused."""
    if not isinstance(v, str) or not re.fullmatch(r"\d{1,30}(\.\d{1,30})?", v, re.ASCII):
        raise PolicyError(f"{name} must be a plain decimal string")
    return Decimal(v)


def address(v) -> str:
    if not isinstance(v, str) or not ADDRESS.fullmatch(v.lower()) or int(v, 16) == 0:
        raise PolicyError("not a valid EVM address")
    return v.lower()


def _count(v, name, low=0):
    _need(type(v) is int and v >= low, f"{name} must be a whole number of at least {low}")
    return v


class Policy:
    def __init__(self, doc: dict):
        _keys(doc, "policy", "deployment", "wallets", "assets", "limits", "new_address_hold_s", "large", "approvals",
              "approvers", "change", "unfreeze", "breaker", "max_fee_native", "permit_ttl_s")
        self.doc = doc
        self.hash = digest(doc)
        _need(isinstance(doc["deployment"], str) and NAME.fullmatch(doc["deployment"]), "bad deployment name")
        self.deployment = doc["deployment"]

        _need(isinstance(doc["wallets"], dict) and doc["wallets"], "at least one wallet is required")
        self.wallets = {}
        for w, chains in doc["wallets"].items():
            _need(NAME.fullmatch(w) and isinstance(chains, list) and chains and all(type(c) is int for c in chains),
                  f"wallet {w}: list its chain ids")
            self.wallets[w] = set(chains)

        self.assets, seen = {}, set()
        _need(isinstance(doc["assets"], dict) and doc["assets"], "at least one asset is required")
        for name, a in doc["assets"].items():
            _need(NAME.fullmatch(name), f"bad asset name {name!r}")
            _keys(a, f"asset {name}", "chain_id", "contract", "decimals", "usd_price")
            contract = None if a["contract"] is None else address(a["contract"])
            _need((a["chain_id"], contract) not in seen, f"asset {name} is listed twice")
            seen.add((_count(a["chain_id"], "chain_id", 1), contract))
            price = dec(a["usd_price"], "usd_price")
            _need(price > 0, f"asset {name}: a zero price would switch every limit off")
            _need(_count(a["decimals"], "decimals") <= 36, "too many decimals")
            _need(str(a["chain_id"]) in doc["max_fee_native"], f"no max_fee_native for chain {a['chain_id']}")
            self.assets[name] = {"chain_id": a["chain_id"], "contract": contract, "decimals": a["decimals"],
                                 "usd_price": price}
        self.max_fee = {int(c): int(EXACT.multiply(dec(v, "max_fee_native"), Decimal(10 ** 18))) for c, v in doc["max_fee_native"].items()}

        _keys(doc["limits"], "limits", "per_withdrawal_usd", "customer_24h_usd", "global_1h_usd", "global_24h_usd",
              "global_1h_count")
        self.limits = {k: dec(v, k) for k, v in doc["limits"].items() if k != "global_1h_count"}
        self.limits["global_1h_count"] = _count(doc["limits"]["global_1h_count"], "global_1h_count", 1)

        self.address_hold = _count(doc["new_address_hold_s"], "new_address_hold_s")
        _keys(doc["large"], "large", "from_usd", "cooling_off_s", "reconfirm")
        self.large_from = dec(doc["large"]["from_usd"], "large.from_usd")
        self.cooling_off = _count(doc["large"]["cooling_off_s"], "cooling_off_s")
        _need(type(doc["large"]["reconfirm"]) is bool, "large.reconfirm must be true or false")
        self.reconfirm = doc["large"]["reconfirm"]

        _need(isinstance(doc["approvers"], dict) and len(doc["approvers"]) >= 2, "at least two approvers are required")
        for n, k in doc["approvers"].items():
            _need(NAME.fullmatch(n) and isinstance(k, str) and re.fullmatch(r"[0-9a-f]{64}", k),
                  f"approver {n}: expected a lowercase hex Ed25519 public key")
        _need(len(set(doc["approvers"].values())) == len(doc["approvers"]),
              "two approver names share one key: one person would count twice")
        self.approvers = dict(doc["approvers"])

        self.tiers, last = [], (Decimal(-1), 0)
        for t in doc["approvals"]:
            _keys(t, "approvals tier", "from_usd", "approvers")
            tier = (dec(t["from_usd"], "from_usd"), _count(t["approvers"], "approvers", 1))
            _need(tier[0] > last[0] and tier[1] > last[1], "approval tiers must grow in both amount and people")
            _need(tier[1] <= len(self.approvers), "a tier needs more approvers than exist")
            self.tiers.append(tier)
            last = tier
        _need(self.tiers, "at least one approval tier is required")

        _keys(doc["change"], "change", "approvers", "delay_s")
        _keys(doc["unfreeze"], "unfreeze", "approvers")
        self.change_quorum = _count(doc["change"]["approvers"], "change.approvers", 2)
        self.change_delay = _count(doc["change"]["delay_s"], "change.delay_s")
        self.unfreeze_quorum = _count(doc["unfreeze"]["approvers"], "unfreeze.approvers", 2)
        _need(max(self.change_quorum, self.unfreeze_quorum) <= len(self.approvers), "quorum is larger than the team")

        _keys(doc["breaker"], "breaker", "denials", "window_s")
        self.breaker_denials = _count(doc["breaker"]["denials"], "breaker.denials", 1)
        self.breaker_window = _count(doc["breaker"]["window_s"], "breaker.window_s", 1)
        self.permit_ttl = _count(doc["permit_ttl_s"], "permit_ttl_s", 1)
        _need(self.permit_ttl <= 3600, "permits must be short-lived (an hour at most)")

    def asset(self, name) -> dict:
        if not isinstance(name, str) or name not in self.assets:
            raise PolicyError("unknown asset")
        return self.assets[name]

    def units(self, asset: str, amount: str) -> int:
        a = self.asset(asset)
        scaled = EXACT.multiply(dec(amount), Decimal(10 ** a["decimals"]))
        _need(scaled == EXACT.to_integral_value(scaled), "more decimals than the asset has")
        _need(0 < scaled < 2 ** 256, "amount must be positive")
        return int(scaled)

    def usd(self, asset: str, units: int) -> Decimal:
        a = self.asset(asset)
        # Round up: a limit must never be passed because of rounding.
        value = EXACT.multiply(EXACT.scaleb(Decimal(units), -a["decimals"]), a["usd_price"])
        return value.quantize(Decimal("0.01"), ROUND_CEILING, EXACT)

    def approvals_for(self, usd: Decimal) -> int:
        return max([n for start, n in self.tiers if usd >= start], default=0)
