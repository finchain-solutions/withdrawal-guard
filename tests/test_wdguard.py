import copy
import hashlib
import json
import sqlite3
import threading
import unittest
import urllib.error
import urllib.request

from wdguard import evm
from wdguard.api import make_server
from wdguard.crypto import Key, sign_statement
from wdguard.drill import CUSTOMER, DAY, THIEF, USDC, World, run, sample_policy, usdc
from wdguard.guard import Denied, Guard
from wdguard.policy import Policy, PolicyError
from wdguard.signer import Refused
from wdguard.store import Store


def flip(raw, i=-1):
    b = bytearray(raw)
    b[i] ^= 1
    return bytes(b)


class Decoder(unittest.TestCase):
    def test_reads_token_and_native_transfers(self):
        t = evm.decode(usdc(500, nonce=3))
        self.assertEqual(t.meaning, (8453, 3, USDC, CUSTOMER, 500 * 10 ** 6))
        self.assertEqual(t.max_fee, 2_000_000_000 * 65_000)
        self.assertEqual(evm.decode(evm.encode_transfer(1, 0, None, THIEF, 7)).meaning, (1, 0, None, THIEF, 7))

    def test_reads_the_eip155_specification_example(self):
        raw = bytes.fromhex("ec098504a817c800825208943535353535353535353535353535353535353535880de0b6b3a764000080018080")
        t = evm.decode(raw)
        self.assertEqual((t.chain_id, t.nonce, t.to, t.amount), (1, 9, "0x" + "35" * 20, 10 ** 18))

    def tx(self, **kw):
        f = {"chain": 8453, "nonce": 0, "tip": 1, "fee": 2, "gas": 65000, "to": bytes.fromhex(USDC[2:]), "value": 0,
             "data": evm.TRANSFER + bytes(12) + b"\x11" * 20 + (5).to_bytes(32, "big"), "access": []} | kw
        return b"\x02" + evm._rlp(list(f.values()))

    def test_refuses_everything_else(self):
        self.assertEqual(evm.decode(self.tx()).amount, 5)
        bad = {
            "approve": self.tx(data=bytes.fromhex("095ea7b3") + bytes(12) + b"\x11" * 20 + b"\xff" * 32),
            "transferFrom": self.tx(data=bytes.fromhex("23b872dd") + bytes(96)),
            "long calldata": self.tx(data=evm.TRANSFER + bytes(12) + b"\x11" * 20 + bytes(33)),
            "dirty address word": self.tx(data=evm.TRANSFER + b"\1" * 12 + b"\x11" * 20 + bytes(32)),
            "native value with a token call": self.tx(value=1),
            "contract creation": self.tx(to=b""),
            "no chain id": self.tx(chain=0),
            "tip above fee": self.tx(tip=3),
            "access list": self.tx(access=[b"\1"]),
            "7702": b"\x04" + self.tx()[1:],
            "blob": b"\x03" + self.tx()[1:],
            "trailing byte": self.tx() + b"\0",
            "empty": b"",
            "bare type": b"\x02",
            "deep nesting": b"\x02" + b"\xc1" * 200_000,
            "leading zero": b"\x02" + evm._rlp([b"\0\1", 0, 1, 2, 3, b"\1" * 20, 0, b"", []]),
        }
        for name, raw in bad.items():
            with self.subTest(name), self.assertRaises(evm.Undecodable):
                evm.decode(raw)

    def test_no_byte_flip_or_cut_crashes_or_keeps_the_same_meaning_with_other_bytes(self):
        raw = usdc(500, nonce=3)
        original = evm.decode(raw)
        for i in set(range(len(raw))) - set(range(8, 12)):  # 8-11 is the miner tip: any value below the cap is fine
            for candidate in (flip(raw, i), raw[:i]):
                try:
                    self.assertNotEqual(evm.decode(candidate), original)
                except evm.Undecodable:
                    pass


class PolicyRules(unittest.TestCase):
    def setUp(self):
        self.doc = sample_policy({n: Key().public for n in ("a", "b", "c")})

    def test_bad_policies_are_refused(self):
        one = Key().public
        for path, value in [
            (("limits", "global_1h_usd"), 5), (("limits", "global_1h_usd"), "NaN"), (("limits", "global_1h_usd"), "-1"),
            (("limits", "global_1h_usd"), "1e9"), (("assets", "USDC", "usd_price"), "0"),
            (("assets", "ETH", "contract"), USDC), (("approvers",), {"a": one, "b": one}),
            (("change", "approvers"), 1), (("unfreeze", "approvers"), 1), (("unfreeze", "approvers"), 9),
            (("permit_ttl_s",), 86400), (("max_fee_native",), {}), (("extra",), 1),
            (("approvals",), [{"from_usd": "5", "approvers": 2}, {"from_usd": "9", "approvers": 1}]),
        ]:
            doc = copy.deepcopy(self.doc)
            node = doc
            for k in path[:-1]:
                node = node[k]
            node[path[-1]] = value
            with self.subTest(path=path, value=value), self.assertRaises(PolicyError):
                Policy(doc)

    def test_amounts_are_exact(self):
        p = Policy(self.doc)
        self.assertEqual(p.units("USDC", "0.000001"), 1)
        big = "123456789012345678901234567.123456789012345678"
        self.assertEqual(p.units("ETH", big), 123456789012345678901234567123456789012345678)
        for bad in ("0", "0.0000001", "-1", "1e3", "", "١", 1, 1.5, None, "1\n"):
            with self.subTest(bad), self.assertRaises(PolicyError):
                p.units("USDC", bad)

    def test_usd_value_rounds_up(self):
        self.assertEqual(str(Policy(self.doc).usd("USDC", 1)), "0.01")


class Base(unittest.TestCase):
    def setUp(self):
        self.w = World()
        self.g, self.tok = self.w.guard, self.w.tok

    def denied(self, text, fn, *a, **k):
        with self.assertRaises(Denied) as c:
            fn(*a, **k)
        self.assertIn(text, str(c.exception) + " " + "; ".join(c.exception.blockers))
        return c.exception

    def frozen(self):
        return [f["scope"] for f in self.g.freezes()]


class Credentials(Base):
    def test_a_scope_does_only_its_own_action(self):
        self.denied("scope address", self.g.create, self.tok["address"], "W", "C1", "USDC", CUSTOMER, "1")
        self.denied("scope withdraw", self.g.add_address, self.tok["withdraw"], "C1", CUSTOMER)
        self.denied("scope withdraw", self.g.approve, self.tok["withdraw"], "W", "alice", "")
        self.denied("scope withdraw", self.g.freeze, self.tok["withdraw"], "global", "x")

    def test_unknown_expired_and_suspended(self):
        self.denied("invalid", self.g.get, "nope", "W")
        self.denied("invalid", self.g.get, None, "W")
        self.w.address()
        self.g.suspend_credential(self.tok["watch"], "withdraw-key", "lost laptop")
        self.denied("suspended", self.w.create)
        self.w.t += 91 * DAY
        self.denied("expired", self.g.add_address, self.tok["address"], "C1", CUSTOMER)

    def test_tokens_are_not_stored(self):
        dump = "\n".join(self.w.store.db.iterdump()) if hasattr(self.w.store, "db") else str(
            self.w.store.rows("SELECT * FROM credentials"))
        for t in self.tok.values():
            self.assertNotIn(t, dump)


class Addresses(Base):
    def test_hold_and_no_reset_by_adding_again(self):
        self.g.add_address(self.tok["address"], "C1", CUSTOMER)
        self.w.create()
        self.denied("new address", self.w.permit, "W1", usdc(500))
        self.w.t += DAY / 2
        first = self.g.add_address(self.tok["address"], "C1", CUSTOMER.upper().replace("0X", "0x"))
        self.assertEqual(first["usable_from"], self.w.t + DAY / 2)
        self.w.t += DAY / 2
        self.w.permit("W1", usdc(500))

    def test_lookalike_is_refused(self):
        self.w.address()
        fake = CUSTOMER[:6] + "77" * 16 + CUSTOMER[-4:]
        self.denied("imitates", self.g.add_address, self.tok["address"], "C1", fake)

    def test_removed_address_blocks_and_returning_restarts_the_hold(self):
        self.w.address()
        self.w.create()
        self.g.remove_address(self.tok["address"], "C1", CUSTOMER)
        self.denied("removed", self.w.permit, "W1", usdc(500))
        self.g.add_address(self.tok["address"], "C1", CUSTOMER)
        self.denied("new address", self.w.permit, "W1", usdc(500))

    def test_address_of_another_customer_does_not_count(self):
        self.w.address("C2")
        self.denied("not in the customer's", self.w.create)


class Withdrawals(Base):
    def setUp(self):
        super().setUp()
        self.w.address()

    def test_small_withdrawal_goes_straight_through(self):
        self.w.create()
        raw = usdc(500)
        self.assertEqual(self.w.gate.check(self.w.permit("W1", raw), raw).amount, 500 * 10 ** 6)

    def test_same_id_is_idempotent_but_not_for_other_data(self):
        self.w.create()
        self.assertEqual(self.w.create()["id"], "W1")
        self.assertEqual(self.w.store.one("SELECT COUNT(*) n FROM withdrawals")["n"], 1)
        self.denied("different withdrawal", self.w.create, amount="501")

    def test_limits(self):
        self.denied("one withdrawal", self.w.create, amount="250000.01")
        self.w.create("A", "250000")
        self.w.create("B", "250000")
        self.denied("24-hour", self.w.create, "C", "0.01")
        self.g.cancel(self.tok["withdraw"], "B", "")
        self.w.create("C", "1")

    def large(self, id="L", amount="150000"):
        self.w.create(id, amount)

    def test_large_needs_wait_confirmation_and_people(self):
        self.large()
        e = self.denied("not ready", self.w.permit, "L", usdc(150_000))
        self.assertEqual(len(e.blockers), 3)
        self.denied("after the cooling-off", self.g.confirm, self.tok["confirm"], "L")
        self.w.t += DAY
        self.g.confirm(self.tok["confirm"], "L")
        self.w.approve("L", "alice", "alice")
        self.denied("approvals: 1 of 2", self.w.permit, "L", usdc(150_000))
        self.w.approve("L", "bob")
        raw = usdc(150_000)
        self.w.gate.check(self.w.permit("L", raw), raw)

    def test_approval_is_bound_to_the_withdrawal(self):
        self.large("L1")
        self.large("L2")
        sig = self.w.sign("alice", "L1")
        self.denied("bad signature", self.g.approve, self.tok["approve"], "L2", "alice", sig)
        self.denied("bad signature", self.g.approve, self.tok["approve"], "L1", "bob", sig)
        self.denied("unknown approver", self.g.approve, self.tok["approve"], "L1", "mallory", sig)

    def test_creator_cannot_approve(self):
        tok = self.g.add_credential("alice-backend", "withdraw", "alice")
        self.g.create(tok, "A1", "C1", "USDC", CUSTOMER, "20000")
        self.denied("cannot approve", self.w.approve, "A1", "alice")

    def test_removed_approver_no_longer_counts(self):
        self.large("L", "20000")
        self.w.approve("L", "carol")
        doc = copy.deepcopy(self.g.policy.doc)
        del doc["approvers"]["carol"]
        self.g.propose_policy(self.tok["admin"], doc, self.w.approvals(
            "policy", self.g.policy_claim(Policy(doc)), "alice", "bob"))
        self.w.t += DAY
        self.g.activate_policy(self.tok["admin"])
        self.assertIn("approvals: 0 of 1", self.g.view("L")["blockers"])

    def test_many_customers_to_one_address_are_added_up(self):
        for c in ("C2", "C3"):
            self.w.address(c)
        self.w.create("A", "6000")
        v = self.w.create("B", "6000", customer="C2")
        self.assertIn("approvals: 0 of 1", v["blockers"])

    def test_global_limit_stops_and_alerts_without_a_freeze(self):
        for i, c in enumerate(("C1", "C2", "C3", "C4")):
            if i:
                self.g.add_address(self.tok["address"], c, "0x" + f"{i}" * 40)
        self.w.t += DAY + 1
        for i, c in enumerate(("C1", "C2", "C3", "C4")):
            to = CUSTOMER if c == "C1" else "0x" + f"{i}" * 40
            self.w.create(f"G{i}", "90000", to=to, customer=c)
        self.w.t += DAY
        for i in range(4):
            self.g.confirm(self.tok["confirm"], f"G{i}")
            self.w.approve(f"G{i}", "alice")
        for i in range(3):
            self.w.permit(f"G{i}", usdc(90_000, nonce=i, to=CUSTOMER if not i else "0x" + f"{i}" * 40))
        self.denied("global_1h_usd", self.w.permit, "G3", usdc(90_000, nonce=3, to="0x" + "3" * 40))
        self.assertEqual(self.w.alerts[-1]["alert"], "limit")
        self.assertEqual(self.frozen(), [])
        self.w.t += 3601
        self.w.permit("G3", usdc(90_000, nonce=3, to="0x" + "3" * 40))

    def test_nonce_belongs_to_one_withdrawal(self):
        self.w.create("A")
        self.w.create("B")
        self.w.permit("A", usdc(500))
        self.denied("nonce 0 belongs", self.w.permit, "B", usdc(500))

    def test_fee_bump_is_allowed_but_capped(self):
        self.w.create()
        for raw in (usdc(500), usdc(500, fee=3_000_000_000)):
            self.w.gate.check(self.w.permit("W1", raw), raw)
        self.denied("network fee", self.w.permit, "W1", usdc(500, fee=10 ** 15))

    def test_permitted_or_sent_cannot_be_cancelled_or_repeated(self):
        self.w.create()
        self.w.permit("W1", usdc(500))
        self.denied("only a pending", self.g.cancel, self.tok["watch"], "W1", "")
        self.g.observe(self.tok["watch"], "0x" + "1" * 64, "hot-1", 8453, 0, USDC, CUSTOMER, str(500 * 10 ** 6))
        self.denied("is sent", self.w.permit, "W1", usdc(500))

    def test_parallel_requests_cannot_pass_a_limit_together(self):
        results = []

        def go(i):
            try:
                self.w.create(f"P{i}", "100000")
                results.append(1)
            except Denied:
                pass
        threads = [threading.Thread(target=go, args=(i,)) for i in range(12)]
        [t.start() for t in threads]
        [t.join() for t in threads]
        self.assertEqual(len(results), 5)


class Freezes(Base):
    def test_customer_mistakes_freeze_only_that_customer(self):
        self.w.address()
        self.w.address("C2")
        for i in range(5):
            self.denied("above", self.w.create, f"X{i}", "999999")
        self.assertEqual(self.frozen(), ["customer:C1"])
        self.w.create("ok", customer="C2")
        self.denied("frozen", self.w.create, "Y")

    def test_repeated_scope_abuse_suspends_the_key_and_freezes(self):
        for _ in range(5):
            self.denied("scope", self.g.add_address, self.tok["withdraw"], "C1", THIEF)
        self.assertEqual(self.frozen(), ["global"])
        self.denied("suspended", self.w.create)
        self.assertEqual(self.w.alerts[0]["alert"], "freeze")

    def test_freeze_stops_an_issued_permit_at_the_signer(self):
        self.w.address()
        self.w.create()
        raw = usdc(500)
        env = self.w.permit("W1", raw)
        self.g.freeze(self.tok["watch"], "wallet:hot-1", "odd traffic")
        gate = self.w.new_gate(frozen=lambda: bool(self.g.freezes()))
        with self.assertRaisesRegex(Refused, "frozen"):
            gate.check(env, raw)
        with self.assertRaisesRegex(Refused, "cannot be reached"):
            self.w.new_gate(frozen=lambda: 1 / 0).check(env, raw)

    def test_unfreeze_needs_evidence_and_a_quorum_for_this_freeze(self):
        fid = self.g.freeze(self.tok["watch"], "global", "test")
        other = self.g.freeze(self.tok["watch"], "asset:USDC", "test")
        f = {x["id"]: x for x in self.g.freezes()}
        text = "Host rebuilt, keys rotated, logs reviewed"
        claim = self.g.unfreeze_claim(f[fid], text)
        un = self.g.unfreeze
        self.denied("contained", un, self.tok["admin"], fid, "ok", self.w.approvals("unfreeze", claim, "alice", "bob"))
        self.denied("1 of 2", un, self.tok["admin"], fid, text, self.w.approvals("unfreeze", claim, "alice", "alice"))
        self.denied("0 of 2", un, self.tok["admin"], fid, text, self.w.approvals("policy", claim, "alice", "bob"))
        self.denied("0 of 2", un, self.tok["admin"], other, text, self.w.approvals("unfreeze", claim, "alice", "bob"))
        self.denied("0 of 2", un, self.tok["admin"], fid, text, [None, {"approver": []}, {"approver": "bob"}])
        un(self.tok["admin"], fid, text, self.w.approvals("unfreeze", claim, "alice", "bob"))
        self.assertEqual(self.frozen(), ["asset:USDC"])

    def test_second_outflow_with_a_used_nonce_freezes(self):
        self.w.address()
        self.w.create()
        self.w.permit("W1", usdc(500))
        seen = ("hot-1", 8453, 0, USDC, CUSTOMER, str(500 * 10 ** 6))
        for _ in range(2):  # the same report twice is harmless
            self.assertTrue(self.g.observe(self.tok["watch"], "0x" + "1" * 64, *seen)["matched"])
        self.assertFalse(self.g.observe(self.tok["watch"], "0x" + "2" * 64, *seen)["matched"])
        self.assertEqual(self.frozen(), ["global"])

    def test_broken_pager_does_not_undo_a_freeze(self):
        def broken(_):
            raise OSError
        self.g.on_alert = broken
        with self.assertLogs("wdguard.guard", "ERROR"):
            self.g.freeze(self.tok["watch"], "global", "x")
        self.assertEqual(self.frozen(), ["global"])


class PolicyChanges(Base):
    def change(self, value, *names):
        doc = copy.deepcopy(self.g.policy.doc)
        doc["limits"]["per_withdrawal_usd"] = value
        approvals = self.w.approvals("policy", self.g.policy_claim(Policy(doc)), *names)
        return doc, approvals, self.g.propose_policy(self.tok["admin"], doc, approvals)

    def test_quorum_delay_and_no_replay(self):
        self.denied("1 of 2", self.change, "1", "alice")
        doc, approvals, _ = self.change("1000", "alice", "bob")
        self.denied("delay", self.g.activate_policy, self.tok["admin"])
        self.w.t += DAY
        self.g.activate_policy(self.tok["admin"])
        self.assertEqual(self.g.policy.doc["limits"]["per_withdrawal_usd"], "1000")
        self.change("2000", "alice", "bob")
        self.w.t += DAY
        self.g.activate_policy(self.tok["admin"])
        self.denied("0 of 2", self.g.propose_policy, self.tok["admin"], doc, approvals)

    def test_anyone_on_watch_can_cancel(self):
        self.change("1000", "alice", "bob")
        self.g.cancel_policy(self.tok["watch"])
        self.w.t += DAY
        self.denied("no policy change", self.g.activate_policy, self.tok["admin"])

    def test_no_activation_during_a_global_freeze(self):
        self.change("1000", "alice", "bob")
        self.w.t += DAY
        self.g.freeze(self.tok["watch"], "global", "x")
        self.denied("global freeze", self.g.activate_policy, self.tok["admin"])

    def test_edited_policy_file_is_refused_at_start(self):
        doc = copy.deepcopy(self.g.policy.doc)
        doc["limits"]["global_1h_usd"] = "9"
        with self.assertRaisesRegex(PolicyError, "differs"):
            Guard(self.w.store, self.w.guard_key, Policy(doc))

    def test_tighter_limit_applies_to_waiting_withdrawals(self):
        self.w.address()
        self.w.create()
        self.change("100", "alice", "bob")
        self.w.t += DAY
        self.g.activate_policy(self.tok["admin"])
        self.denied("above the current limit", self.w.permit, "W1", usdc(500))


class Signer(Base):
    def setUp(self):
        super().setUp()
        self.w.address()
        self.w.create()
        self.raw = usdc(500)
        self.env = self.w.permit("W1", self.raw)

    def refused(self, text, env, raw, gate=None):
        with self.assertRaisesRegex(Refused, text):
            (gate or self.w.gate).check(env, raw)

    def signed(self, key=None, **changes):
        body = copy.deepcopy(self.env["permit"]) | changes
        return {"permit": body, "signature": sign_statement(key or self.w.guard_key, "permit", body)}

    def test_forged_changed_expired_and_foreign_permits(self):
        self.refused("not signed", self.signed(Key()), self.raw)
        changed = copy.deepcopy(self.env)
        changed["permit"]["expires_at"] += 1
        self.refused("not signed", changed, self.raw)
        self.refused("another deployment or wallet", self.signed(wallet="hot-2"), self.raw)
        self.refused("expired", self.signed(expires_at=self.env["permit"]["issued_at"] + 7200), self.raw)
        self.refused("malformed", {"permit": 1}, self.raw)
        self.refused("malformed", None, self.raw)
        self.w.t += 301
        self.refused("expired", self.env, self.raw)

    def test_signer_decodes_for_itself(self):
        for raw, text in ((usdc(500, to=THIEF), "does not do what"), (b"\x04" + self.raw[1:], "cannot explain"),
                          (usdc(500, fee=10 ** 15), "fee")):
            self.refused(text, self.signed(tx_sha256=hashlib.sha256(raw).hexdigest()), raw)

    def test_no_second_nonce_even_if_the_guard_agrees(self):
        self.w.gate.check(self.env, self.raw)
        raw = usdc(500, nonce=1)
        self.refused("another nonce", self.signed(nonce=1, tx_sha256=hashlib.sha256(raw).hexdigest()), raw)

    def test_own_daily_cap(self):
        gate = self.w.new_gate()
        gate.limits["USDC"]["daily_max"] = 500 * 10 ** 6
        gate.check(self.env, self.raw)
        self.w.create("W2", "1")
        raw = usdc(1, nonce=1)
        self.refused("24-hour cap", self.w.permit("W2", raw), raw, gate)

    def test_own_daily_cap_without_people(self):
        gate = self.w.new_gate()
        gate.limits["USDC"]["auto_daily_max"] = 500 * 10 ** 6
        gate.check(self.env, self.raw)
        self.w.create("W2", "1")
        raw = usdc(1, nonce=1)
        self.refused("cap for transfers without human", self.w.permit("W2", raw), raw, gate)
        self.w.approve("W2", "alice")
        gate.check(self.w.permit("W2", raw), raw)


class Audit(Base):
    def test_change_and_deletion_are_detected(self):
        self.w.address()
        self.w.create()
        self.assertTrue(self.w.store.verify_audit()["ok"])
        self.w.store.run("UPDATE audit SET data='{}' WHERE seq=2")
        self.assertFalse(self.w.store.verify_audit()["ok"])

    def test_refusals_are_recorded_and_the_work_is_not(self):
        self.denied("address book", self.w.create)
        self.assertEqual(self.w.store.one("SELECT COUNT(*) n FROM audit WHERE type='denied'")["n"], 1)
        self.assertEqual(self.w.store.one("SELECT COUNT(*) n FROM withdrawals")["n"], 0)

    def test_drill_stops_every_attack(self):
        lines = []
        self.assertTrue(run(lines.append))
        self.assertFalse([x for x in lines if "NOT STOPPED" in x])


class Http(Base):
    def setUp(self):
        super().setUp()
        self.server = make_server(self.g, "127.0.0.1", 0)
        threading.Thread(target=self.server.serve_forever, daemon=True).start()
        self.addCleanup(self.server.server_close)
        self.addCleanup(self.server.shutdown)

    def call(self, method, path, token="", body=None, raw=None):
        data = raw if raw is not None else json.dumps(body or {}).encode() if method == "POST" else None
        req = urllib.request.Request(f"http://127.0.0.1:{self.server.server_port}{path}", data, method=method,
                                     headers={"Authorization": f"Bearer {token}"})
        try:
            with urllib.request.urlopen(req, timeout=5) as r:
                return r.status, json.load(r)
        except urllib.error.HTTPError as e:
            with e:
                return e.code, json.load(e)

    def test_flow_over_http(self):
        t = self.tok
        self.assertEqual(self.call("POST", "/v1/addresses", t["address"], {"customer": "C1", "address": CUSTOMER})[0], 200)
        self.w.t += DAY + 1
        order = {"id": "W1", "customer": "C1", "asset": "USDC", "to": CUSTOMER, "amount": "500"}
        self.assertEqual(self.call("POST", "/v1/withdrawals", t["withdraw"], order)[1]["blockers"], [])
        raw = usdc(500)
        status, env = self.call("POST", "/v1/withdrawals/W1/permit", t["withdraw"],
                                {"wallet": "hot-1", "unsigned_tx": "0x" + raw.hex()})
        self.assertEqual(status, 200)
        self.w.gate.check(env, raw)
        self.assertEqual(self.call("GET", "/v1/withdrawals/W1", t["watch"])[1]["status"], "permitted")
        self.assertEqual(self.call("GET", "/v1/frozen")[1], {"frozen": False})
        self.assertEqual(self.call("POST", "/v1/freeze", t["watch"], {"scope": "global", "reason": "x"})[0], 200)
        self.assertEqual(self.call("GET", "/v1/frozen")[1], {"frozen": True})
        self.assertEqual(self.call("POST", "/v1/withdrawals", t["withdraw"], order | {"id": "W2"})[0], 423)

    def test_errors(self):
        self.assertEqual(self.call("POST", "/v1/withdrawals", "", {"id": "x"})[0], 400)
        self.assertEqual(self.call("GET", "/v1/withdrawals/W1")[0], 401)
        self.assertEqual(self.call("POST", "/v1/addresses", self.tok["address"], {"customer": "C1", "address": 5})[0], 400)
        for raw in (b"[]", b"{", b"\xff", b"[" * 100_000):
            self.assertEqual(self.call("POST", "/v1/freeze", self.tok["watch"], raw=raw)[0], 400)
        self.assertEqual(self.call("POST", "/v1/nothing", self.tok["watch"])[0], 404)
        self.assertEqual(self.call("GET", "/")[0], 404)


if __name__ == "__main__":
    unittest.main()
