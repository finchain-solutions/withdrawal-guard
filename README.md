# withdrawal-guard

A policy engine that stands between a crypto platform and its transaction signer. It decides which withdrawals may be
signed, so that **one stolen key, one hacked server or one dishonest employee is not enough to move client money.**

For exchanges, wallets, OTC desks, payment companies and anyone who runs a hot wallet.

[![tests](https://github.com/finchain-solutions/withdrawal-guard/actions/workflows/tests.yml/badge.svg)](https://github.com/finchain-solutions/withdrawal-guard/actions/workflows/tests.yml)

```
 your backend ──► guard ──► permit for exact transaction bytes ──► signer gate ──► wallet key (HSM / MPC / KMS)
                    ▲                                                  ▲
      address book, limits, people,                     checks the guard's signature, the people's
      cooling-off, kill switch, audit                   signatures and its own caps, decodes again
```

## See it work

```bash
git clone https://github.com/finchain-solutions/withdrawal-guard && cd withdrawal-guard
pip install .
wdguard drill
```

The drill plays ten attacks against a throwaway guard and signer, in memory:

| Attack | What stops it |
|---|---|
| Backend key stolen, money sent to the thief | The address is not in the customer's address book |
| Address key and backend key both stolen | A new address cannot be used for 24 hours |
| Backend hacked, destination swapped in the transaction | The guard decodes the transaction; global freeze |
| Request to sign an EIP-7702 delegation | Only plain transfers can be signed; global freeze |
| Large theft split into small withdrawals | Amounts are added up per customer and per address |
| An old permit used for a second transaction | The permit is bound to the hash of the transaction |
| The same withdrawal paid twice with a new nonce | A replacement must keep the wallet and the nonce |
| The guard itself is taken over | The signer checks the people's signatures and its own caps |
| One insider tries to raise the limits | A policy change needs two people and 24 hours |
| Wallet key leaked, transfer made around the guard | The chain watcher sees an outflow without a permit; global freeze |

The last one **cannot be prevented** by any policy engine: a leaked wallet key signs whatever the thief wants. The guard
detects it and stops everything else. Keep the key in an HSM or MPC.

## Rules

| Rule | How it works |
|---|---|
| Separate permissions | Each credential has one scope: `withdraw`, `address`, `confirm`, `approve`, `watch` or `admin`. None can both add an address and withdraw to it. Credentials expire. |
| New addresses | A hold before first use (24 hours in the example). Look-alike addresses (address poisoning) are refused. |
| Limits | Per withdrawal, per customer per day, for the platform per hour and per day, and by count. Values round up. |
| Large withdrawals | Cooling-off, then a second confirmation by the customer through a separate credential. |
| Human approvals | Ed25519 signatures over the exact withdrawal, by tier. The creator cannot approve. The keys stay with the people. |
| Transaction decoding | A strict decoder accepts a native transfer or ERC-20 `transfer()`. Approvals, contract calls, delegation and contract creation are refused. |
| Permits | Bound to one transaction, valid for minutes. A fee bump is allowed up to a cap. |
| Kill switch | One person can stop the platform, an asset, a wallet or a customer. Starting again needs two people who sign a description of how the incident was contained. |
| Circuit breaker | Repeated refusals suspend the credential and freeze withdrawals. Mistakes a customer can cause freeze only that customer. |
| Audit log | Hash-chained: a changed or deleted entry is detected. |

## Regulation

On 21 December 2026 the Hong Kong SFC published a
[circular on virtual asset withdrawals](https://apps.sfc.hk/edistributionWeb/gateway/EN/circular/doc?refNo=26EC88).
It lists weaknesses found at firms. This is how the code relates to them:

| Weakness named by the SFC | In this repository |
|---|---|
| Excessive permissions, e.g. one credential that can add a wallet and withdraw | One scope per credential |
| Vulnerable systems | One dependency (`cryptography`). Patching and hosting stay with you |
| Insecure storage and sharing of credentials | Tokens stored as hashes, with an owner and an expiry date. Your own secret storage stays with you |
| Weak controls on new addresses, amounts and frequency | Hold, limits, cooling-off, second confirmation |
| Late detection and containment | Circuit breaker, chain watcher, automatic freeze |
| Weak oversight of third parties | The signer gate can run at the custodian and a freeze reaches it. Contracts and reviews stay with you |
| Missing or altered logs | Hash-chained audit log |

This mapping is ours and is based on the text of the circular. We could not open its technical appendix, so check it
yourself. Using this code does not make a firm compliant, and nothing here is legal advice.

## Use it

```bash
wdguard keygen                                   # once for the guard, once per approver on their own device
export WDGUARD_KEY=<guard secret>
wdguard init examples/policy.json                # put your approvers' public keys and your limits in it first
wdguard credential backend --scope withdraw --owner platform
wdguard serve                                    # http://127.0.0.1:8090
```

```json
POST /v1/withdrawals                             (scope: withdraw)
{"id": "W1", "customer": "C1", "asset": "USDC", "to": "0x...", "amount": "25000"}

→ {"status": "pending", "claim": {...},
   "blockers": ["cooling off: 86400 s left", "the customer must confirm again", "approvals: 0 of 1"]}
```

An approver checks the claim on their own device and signs it: `wdguard sign withdrawal < claim.json`.
When `blockers` is empty, ask for a permit and hand it to the signer:

```python
from wdguard import SignerGate

gate = SignerGate("example", "hot-1", GUARD_PUBLIC_KEY, APPROVERS, {
    "USDC": {"chain_id": 8453, "contract": "0x8335...2913", "auto_max": 10_000 * 10**6,
             "auto_daily_max": 50_000 * 10**6, "approvals": 1, "daily_max": 400_000 * 10**6, "max_fee": 10**16},
}, path="gate.db", frozen=ask_guard)             # ask_guard: GET /v1/frozen; if it fails, nothing is signed

gate.check(envelope, unsigned_tx)                # raises Refused, otherwise sign exactly these bytes
```

All endpoints are listed at the top of [`wdguard/api.py`](wdguard/api.py). Trust assumptions and known limits are in
[SECURITY.md](SECURITY.md).

## Before production

- **Get an independent security audit.** This is a reference implementation. Only we have reviewed it.
- Run the guard and the signer gate on different hosts, under different administrators.
- Put TLS and a network allowlist in front of the API. It listens on localhost by default.
- Connect the chain watcher (`POST /v1/outflows`) to your own node and send alerts to an on-call phone.
- USD prices are fixed numbers in the policy. Volatile assets need regular updates or a wide margin.
- Only EVM native coins and ERC-20 transfers are supported. Bitcoin, Solana and Tron need their own decoders.
- Copy the head of the audit chain to a separate system: someone who can rewrite the whole database can rebuild it.
- SQLite suits one server. Move `store.py` to Postgres for more.

## Tests

```bash
python -m unittest discover -s tests -v
```

48 tests cover the decoder (including a byte flip and a cut at every position), every rule above, parallel requests,
the signer gate, the HTTP API and the drill. CI runs them on Python 3.10–3.13.

## Related

- [aml-transaction-monitor](https://github.com/finchain-solutions/aml-transaction-monitor) · screening and monitoring of payments
- [stablecoin-payment-gateway](https://github.com/finchain-solutions/stablecoin-payment-gateway) · accept USDC and USDT
- [rwa-fund-kit](https://github.com/finchain-solutions/rwa-fund-kit) · smart contracts for a tokenised fund

## Built by FinChain Solutions

Payments, fintech, blockchain and compliance engineering: [finchain-solutions.com](https://finchain-solutions.com)

MIT licensed.
