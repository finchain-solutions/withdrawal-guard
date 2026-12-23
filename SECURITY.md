# Security model

**Status:** reviewed only by its authors. No independent audit.

## Who is trusted with what

| Compromised | The thief can | The thief cannot |
|---|---|---|
| `withdraw` credential | Withdraw a customer's money to that customer's own approved addresses, within limits | Choose a new address, change limits |
| `address` credential | Add an address, which starts a hold and an audit record | Withdraw |
| `withdraw` + `address` | After the hold, withdraw amounts below the approval tier, within limits. **Notify customers about new addresses** so they can object during the hold | Take large amounts without people |
| One approver key | Give one signature | Reach a quorum of two |
| `admin` credential | Submit changes others have signed; freeze | Change policy or lift a freeze alone |
| `watch` credential | Freeze, suspend credentials, cancel withdrawals (denial of service), report a false outflow | Move money or lift a freeze |
| Guard host and key | Get transfers without human approval signed, up to the signer's `auto_max` and `auto_daily_max` | Pass the signer's caps or forge people's signatures |
| Signer host or wallet key | **Everything in that wallet** | |

`confirm` is only as strong as the channel behind it. Use one the customer's normal session cannot reach.

## Decisions worth knowing

- **Fail closed.** A transaction that cannot be fully decoded is refused. If the signer cannot ask the guard about a
  freeze, it does not sign.
- **A refusal is rolled back first and recorded second**, so an attack leaves a trace even though the work is undone.
- **A permitted withdrawal cannot be cancelled**, because its transaction may already be on its way. Freeze the wallet
  and replace the nonce by hand.
- **Policy changes always wait**, also when they make limits tighter. To stop at once, use a freeze.
- **`GET /v1/frozen` is public** and shows only true or false.
- **Credentials are created only on the guard host.** Whoever administers that host can create any credential.

## Known limits

- Theft in small amounts over many days stays under the 24-hour sums. Watch trends in your monitoring.
- The look-alike check covers the first and last four hex characters among one customer's addresses.
- Failed transactions use up a nonce but move no money. The watcher will report them as a mismatch, which freezes.

## Reporting a problem

Please do not open a public issue. Contact us through [finchain-solutions.com](https://finchain-solutions.com).
