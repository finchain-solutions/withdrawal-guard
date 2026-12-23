"""Command line: drill, keygen, init, credential, sign, serve, audit-verify."""
import argparse
import json
import logging
import os
import sys

from . import drill
from .api import make_server
from .crypto import Key, sign_statement
from .guard import SCOPES, Guard
from .policy import Policy, PolicyError
from .store import Store


def _guard(args, policy=None) -> Guard:
    secret = os.environ.get("WDGUARD_KEY", "")
    if len(secret) != 64:
        raise PolicyError("set WDGUARD_KEY to the guard's secret key (wdguard keygen)")
    return Guard(Store(args.db), Key(secret), policy)


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="wdguard", description=__doc__)
    sub = ap.add_subparsers(dest="cmd", required=True)
    sub.add_parser("drill", help="play ten attacks against a throwaway guard and signer")
    sub.add_parser("keygen", help="create an Ed25519 key pair for the guard or an approver")
    p = sub.add_parser("init", help="create the database from a policy file")
    p.add_argument("policy")
    p = sub.add_parser("credential", help="create an API credential; the token is shown once")
    p.add_argument("name")
    p.add_argument("--scope", required=True, choices=SCOPES)
    p.add_argument("--owner", required=True)
    p.add_argument("--days", type=int, default=90)
    p = sub.add_parser("sign", help="approver: read a claim from stdin, show it, sign with WDGUARD_APPROVER_KEY")
    p.add_argument("kind", choices=("withdrawal", "unfreeze", "policy"))
    p = sub.add_parser("serve", help="run the HTTP API")
    p.add_argument("--host", default="127.0.0.1")
    p.add_argument("--port", type=int, default=8090)
    sub.add_parser("audit-verify", help="check the hash chain of the audit log")
    for name in ("init", "credential", "serve", "audit-verify"):
        sub.choices[name].add_argument("--db", default="wdguard.db")
    args = ap.parse_args(argv)
    try:
        return _run(args)
    except (PolicyError, OSError, ValueError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1


def _run(args) -> int:
    if args.cmd == "drill":
        return 0 if drill.run() else 1
    if args.cmd == "keygen":
        k = Key()
        print(f"secret={k.secret}\npublic={k.public}")
    elif args.cmd == "init":
        with open(args.policy, encoding="utf-8") as f:
            g = _guard(args, Policy(json.load(f)))
        print(f"policy {g.policy.hash}\nguard public key {g.key.public}")
    elif args.cmd == "credential":
        print(_guard(args).add_credential(args.name, args.scope, args.owner, args.days))
    elif args.cmd == "sign":
        secret = os.environ.get("WDGUARD_APPROVER_KEY", "")
        if len(secret) != 64:
            raise PolicyError("set WDGUARD_APPROVER_KEY to the approver's secret key")
        claim = json.load(sys.stdin)
        print(json.dumps(claim, indent=2), file=sys.stderr)
        print(sign_statement(Key(secret), args.kind, claim))
    elif args.cmd == "serve":
        logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")
        server = make_server(_guard(args), args.host, args.port)
        print(f"wdguard on http://{args.host}:{args.port}")
        try:
            server.serve_forever()
        except KeyboardInterrupt:
            server.server_close()
    else:
        result = Store(args.db).verify_audit()
        print(json.dumps(result))
        return 0 if result["ok"] else 1
    return 0
