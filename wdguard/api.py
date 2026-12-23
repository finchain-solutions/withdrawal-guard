"""HTTP API (standard library). Every credential has exactly one scope.

withdraw  POST /v1/withdrawals   POST /v1/withdrawals/{id}/permit
address   POST /v1/addresses     POST /v1/addresses/remove
confirm   POST /v1/withdrawals/{id}/confirm
approve   POST /v1/withdrawals/{id}/approve
watch     POST /v1/outflows      POST /v1/credentials/{name}/suspend
admin     POST /v1/unfreeze      POST /v1/policy/propose   POST /v1/policy/activate
several   GET /v1/withdrawals/{id}   POST /v1/withdrawals/{id}/cancel   POST /v1/freeze   POST /v1/policy/cancel
public    GET /health            GET /v1/frozen
"""
import json
import logging
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlsplit

from .guard import Denied, Guard
from .policy import PolicyError

log = logging.getLogger(__name__)
MAX_BODY = 200_000


def build_handler(guard: Guard):
    def act(path, token, d):
        """Map a POST to a guard call. The guard checks the credential, not this function."""
        if len(path) == 3 and path[0] == "withdrawals":
            id, verb = path[1], path[2]
            if verb == "permit":
                return guard.permit(token, id, d["wallet"], d["unsigned_tx"])
            if verb == "confirm":
                return guard.confirm(token, id)
            if verb == "approve":
                return guard.approve(token, id, d["approver"], d["signature"])
            if verb == "cancel":
                return guard.cancel(token, id, d.get("reason", ""))
        if len(path) == 3 and path[0] == "credentials" and path[2] == "suspend":
            return guard.suspend_credential(token, path[1], d["reason"])
        table = {
            "withdrawals": lambda: guard.create(token, d["id"], d["customer"], d["asset"], d["to"], d["amount"]),
            "addresses": lambda: guard.add_address(token, d["customer"], d["address"]),
            "addresses/remove": lambda: guard.remove_address(token, d["customer"], d["address"]),
            "outflows": lambda: guard.observe(token, d["tx_hash"], d["wallet"], d["chain_id"], d["nonce"],
                                              d["contract"], d["to"], d["units"]),
            "freeze": lambda: {"id": guard.freeze(token, d["scope"], d["reason"])},
            "unfreeze": lambda: guard.unfreeze(token, d["id"], d["evidence"], d["approvals"]),
            "policy/propose": lambda: guard.propose_policy(token, d["policy"], d["approvals"]),
            "policy/activate": lambda: {"hash": guard.activate_policy(token)},
            "policy/cancel": lambda: guard.cancel_policy(token),
        }
        fn = table.get("/".join(path))
        if fn is None:
            raise Denied("not found", 404)
        return fn()

    class Handler(BaseHTTPRequestHandler):
        server_version = "wdguard"
        sys_version = ""
        timeout = 15

        def log_message(self, fmt, *args):
            log.info("%s %s", self.address_string(), fmt % args)

        def _send(self, status, body):
            data = json.dumps(body, ensure_ascii=False).encode()
            self.send_response(status)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(data)))
            self.send_header("Cache-Control", "no-store")
            self.end_headers()
            self.wfile.write(data)

        def _run(self, fn):
            try:
                body = fn()
                return self._send(200, {"ok": True} if body is None else body)
            except Denied as exc:
                return self._send(exc.status, {"error": str(exc), "blockers": exc.blockers})
            except PolicyError as exc:
                return self._send(400, {"error": str(exc)})
            except (KeyError, TypeError, ValueError, AttributeError) as exc:
                return self._send(400, {"error": f"bad request: {type(exc).__name__}"})
            except Exception:
                log.exception("internal error")
                return self._send(500, {"error": "internal error"})

        def _token(self):
            header = self.headers.get("Authorization", "")
            return header[7:] if header.startswith("Bearer ") else ""

        def do_GET(self):
            path = urlsplit(self.path).path.strip("/").split("/")
            if path == ["health"]:
                return self._send(200, {"ok": True})
            if path == ["v1", "frozen"]:  # for SignerGate(frozen=...); no details for strangers
                return self._run(lambda: {"frozen": bool(guard.freezes())})
            if len(path) == 3 and path[:2] == ["v1", "withdrawals"]:
                return self._run(lambda: guard.get(self._token(), path[2]))
            return self._send(404, {"error": "not found"})

        def do_POST(self):
            try:
                length = int(self.headers.get("Content-Length") or 0)
                if not 0 <= length <= MAX_BODY:
                    return self._send(413, {"error": "body too large"})
                data = json.loads(self.rfile.read(length) or b"{}")
                if not isinstance(data, dict):
                    raise ValueError
            except (ValueError, RecursionError):
                return self._send(400, {"error": "the body must be a JSON object"})
            path = urlsplit(self.path).path.strip("/").split("/")
            if path[0] != "v1":
                return self._send(404, {"error": "not found"})
            return self._run(lambda: act(path[1:], self._token(), data))

    return Handler


def make_server(guard: Guard, host: str, port: int) -> ThreadingHTTPServer:
    return ThreadingHTTPServer((host, port), build_handler(guard))
