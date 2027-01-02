"""Simple usage example for avow.VoicePasskeyClient (Python).

Set VOICE_PASSKEY_BASE_URL (and optionally VOICE_PASSKEY_API_KEY) to run against your
own server/staging URL. If unset, this script spins up a local in-memory mock server
on 127.0.0.1 so you can try the full flow offline.

    python examples/voice-passkey-client/demo.py
"""
from __future__ import annotations

import json
import os
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from avow import VoicePasskeyClient, compute_assurance


def _start_local_mock():
    enrolled = set()
    seq = {"n": 0}

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, fmt, *args):
            pass

        def _json(self, code, obj):
            body = json.dumps(obj).encode("utf-8")
            self.send_response(code)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def do_GET(self):
            from urllib.parse import parse_qs, urlsplit
            qs = parse_qs(urlsplit(self.path).query)
            key = (qs.get("client_id", [""])[0], qs.get("caller_ref", [""])[0])
            self._json(200, {"ok": True, "enrolled": key in enrolled, "locked": False, "failed_attempts": 0})

        def do_POST(self):
            n = int(self.headers.get("Content-Length") or 0)
            body = json.loads(self.rfile.read(n).decode("utf-8")) if n else {}
            key = (body.get("client_id", ""), body.get("caller_ref", ""))
            if self.path.endswith("/enrol"):
                enrolled.add(key)
                return self._json(200, {"ok": True, "enrolled": True, "status": "enrolled"})
            if self.path.endswith("/revoke"):
                existed = key in enrolled
                enrolled.discard(key)
                return self._json(200, {"ok": True, "revoked": existed})
            if self.path.endswith("/verify"):
                if key not in enrolled:
                    return self._json(200, {"ok": False, "match": False, "code": "not_enrolled", "message": "Not enrolled"})
                seq["n"] += 1
                amr = body.get("amr") or ["voice"]
                return self._json(200, {
                    "ok": True,
                    "match": True,
                    "score": 0.94,
                    "proof": {
                        "amr": amr,
                        "assurance": compute_assurance(amr),
                        "auth_ref": f"vp-example-{seq['n']:04d}",
                        "auth_at": int(time.time()),
                    },
                })
            return self._json(404, {"ok": False, "code": "not_found"})

    srv = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    srv.daemon_threads = True
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv, f"http://127.0.0.1:{srv.server_address[1]}"


def main() -> None:
    base_url = os.environ.get("VOICE_PASSKEY_BASE_URL", "").strip()
    mock = None
    if not base_url:
        mock, base_url = _start_local_mock()
        print(f"(VOICE_PASSKEY_BASE_URL not set — using local mock server at {base_url})")

    try:
        client = VoicePasskeyClient(base_url, api_key=os.getenv("VOICE_PASSKEY_API_KEY"))
        cid, caller = "clinic-demo", "+15550100"

        print("1. Status (before enrol):", client.status(cid, caller))
        print("2. Enrol:                ", client.enrol(cid, caller))
        vr = client.verify(cid, caller, amr=["voice", "passcode"], required_amr=("voice", "passcode"), min_assurance="high")
        print("3. Verify (MFA proof):   ", vr.proof.to_detail() if vr.proof else vr)
        print("4. Revoke:               ", client.revoke(cid, caller))
        print("5. Status (after revoke):", client.status(cid, caller))
    finally:
        if mock:
            mock.shutdown()
            mock.server_close()


if __name__ == "__main__":
    main()
