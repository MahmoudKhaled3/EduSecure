"""gateway_sim — simulated hosted payment provider (Phase 5).

Runs as a SEPARATE PROCESS:  python -m gateway_sim.gateway

Configuration comes from gateway_sim/.env (written by setup.py):
  GATEWAY_WEBHOOK_KEY  the DERIVED webhook key (hex) — the gateway NEVER
                       receives EDUSEC_ROOT_SECRET (docs/key_plan.md)
  GATEWAY_WEBHOOK_URL  the app's webhook endpoint
  GATEWAY_CA_BUNDLE    the EduSecure root CA cert (for HTTPS webhooks)
  GATEWAY_HOST / GATEWAY_PORT

Flow (hosted-checkout model):
  1. app -> POST /api/create-order  (HMAC-signed) — registers order ref+amount
  2. the student's "simulate" buttons -> app -> POST /api/pay (HMAC-signed)
  3. gateway -> POST {GATEWAY_WEBHOOK_URL} — an HMAC-signed webhook over the
     RAW JSON bytes, exactly like a real provider. The simulate buttons never
     change EduSecure order state themselves; only the app's verified webhook
     handler does.

Honest limitations: order state is held in process memory (a real PSP has its
own database) and the API serves plain HTTP on localhost (a real provider
serves HTTPS with its own certificate) — see docs/limits_and_production.md.

Status: implemented (Phase 5).
"""
from __future__ import annotations

import json
import os
import ssl
import threading
import time
import urllib.error
import urllib.request
import uuid
from pathlib import Path

from flask import Flask, abort, jsonify, request

from crypto import webhook as wire

_LOCK = threading.Lock()
_ORDERS: dict[str, dict] = {}  # gateway_order_ref -> {amount_piasters, currency}


def _env_path() -> Path:
    return Path(__file__).resolve().parent / ".env"


def load_env() -> dict:
    """Parse gateway_sim/.env (plain KEY=VALUE lines)."""
    config = {}
    path = _env_path()
    if path.exists():
        for line in path.read_text(encoding="utf-8").splitlines():
            line = line.strip()
            if line and not line.startswith("#") and "=" in line:
                name, _, value = line.partition("=")
                config[name.strip()] = value.strip()
    return config


def _key() -> bytes:
    return bytes.fromhex(os.environ["GATEWAY_WEBHOOK_KEY"])


def create_gateway(webhook_key_hex: str, webhook_url: str, ca_bundle: str | None = None):
    """Build the gateway Flask app (used by __main__ and by the test suite)."""
    os.environ["GATEWAY_WEBHOOK_KEY"] = webhook_key_hex
    os.environ["GATEWAY_WEBHOOK_URL"] = webhook_url
    os.environ["GATEWAY_CA_BUNDLE"] = ca_bundle or ""

    gw = Flask("gateway_sim")

    def _verify_signed_request():
        """HMAC over RAW bytes + freshness window, BEFORE any JSON parsing."""
        raw = request.get_data(cache=False)
        timestamp = request.headers.get("X-GW-Timestamp", "")
        signature = request.headers.get("X-GW-Signature", "")
        if not wire.timestamp_fresh(timestamp):
            abort(400, description="invalid timestamp")
        if not wire.verify_message(_key(), timestamp, raw, signature):
            abort(400, description="invalid signature")
        try:
            data = json.loads(raw)
        except (ValueError, UnicodeDecodeError):
            abort(400, description="invalid JSON")
        if not isinstance(data, dict):
            abort(400, description="invalid JSON")
        return data

    @gw.post("/api/create-order")
    def create_order():
        data = _verify_signed_request()
        ref = data.get("gateway_order_ref")
        amount = data.get("amount_piasters")
        currency = data.get("currency")
        if not isinstance(ref, str) or not ref:
            abort(400, description="missing order ref")
        if not isinstance(amount, int) or isinstance(amount, bool) or amount <= 0:
            abort(400, description="invalid amount")
        if not isinstance(currency, str) or not currency:
            abort(400, description="invalid currency")
        with _LOCK:
            _ORDERS[ref] = {"amount_piasters": amount, "currency": currency}
        return jsonify({"status": "created"})

    @gw.post("/api/pay")
    def pay():
        data = _verify_signed_request()
        ref = data.get("gateway_order_ref")
        outcome = data.get("outcome")
        if not isinstance(ref, str) or outcome not in ("success", "failure"):
            abort(400, description="invalid payment request")
        with _LOCK:
            order = _ORDERS.get(ref)
        if order is None:
            abort(404, description="unknown order")
        event = "payment.succeeded" if outcome == "success" else "payment.failed"
        delivered = _send_webhook(ref, order["amount_piasters"], order["currency"], event)
        return jsonify({"status": "webhook-delivered", "event": event, "http_status": delivered})

    def _send_webhook(ref: str, amount: int, currency: str, event: str) -> int:
        """Notify the app exactly like a real provider: signed webhook over raw bytes."""
        # bandit B310 accepted-with-justification: GATEWAY_WEBHOOK_URL is operator
        # configuration (gateway_sim/.env), never user input; scheme validated here.
        url = os.environ["GATEWAY_WEBHOOK_URL"]
        if not url.startswith(("http://", "https://")):
            abort(500, description="webhook URL scheme must be http:// or https://")
        payload = {
            "event": event,
            "event_id": uuid.uuid4().hex,
            "gateway_order_ref": ref,
            "amount_piasters": amount,   # the gateway's OWN stored amount
            "currency": currency,
        }
        body = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
        timestamp = str(int(time.time()))
        headers = wire.headers_for(_key(), timestamp, body)
        context = None
        if url.startswith("https:"):
            bundle = os.environ.get("GATEWAY_CA_BUNDLE") or None
            context = ssl.create_default_context(cafile=bundle) if bundle else None
        req = urllib.request.Request(url, data=body, headers=headers, method="POST")
        try:
            with urllib.request.urlopen(req, context=context, timeout=15) as resp:
                return resp.status
        except urllib.error.HTTPError as exc:
            return exc.code  # the app rejected it (e.g. bad timestamp) — report back
        except urllib.error.URLError as exc:
            abort(502, description=f"webhook delivery failed: {exc.reason}")

    return gw


def main() -> None:
    config = load_env()
    missing = [name for name in ("GATEWAY_WEBHOOK_KEY", "GATEWAY_WEBHOOK_URL") if name not in config]
    if missing:
        raise SystemExit(f"gateway_sim/.env is missing: {', '.join(missing)} — run setup.py")
    for name, value in config.items():
        os.environ.setdefault(name, value)
    host = "127.0.0.1"  # the gateway API is localhost-only BY DESIGN (plain HTTP on loopback — see docs/limits_and_production.md)
    port = int(config.get("GATEWAY_PORT", "8444"))
    print(f"gateway_sim on http://{host}:{port} (webhook -> {config['GATEWAY_WEBHOOK_URL']})")
    create_gateway(config["GATEWAY_WEBHOOK_KEY"], config["GATEWAY_WEBHOOK_URL"],
                   config.get("GATEWAY_CA_BUNDLE") or None).run(
        host=host, port=port, debug=False, threaded=True)


if __name__ == "__main__":
    main()
