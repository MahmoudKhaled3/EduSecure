"""Server-to-server client for gateway_sim (Phase 5).

The app calls the gateway's API with the SAME HMAC wire format the gateway
uses for webhooks (crypto/webhook.py): signature over f"{ts}." + raw bytes.
The shared key is the derived webhook key (label "webhook-v1") — the gateway
holds the derived key only, never the root secret.
"""
from __future__ import annotations

import json
import time
import urllib.error
import urllib.request

from crypto import webhook as wire


def _call(url: str, key: bytes, payload: dict, timeout: int = 10) -> tuple[bool, int | None]:
    # bandit B310 accepted-with-justification: URLs are operator configuration
    # (.env), never user input; the scheme is validated here before any open.
    if not url.startswith(("http://", "https://")):
        raise ValueError("gateway URL scheme must be http:// or https://")
    body = json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    timestamp = str(int(time.time()))
    req = urllib.request.Request(
        url, data=body, headers=wire.headers_for(key, timestamp, body), method="POST"
    )
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            return True, resp.status
    except urllib.error.HTTPError as exc:
        return False, exc.code
    except urllib.error.URLError:
        return False, None


def create_order(settings, key: bytes, gateway_order_ref: str, amount_piasters: int, currency: str):
    """Register the order with the gateway before showing the checkout page."""
    return _call(
        settings.gateway_base_url.rstrip("/") + "/api/create-order",
        key,
        {
            "gateway_order_ref": gateway_order_ref,
            "amount_piasters": amount_piasters,
            "currency": currency,
        },
    )


def pay(settings, key: bytes, gateway_order_ref: str, outcome: str):
    """Ask the gateway to process the simulated payment; the gateway then
    notifies the app via the signed webhook. This NEVER mutates order state."""
    return _call(
        settings.gateway_base_url.rstrip("/") + "/api/pay",
        key,
        {"gateway_order_ref": gateway_order_ref, "outcome": outcome},
    )
