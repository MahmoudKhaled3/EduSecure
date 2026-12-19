"""Payment webhook handler (Phase 5) — the ONLY route that can move an order
to `paid` and create the enrollment.

Order of operations (hard requirements):
  1. read the RAW request bytes; verify HMAC-SHA256(key, "{ts}." + raw) in
     constant time BEFORE any JSON parsing;
  2. reject timestamps too old AND too far in the future (±5 minutes);
  3. only then parse JSON and validate fields;
  4. amount and currency are compared against the STORED order — never taken
     from the webhook payload;
  5. one transaction: event_id insert (UNIQUE — replays die here), atomic
     pending->paid UPDATE with a rowcount guard, enrollment creation; single
     commit.
"""
from __future__ import annotations

import json
import sqlite3
import time

from flask import Blueprint, abort, current_app, jsonify

from .. import models
from crypto import webhook as wire

bp = Blueprint("webhook", __name__)


@bp.post("/webhook")
def webhook():
    raw = request_bytes()
    key = current_app.extensions["webhook_key"]
    timestamp = request_headers().get("X-GW-Timestamp", "")
    signature = request_headers().get("X-GW-Signature", "")

    if not wire.timestamp_fresh(timestamp):
        abort(400, description="invalid timestamp")
    if not wire.verify_message(key, timestamp, raw, signature):
        abort(400, description="invalid signature")

    # signature verified over the raw bytes — only NOW parse the JSON
    try:
        data = json.loads(raw)
    except (ValueError, UnicodeDecodeError):
        abort(400, description="invalid JSON")
    if not isinstance(data, dict):
        abort(400, description="invalid JSON")

    event_id = data.get("event_id")
    event = data.get("event")
    ref = data.get("gateway_order_ref")
    amount = data.get("amount_piasters")
    currency = data.get("currency")
    if not all(isinstance(v, str) and v for v in (event_id, event, ref, currency)):
        abort(400, description="invalid fields")
    if not isinstance(amount, int) or isinstance(amount, bool):
        abort(400, description="invalid fields")

    db = models.get_db()
    order = db.execute(
        "SELECT * FROM orders WHERE gateway_order_ref = ?", (ref,)
    ).fetchone()
    if order is None:
        abort(400, description="unknown order")

    # amount/currency are checked against the STORED order, not trusted from payload
    if amount != order["amount_piasters"] or currency != order["currency"]:
        abort(400, description="amount/currency mismatch")

    # one transaction: dedup event -> atomic pending->paid -> enrollment
    try:
        db.execute(
            "INSERT INTO webhook_events (event_id, order_id, event, received_at) "
            "VALUES (?, ?, ?, ?)",
            (event_id, order["id"], event, time.time()),
        )
        if event == "payment.succeeded":
            cur = db.execute(
                "UPDATE orders SET status = 'paid' WHERE id = ? AND status = 'pending'",
                (order["id"],),
            )
            if cur.rowcount == 0:
                # already paid: ignore (rowcount guard), nothing partially applied
                db.rollback()
                return jsonify({"status": "already-processed"}), 200
            db.execute(
                "INSERT OR IGNORE INTO enrollments (user_id, course_id, created_at) "
                "VALUES (?, ?, ?)",
                (order["user_id"], order["course_id"], time.time()),
            )
        db.commit()
    except sqlite3.IntegrityError:
        db.rollback()  # duplicate event_id — idempotent redelivery, no state change
        return jsonify({"status": "duplicate"}), 200
    return jsonify({"status": "ok"}), 200


def request_bytes() -> bytes:
    """Raw body access is isolated here to document the ordering requirement."""
    from flask import request

    return request.get_data(cache=False)


def request_headers() -> dict:
    from flask import request

    return request.headers
