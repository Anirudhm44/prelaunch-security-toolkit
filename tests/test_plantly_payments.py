"""Check 19 — server-side pricing, coupons, webhook verification & idempotency tests."""
from __future__ import annotations

import json
import time

from .conftest import create_user, http_call, login
from prelaunch_security.plantly.security import make_webhook_signature


def sign(body: bytes, secret: str, ts: str | None = None):
    timestamp = ts or str(int(time.time()))
    return {"Content-Type": "application/json", "X-Payment-Timestamp": timestamp,
            "X-Payment-Signature": make_webhook_signature(body, timestamp, secret)}


def test_server_side_pricing_and_webhook_verification(app):
    base, config = app
    create_user(config, "buyer@example.com")
    cookie, csrf = login(base, "buyer@example.com")
    headers = {"X-CSRF-Token": csrf}
    products = json.loads(http_call(base + "/api/products")[2])["products"]
    product_id = products[0]["id"]
    price_cents = products[0]["price_cents"]

    # Negative quantity and client-supplied price are rejected.
    assert http_call(base + "/api/checkout", "POST",
                     {"product_id": product_id, "quantity": -3}, headers, cookie)[0] == 400
    assert http_call(base + "/api/checkout", "POST",
                     {"product_id": product_id, "quantity": 1, "price_cents": 100}, headers, cookie)[0] == 400

    status, _, body = http_call(base + "/api/checkout", "POST",
                                {"product_id": product_id, "quantity": 2, "coupon": "WELCOME5"}, headers, cookie)
    assert status == 201, body
    order = json.loads(body)["order"]
    expected = price_cents * 2 - 500 * 2
    assert order["total_cents"] == expected
    assert order["status"] == "pending_payment"

    # Reusing the coupon fails atomically.
    assert http_call(base + "/api/checkout", "POST",
                     {"product_id": product_id, "quantity": 1, "coupon": "WELCOME5"}, headers, cookie)[0] == 400

    # Success URL never fulfils an order.
    assert http_call(base + f"/api/checkout/success?order_id={order['id']}")[0] == 200
    status, _, body = http_call(base + f"/api/orders/{order['id']}", cookie=cookie)
    assert json.loads(body)["order"]["status"] == "pending_payment"

    # Unsigned or forged webhook fails.
    event = {"id": "evt_1", "type": "order.paid",
             "data": {"order_id": order["id"], "amount_cents": expected, "currency": "usd"}}
    raw = json.dumps(event).encode()
    assert http_call(base + "/api/webhooks/payment", "POST", raw, {"Content-Type": "application/json"})[0] == 400
    assert http_call(base + "/api/webhooks/payment", "POST", raw,
                     sign(raw, "wrong-" + "x" * 40))[0] == 400
    # Expired timestamp fails replay window.
    assert http_call(base + "/api/webhooks/payment", "POST", raw,
                     sign(raw, config.webhook_secret, ts=str(int(time.time()) - 600)))[0] == 400

    # Amount mismatch fails.
    bad_raw = json.dumps({"id": "evt_bad", "type": "order.paid",
                          "data": {"order_id": order["id"], "amount_cents": 1, "currency": "usd"}}).encode()
    assert http_call(base + "/api/webhooks/payment", "POST", bad_raw, sign(bad_raw, config.webhook_secret))[0] == 400

    # Valid signed webhook fulfils once; duplicate is idempotent.
    assert http_call(base + "/api/webhooks/payment", "POST", raw, sign(raw, config.webhook_secret))[0] == 200
    dup = http_call(base + "/api/webhooks/payment", "POST", raw, sign(raw, config.webhook_secret))
    assert dup[0] == 200 and json.loads(dup[2])["duplicate"] is True
    assert json.loads(http_call(base + f"/api/orders/{order['id']}", cookie=cookie)[2])["order"]["status"] == "paid"


def test_teaching_mode_demonstrates_broken_protections(vulnerable_app):
    """The --vulnerable demo intentionally fails the protections Check 27 tests for."""
    base, _ = vulnerable_app
    assert http_call(base + "/api/plants")[0] == 200  # missing auth
    status, _, _ = http_call(base + "/api/auth/login", "POST",
                             {"email": "x@example.com", "password": "wrong-password"})
    assert status == 401
