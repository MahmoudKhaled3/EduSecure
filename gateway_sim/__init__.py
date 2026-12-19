"""gateway_sim — separate process simulating a hosted payment provider.

Run: python -m gateway_sim.gateway   (config: gateway_sim/.env from setup.py)

Key separation (docs/key_plan.md): the gateway receives ONLY the derived
webhook HMAC key (GATEWAY_WEBHOOK_KEY, HKDF label "webhook-v1") — it never
sees EDUSEC_ROOT_SECRET, so compromising the gateway cannot forge sessions.

Flow: app -> /api/create-order (HMAC-signed); simulate buttons -> app ->
/api/pay (HMAC-signed); gateway -> app /webhook (HMAC-signed over RAW bytes).
The simulate buttons never change EduSecure order state themselves.

Status: implemented (Phase 5).
"""
