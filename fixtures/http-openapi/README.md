# http-openapi fixture

Positive/negative Phase 2 bridge fixture.

- `backend/app.py` defines GET `/orders/{order_id}` and POST `/orders` route
  decorators plus an unrelated `/health` route.
- `frontend/client.ts` calls GET `/orders/${id}` and POST `/orders`, plus a
  method-mismatched GET `/orders` call that must stay a `candidate`.
- `shared/openapi.json` documents both operations.
- No unrelated `/health` client call exists, so it must not become a bridge.
