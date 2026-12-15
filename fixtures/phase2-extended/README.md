# phase2-extended fixture

Integration fixture covering all Phase 2 bridge families after P2 completion:

- **HTTP + YAML OpenAPI:** `shared/openapi.yaml` ↔ Python FastAPI routes in
  `backend/app.py` ↔ `frontend/client.ts` fetch/axios calls.
- **Message queue:** Kafka producer `inventory.updated` in `backend/app.py` ↔
  KafkaJS consumer in `worker/consumer.ts`.
- **Shared config:** `shared/config.json` keys looked up by Python and
  TypeScript consumers.
- **Generated code:** `frontend/generated/client.ts` (from OpenAPI YAML) and
  `frontend/generated/inventory.pb.ts` (from proto) carry explicit markers and
  schema references.
- **gRPC with non-Python servers:** `proto/inventory.proto` correlates with Go,
  C# and JavaScript server implementations plus a TypeScript client.
- **C-ABI FFI:** `native/calc.h` matches Python ctypes consumer
  `python/bindings.py`; the unused header symbol must not bridge.
