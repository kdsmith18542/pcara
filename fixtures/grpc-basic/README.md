# grpc-basic fixture

Positive/negative Phase 2 Protobuf/gRPC fixture.

- `proto/shop/v1/orders.proto` declares package `shop.v1`, `OrderService.GetOrder`
  and `CancelOrder`, plus an unmatched `DeleteOrder` RPC.
- `backend/service.py` implements the `shop.v1` servicer.
- `frontend/client.ts` calls `OrderServiceClient.getOrder` for package
  `shop.v1`; `CancelOrder`/`DeleteOrder` remain schema/server-only or unmatched.
