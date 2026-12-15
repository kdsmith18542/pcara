// package: shop.v1
const client = new OrderServiceClient('localhost:50051');

export function loadOrder(id: string) {
  return client.getOrder({ id });
}
