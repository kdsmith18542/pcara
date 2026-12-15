// package: inventory.v1
const client = new InventoryServiceClient('localhost:50051');

export function loadInventory() {
  return client.getItem({});
}
