const inventoryPackage = grpc.loadPackageDefinition(protoLoader.loadSync('inventory.proto'))
const server = new grpc.Server()

server.addService(inventoryPackage.inventory.v1.InventoryService.service, {
  getItem: getItemHandler
})
