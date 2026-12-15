using Inventory.V1;

public class InventoryService : Inventory.V1.InventoryService.InventoryServiceBase
{
    public override async Task<Item> ReserveItem(ReserveItemRequest request, ServerCallContext context)
    {
        return new Item();
    }
}
