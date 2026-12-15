from shop.v1 import orders_pb2_grpc


class OrderServiceServicer(orders_pb2_grpc.OrderServiceServicer):
    def GetOrder(self, request, context):
        return {"id": request.id}

    def CancelOrder(self, request, context):
        return {"cancelled": True}
