from .models import Order


def create_order(order_id: str) -> Order:
    return Order(order_id=order_id, status="pending")
