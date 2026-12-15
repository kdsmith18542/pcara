from fastapi import FastAPI

app = FastAPI()


@app.get("/orders/{order_id}")
def get_order(order_id: str) -> dict:
    return {"id": order_id}


@app.post("/orders")
def create_order() -> dict:
    return {"status": "created"}


@app.get("/health")
def health() -> dict:
    return {"status": "ok"}
