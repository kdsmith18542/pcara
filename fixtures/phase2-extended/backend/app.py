import os

from confluent_kafka import Producer
from fastapi import FastAPI

app = FastAPI()
producer = Producer({})
config = {"inventory.endpoint": "/inventory"}


@app.get("/inventory/{item_id}")
def get_item(item_id: str):
    return {"id": item_id}


@app.post("/inventory")
def create_item():
    producer.produce("inventory.updated")
    return {"status": "created"}


database_url = os.getenv("DATABASE_URL")
endpoint = config.get("inventory.endpoint")
