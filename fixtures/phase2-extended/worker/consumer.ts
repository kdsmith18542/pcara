import { Kafka } from 'kafkajs';

const kafka = new Kafka({ brokers: ['localhost:9092'] });
const consumer = kafka.consumer({ groupId: 'inventory' });

await consumer.subscribe({ topic: 'inventory.updated' });

const databaseUrl = process.env.DATABASE_URL;
const endpoint = settings.inventory.endpoint;
