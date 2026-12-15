export async function loadOrder(id: string): Promise<unknown> {
  return fetch(`/orders/${id}`);
}

export function createOrder(body: unknown): Promise<unknown> {
  return axios.post('/orders', body);
}

export function wrongMethod(): Promise<unknown> {
  return fetch('/orders');
}
