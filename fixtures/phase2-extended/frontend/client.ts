export const loadItem = (id: string) => fetch(`/inventory/${id}`);

export const createItem = () => axios.post('/inventory', {});
