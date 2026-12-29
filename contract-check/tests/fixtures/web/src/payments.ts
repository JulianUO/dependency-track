export const load = (id: string) => fetch(`/api/payments/${id}`);
export const remove = (id: string) => api.delete(`/api/payments/${id}`);
