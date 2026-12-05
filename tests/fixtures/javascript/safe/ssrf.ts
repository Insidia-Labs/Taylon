const BASE = "https://api.example.com";

export const user = (id: string) => fetch(`https://api.example.com/users/${id}`);
export const health = () => fetch(BASE + "/health");
