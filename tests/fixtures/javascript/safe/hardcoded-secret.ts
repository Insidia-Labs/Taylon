const DB_PASSWORD = process.env.DB_PASSWORD;
const passwordField = "password";

export const config = { apiKeyHeader: "X-Api-Key", token: "", DB_PASSWORD, passwordField };
