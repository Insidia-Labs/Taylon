const DB_PASSWORD = process.env.DB_PASSWORD;
const passwordField = "password";

export const config = { apiKeyHeader: "X-Api-Key", token: "", DB_PASSWORD, passwordField };

export const request = fetch("/api/me", { credentials: "include" });
export const QWEN_TOKEN_PLAN_MODEL = "qwen-plus-2025-01-25";
