import { createHash } from "crypto";

export const digest = (body: string) => createHash("sha256").update(body).digest("hex");
