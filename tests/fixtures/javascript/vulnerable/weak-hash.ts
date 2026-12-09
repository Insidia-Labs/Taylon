import crypto, { createHash } from "node:crypto";

export const etag = (body: string) => crypto.createHash("md5").update(body).digest("hex"); // expect: js/weak-hash
export const legacy = (body: string) => createHash("SHA1").update(body).digest("hex"); // expect: js/weak-hash
