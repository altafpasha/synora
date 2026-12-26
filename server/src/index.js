import path from "node:path";
import { buildApp } from "./app.js";

const apiKey = process.env.SYNORA_API_KEY || "";
const dataDir = process.env.SYNORA_DATA_DIR || path.resolve(process.cwd(), "data");
const publicUrl = process.env.SYNORA_PUBLIC_URL || "";
const dbDriver = process.env.SYNORA_DB_DRIVER === "couchdb" ? "couchdb" : "sqlite";
const port = Number(process.env.PORT || 3000);

const app = await buildApp({
  apiKey,
  dataDir,
  publicUrl,
  dbDriver,
  couchdbUrl: process.env.COUCHDB_URL,
  couchdbUser: process.env.COUCHDB_USER,
  couchdbPassword: process.env.COUCHDB_PASSWORD,
  couchdbDb: process.env.COUCHDB_DB,
});

const shutdown = async () => {
  await app.close();
  process.exit(0);
};

process.on("SIGINT", shutdown);
process.on("SIGTERM", shutdown);

await app.listen({ host: "0.0.0.0", port });
