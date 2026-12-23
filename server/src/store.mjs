import { randomBytes } from "node:crypto";
import { mkdir, readFile, rename, writeFile } from "node:fs/promises";
import path from "node:path";

const dataDir = path.resolve(process.env.ZEIYAN_DATA_DIR || "./data");
const dataFile = path.join(dataDir, "zeiyan-store.json");
let writeQueue = Promise.resolve();

const emptyStore = () => ({ enrollmentCodes: [], devices: [], reports: [] });

async function loadStore() {
  await mkdir(dataDir, { recursive: true, mode: 0o700 });
  try {
    const raw = await readFile(dataFile, "utf8");
    const parsed = JSON.parse(raw);
    if (!parsed || !Array.isArray(parsed.enrollmentCodes) || !Array.isArray(parsed.devices) || !Array.isArray(parsed.reports)) {
      throw new Error("Invalid ZEIYAN store structure");
    }
    return parsed;
  } catch (error) {
    if (error.code === "ENOENT") return emptyStore();
    throw error;
  }
}

async function saveStore(store) {
  await mkdir(dataDir, { recursive: true, mode: 0o700 });
  const temporary = dataFile + "." + randomBytes(6).toString("hex") + ".tmp";
  await writeFile(temporary, JSON.stringify(store, null, 2), { encoding: "utf8", mode: 0o600 });
  await rename(temporary, dataFile);
}

export async function readStore() {
  return loadStore();
}

export function updateStore(mutator) {
  const operation = writeQueue.then(async () => {
    const store = await loadStore();
    const result = await mutator(store);
    await saveStore(store);
    return result;
  });
  writeQueue = operation.catch(() => {});
  return operation;
}

export function sha256(value) {
  return createHash("sha256").update(value, "utf8").digest("hex");
}

import { createHash } from "node:crypto";
