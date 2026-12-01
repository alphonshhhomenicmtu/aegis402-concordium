import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";

/**
 * Returns true when `persistencePath` refers to an on-disk file path rather than
 * in-memory mode (`undefined`, empty string, or `":memory:"`).
 */
export function isDiskPersistencePath(persistencePath?: string): persistencePath is string {
  if (typeof persistencePath !== "string") return false;
  const trimmed = persistencePath.trim();
  return trimmed.length > 0 && trimmed !== ":memory:";
}

/**
 * Atomically writes a JSON payload to disk using a sibling temp file + `fs.renameSync`.
 * Guarantees readers never observe a truncated or partially written state file on crash.
 */
export function writeJsonAtomicSync(filePath: string, data: unknown): void {
  const resolved = path.resolve(filePath);
  const dir = path.dirname(resolved);
  fs.mkdirSync(dir, { recursive: true });
  const tmpPath = path.join(
    dir,
    `.${path.basename(resolved)}.tmp.${process.pid}.${crypto.randomBytes(6).toString("hex")}`,
  );
  const payload = `${JSON.stringify(data, null, 2)}\n`;
  try {
    fs.writeFileSync(tmpPath, payload, { encoding: "utf8", mode: 0o600 });
    fs.renameSync(tmpPath, resolved);
  } catch (err) {
    try {
      if (fs.existsSync(tmpPath)) {
        fs.unlinkSync(tmpPath);
      }
    } catch {
      // Ignore cleanup failure when propagating original I/O error
    }
    throw err;
  }
}

/**
 * Reads and parses a JSON file if it exists on disk, or returns `null` if absent.
 * Fails loudly if the file exists but contains corrupt/unparseable JSON.
 */
export function readJsonIfExistsSync<T>(filePath: string): T | null {
  const resolved = path.resolve(filePath);
  if (!fs.existsSync(resolved)) {
    return null;
  }
  const raw = fs.readFileSync(resolved, "utf8");
  return JSON.parse(raw) as T;
}

/**
 * Appends a single canonical JSON line to a JSONL file on disk, creating parent directories.
 */
export function appendJsonLineSync(filePath: string, record: unknown): void {
  const resolved = path.resolve(filePath);
  fs.mkdirSync(path.dirname(resolved), { recursive: true });
  fs.appendFileSync(resolved, `${JSON.stringify(record)}\n`, { encoding: "utf8", mode: 0o600 });
}

/**
 * Reads all non-empty lines from a JSONL file if it exists, or returns `null` if absent.
 * Fails loudly if any non-empty line contains invalid JSON.
 */
export function readJsonLinesIfExistsSync<T>(filePath: string): T[] | null {
  const resolved = path.resolve(filePath);
  if (!fs.existsSync(resolved)) {
    return null;
  }
  const raw = fs.readFileSync(resolved, "utf8");
  const lines = raw
    .split(/\r?\n/)
    .map((line) => line.trim())
    .filter((line) => line.length > 0);
  return lines.map((line) => JSON.parse(line) as T);
}
