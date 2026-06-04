import fs from "node:fs";
import path from "node:path";

const DATA_DIR = path.resolve("data");

export function dataPath(file: string): string {
  return path.join(DATA_DIR, file);
}

export function readJsonFile<T>(file: string): T | null {
  try {
    const p = dataPath(file);
    if (!fs.existsSync(p)) return null;
    return JSON.parse(fs.readFileSync(p, "utf8")) as T;
  } catch {
    return null;
  }
}

export function writeJsonFile(file: string, data: unknown): void {
  fs.mkdirSync(DATA_DIR, { recursive: true });
  fs.writeFileSync(dataPath(file), JSON.stringify(data, null, 2));
}

export function fileExists(file: string): boolean {
  return fs.existsSync(dataPath(file));
}
