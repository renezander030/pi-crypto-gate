// Replace private material with a complete, owner-only file. An existing
// destination's broader permissions must never carry over to its replacement.
import { mkdirSync, writeFileSync, renameSync, unlinkSync } from "node:fs";
import { dirname, basename, join } from "node:path";
import { randomUUID } from "node:crypto";

export function writePrivateFile(path, contents) {
  mkdirSync(dirname(path), { recursive: true });
  const temporary = join(dirname(path), `.${basename(path)}.${randomUUID()}.tmp`);
  try {
    writeFileSync(temporary, contents, { flag: "wx", mode: 0o600 });
    renameSync(temporary, path);
  } catch (error) {
    if (error.code !== "EEXIST") {
      try { unlinkSync(temporary); } catch {}
    }
    throw error;
  }
  return path;
}
