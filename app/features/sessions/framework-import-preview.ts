import { isCustomFrameworkKey, type FrameworkImportInput } from "../../../apps/web/api/framework-coverage";

export const maxFrameworkBytes = 512 * 1024;
const identifier = /^[A-Za-z0-9][A-Za-z0-9._:-]{0,63}$/;
const printable = /^[\p{L}\p{M}\p{N}\p{P}\p{S} ]+$/u;

function fields(value: unknown, keys: string[], label: string): Record<string, unknown> {
  if (!value || typeof value !== "object" || Array.isArray(value)
    || keys.some(key => !Object.hasOwn(value, key)) || Object.keys(value).length !== keys.length) {
    throw new Error(`${label} must contain exactly these fields: ${keys.join(", ")}.`);
  }
  return value as Record<string, unknown>;
}

function label(value: unknown, field: string, max: number): string {
  if (typeof value !== "string" || Array.from(value).length > max || value.trim() !== value || !printable.test(value)) {
    throw new Error(`Use 1–${max} printable characters for ${field}, without leading or trailing spaces.`);
  }
  return value;
}

function reference(value: unknown, field: string): string {
  if (typeof value !== "string" || !identifier.test(value)) {
    throw new Error(`${field} must start with a letter or digit. Use up to 64 letters, digits, dots, underscores, colons or hyphens.`);
  }
  return value;
}

function sourceURL(value: unknown) {
  const message = "Use an HTTPS source URL of up to 2,048 bytes, without login details.";
  if (typeof value !== "string" || /[\s\\]/u.test(value) || !/^https:\/\//i.test(value) || new TextEncoder().encode(value).length > 2048) throw new Error(message);
  let url: URL;
  try { url = new URL(value); }
  catch { throw new Error(message); }
  if (url.protocol !== "https:" || !url.hostname || url.username || url.password || /^https:\/\/[^/?#]*@/i.test(value)) throw new Error(message);
  return value;
}

export function previewFramework(text: string): FrameworkImportInput {
  if (new TextEncoder().encode(text).length > maxFrameworkBytes) throw new Error("Choose a JSON file up to 512 KiB.");
  let raw: unknown;
  try { raw = JSON.parse(text); }
  catch { throw new Error("The file contains invalid JSON. Check it against the template."); }
  const frameworkKeys = ["key", "name", "edition", "source_url", "license", "controls"];
  const input = fields(raw, frameworkKeys, "The framework");
  if (typeof input.key !== "string" || !isCustomFrameworkKey(input.key)) {
    throw new Error("Start the framework key with custom_ and a lowercase letter, followed by up to 39 lowercase letters, digits or underscores.");
  }
  const name = label(input.name, "name", 120);
  const edition = reference(input.edition, "The edition");
  const source_url = sourceURL(input.source_url);
  const license = label(input.license, "license", 160);
  if (!Array.isArray(input.controls) || !input.controls.length || input.controls.length > 1000) {
    throw new Error("Include 1–1,000 controls with distinct IDs.");
  }
  const ids = new Set<string>();
  const controls = input.controls.map((row: unknown, index: number) => {
    const control = fields(row, ["id", "title"], `Control ${index + 1}`);
    const id = reference(control.id, `Control ${index + 1} ID`);
    if (ids.has(id)) throw new Error(`Control ID ${id} appears more than once.`);
    ids.add(id);
    return { id, title: label(control.title, `control ${id}'s title`, 240) };
  });
  // JSON.parse keeps only the last occurrence of each key. Count every key
  // token in the original, syntactically valid file before sending its preview.
  let propertyCount = 0;
  for (const token of text.matchAll(/"(?:[^"\\]|\\.)*"\s*(:)?/g)) if (token[1]) propertyCount++;
  if (propertyCount !== frameworkKeys.length + controls.length * 2) throw new Error("Each JSON field must appear only once.");
  return { key: input.key, name, edition, source_url, license, controls };
}
