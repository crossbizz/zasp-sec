export function compactFindingLocation(location: string): string {
  const preview = location.replace(/\b(sha(?:1|256|384|512):)([a-f0-9]{20,})/gi,
    (_, algorithm: string, digest: string) => `${algorithm}${digest.slice(0, 12)}…${digest.slice(-6)}`);
  if (preview.length <= 62) return preview;
  const parts = preview.replace(/^[a-z][a-z\d+.-]*:\/\//i, "").split("/").filter(Boolean);
  const path = parts.length > 2 ? `${preview.startsWith("/") ? "/" : ""}${parts[0]}/…/${parts.at(-1)}` : preview;
  return path.length > 62 ? `${path.slice(0, 36)}…${path.slice(-24)}` : path;
}
