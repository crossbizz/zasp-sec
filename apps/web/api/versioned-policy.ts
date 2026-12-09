import { APITransportError, requireAPIData } from "./client";
import type { Decoder } from "./decoders";

const noStoreDirectives = new Set(["no-store", "no-transform", "private", "no-cache", "max-age=0", "must-revalidate", "proxy-revalidate"]);
const compressionCodings = new Set(["gzip", "br", "deflate", "zstd"]);

export function readVersionedPolicy<T extends { environment_id: string; version: number }>(
  result: { data?: unknown; error?: unknown; response: Response },
  decode: Decoder<T>,
  environmentID?: string,
): T {
  const policy = requireAPIData(result, decode);
  if (environmentID !== undefined && policy.environment_id !== environmentID) {
    throw new APITransportError("invalid_response", "Policy returned a different environment");
  }

  const cache = result.response.headers.get("Cache-Control")?.split(",").map(value => value.trim().toLowerCase());
  const encodings = result.response.headers.get("Content-Encoding")?.split(",").map(value => value.trim().toLowerCase());
  const expected = `"${policy.version}"`;
  const etag = result.response.headers.get("ETag");
  // Compression can weaken the HTTP validator without changing the JSON revision.
  // A write still sends the strong precondition derived from that verified revision.
  const compressedMatch = etag === `W/${expected}` && encodings?.every(value => compressionCodings.has(value));
  if ((!compressedMatch && etag !== expected) || !cache?.includes("no-store") || !cache.every(value => noStoreDirectives.has(value))) {
    throw new APITransportError("invalid_response", "Policy returned invalid version metadata");
  }
  return policy;
}
