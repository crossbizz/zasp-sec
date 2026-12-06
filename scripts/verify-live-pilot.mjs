// Offline verification of operator-collected staging evidence.
import { createHash, createPublicKey, verify } from "node:crypto";
import { constants } from "node:fs";
import { open, writeFile } from "node:fs/promises";
import path from "node:path";
import { pathToFileURL } from "node:url";
import { isDeepStrictEqual } from "node:util";
import { verifyBundle } from "../deploy/cli-release/release.mjs";

const evidenceID = /^[A-Za-z0-9][A-Za-z0-9_.:-]{0,127}$/;
const commitID = /^[a-f0-9]{40}$/;
const digest = /^[a-f0-9]{64}$/;
const versionID = /^v(?:0|[1-9]\d{0,7})\.(?:0|[1-9]\d{0,7})\.(?:0|[1-9]\d{0,7})$/;
const domain = Buffer.from("zasp.live-pilot.v1\0");
const managedPackageSchema = "zasp.managed-mcp-package-manifest.v1";
const managedPackageVersion = "v9.0.0";
export const profiles = {
  native_signing: ["darwin_arm64_notarized", "darwin_amd64_notarized", "windows_authenticode", "staged_manifest", "console_download"],
  stytch_login: ["browser_authenticated", "findings_only_received", "review_opened"],
  aws_remediation: ["bedrock_discovered", "iam_discovered", "approval", "change_readback", "rollback_readback"],
  model_gateway: ["authenticated_route", "upstream_response"],
  remote_mcp: ["streamable_http_route", "remote_tool_response"],
  archive: ["encrypted_version_created", "exact_version_expired", "deletion_readback"],
  jamf: ["signed_install", "claude_version", "hook_precedence", "v2_rule", "ticket_pair", "upgrade", "rollback", "retired", "uninstalled"],
};
const managedEndpointEvidence = ["signed_install", "assignment", "managed_settings", "managed_hook_precedence", "client_hook_launch_and_timeout", "certificate_enrollment", "pre_and_post", "monitor", "block_ack", "local_denial", "removal_ack", "offline", "upgrade_repair", "renewal", "retirement", "uninstall"];
const managedDestinationEvidence = ["direct_connection", "destination_recorder", "unchanged_readback", "restored_readback"];
export const managedMCPProfiles = {
  managed_mcp_jamf: managedEndpointEvidence,
  managed_mcp_jamf_destination: managedDestinationEvidence,
  managed_mcp_intune: managedEndpointEvidence,
  managed_mcp_intune_destination: managedDestinationEvidence,
};
const managedFields = ["cohort", "device_ref", "comparison_device_ref", "package_version", "package_sha256", "client_version", "os_version", "os_build", "calls", "block_revision", "removal_revision"];
const managedTransports = ["stdio", "streamable_http"];
const managedCallPhases = ["allowed", "blocked", "restored", "comparison"];
const managedBuilds = {jamf: {version: "26.7.3", build: "25G342"}, intune: {version: "25H2", build: "26200.9974"}};
const managedPlatforms = Object.keys(managedBuilds);
const managedProfileSets = {core: [], "managed-mcp": managedPlatforms, "managed-mcp-jamf": ["jamf"], "managed-mcp-intune": ["intune"]};
const assets = ["zaspctl-darwin-amd64", "zaspctl-darwin-arm64", "zaspctl-linux-amd64", "zaspctl-windows-amd64.exe"];
const common = ["schema", "lane", "profile", "environment", "commit", "observed_at", "evidence"];
const extra = {
  native_signing: ["version", "manifest_sha256"],
  archive: ["version_id", "deleted_version_id", "created_at", "deleted_at"],
  jamf: ["device_ref", "os_build", "harness_build", "hook_latency_ms"],
};
const sha = raw => createHash("sha256").update(raw).digest("hex");

function requireValue(value, reason) {
  if (!value) throw new Error(reason);
}
function fields(value, keys) {
  return value !== null && typeof value === "object" && !Array.isArray(value)
    && isDeepStrictEqual(Object.keys(value).sort(), [...keys].sort());
}
function id(value) {
  return typeof value === "string" && evidenceID.test(value);
}
async function bounded(file) {
  const f = await open(file, constants.O_RDONLY | (constants.O_NOFOLLOW ?? 0) | (constants.O_NONBLOCK ?? 0));
  try {
    const st = await f.stat();
    requireValue(st.isFile() && st.size > 0 && st.size <= 256 * 1024, "Expected a bounded receipt file");
    const data = Buffer.alloc(st.size);
    let offset = 0;
    while (offset < data.length) {
      const {bytesRead} = await f.read(data, offset, data.length - offset, offset);
      requireValue(bytesRead > 0, "Receipt changed while reading");
      offset += bytesRead;
    }
    requireValue((await f.stat()).size === data.length, "Receipt changed while reading");
    return data;
  } finally {
    await f.close();
  }
}
function timestamp(value) {
  requireValue(typeof value === "string" && /^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(?:\.\d{3})?Z$/.test(value), "Expected a UTC timestamp");
  const n = Date.parse(value);
  requireValue(Number.isFinite(n) && new Date(n).toISOString() === (value.includes(".") ? value : value.replace("Z",".000Z")), "Invalid calendar date");
  return n;
}
function publicKey(pem) {
  requireValue(typeof pem === "string" && pem.startsWith("-----BEGIN PUBLIC KEY-----") && !pem.includes("PRIVATE KEY"), "Expected public trust material");
  const key = createPublicKey(pem);
  requireValue(key.asymmetricKeyType === "ed25519", "Expected Ed25519");
  return key;
}
function latencyP95(samples, minimum) {
  requireValue(Array.isArray(samples) && samples.length >= minimum && samples.length <= 4096 &&
    samples.every(n => Number.isFinite(n) && n >= 0), "Missing latency samples");
  const values = [...samples].sort((a, b) => a - b);
  return values[Math.ceil(values.length * 0.95) - 1];
}
function managedMeasurements(v) {
  requireValue(fields(v, ["cold_ms", "warm_ms", "eligible", "paired", "publish_ack_ms", "remove_ack_ms"]), "Missing managed MCP measurements");
  const cold = latencyP95(v.cold_ms, 10), warm = latencyP95(v.warm_ms, 10);
  const samples = v.cold_ms.length + v.warm_ms.length;
  requireValue(samples >= 100 && cold <= 75 && warm <= 75, "Managed MCP latency budget exceeded");
  requireValue(Number.isSafeInteger(v.eligible) && Number.isSafeInteger(v.paired) && v.eligible > 0 &&
    v.paired <= v.eligible && v.paired / v.eligible >= 0.95, "Managed MCP pre/post coverage below threshold");
  requireValue([v.publish_ack_ms, v.remove_ack_ms].every(value => Number.isFinite(value) && value > 0 && value <= 300000), "Managed MCP acknowledgment exceeded five minutes");
  return {samples, cold_p95_ms: cold, warm_p95_ms: warm, eligible: v.eligible, paired: v.paired,
    publish_ack_ms: v.publish_ack_ms, remove_ack_ms: v.remove_ack_ms};
}
async function managedPackageManifest(directory, key, lane, environment, commit, requiredPlatforms) {
  const raw = await bounded(path.join(directory, "managed-mcp-packages.json"));
  const signature = await bounded(path.join(directory, "managed-mcp-packages.sig"));
  const signedBytes = Buffer.concat([Buffer.from(`${managedPackageSchema}\0`), raw]);
  requireValue(signature.length === 64 && verify(null, signedBytes, key, signature), "Managed package manifest signature rejected");
  const manifest = JSON.parse(raw);
  requireValue(raw.equals(Buffer.from(JSON.stringify(manifest) + "\n")) &&
    fields(manifest, ["schema", "lane", "environment", "commit", "version", "packages"]) &&
    manifest.schema === managedPackageSchema && manifest.lane === lane && manifest.environment === environment &&
    manifest.commit === commit && manifest.version === managedPackageVersion && manifest.packages &&
    typeof manifest.packages === "object" && !Array.isArray(manifest.packages) &&
    requiredPlatforms.every(platform => Object.hasOwn(manifest.packages, platform)) &&
    Object.keys(manifest.packages).every(platform => managedPlatforms.includes(platform)) &&
    Object.values(manifest.packages).every(checksum => typeof checksum === "string" && digest.test(checksum)), "Invalid signed managed package manifest");
  return {manifest, checksum: sha(raw)};
}
function verifyEntry(raw, signature, key, profile, requiredEvidence, params) {
  const {environment, commit, lane, now} = params;
  requireValue(signature.length === 64 && verify(null, Buffer.concat([domain, raw]), key, signature), "Pilot receipt signature rejected");
  const v = JSON.parse(raw);
  // Canonical encoding makes duplicate properties invalid, including an
  // overwritten evidence ID or time, and keeps collector signing reproducible.
  const managed = Object.hasOwn(managedMCPProfiles, profile);
  const destination = managed && profile.endsWith("_destination");
  const extraFields = managed ? [...managedFields, destination ? "destination_counts" : "measurements"] : extra[profile] ?? [];
  requireValue(raw.equals(Buffer.from(JSON.stringify(v) + "\n")) && fields(v, [...common, ...extraFields]), "Noncanonical or unexpected receipt content");
  const observed = timestamp(v.observed_at);
  requireValue(v.schema === "zasp.live-pilot.v1" && v.lane === lane && v.profile === profile &&
    v.environment === environment && v.commit === commit && observed <= now && now - observed < 7 * 86400_000, "Wrong or stale staging observation");
  requireValue(fields(v.evidence, requiredEvidence) && Object.values(v.evidence).every(id) &&
    new Set(Object.values(v.evidence)).size === requiredEvidence.length, "Missing distinct evidence references");
  const summary = {profile, observed_at: v.observed_at, receipt_sha256: sha(raw), evidence: v.evidence};
  if (profile === "native_signing") {
    requireValue(versionID.test(v.version) && digest.test(v.manifest_sha256), "Invalid native release binding");
    Object.assign(summary, {version: v.version, manifest_sha256: v.manifest_sha256});
  }
  if (profile === "archive") {
    const created = timestamp(v.created_at), deleted = timestamp(v.deleted_at);
    requireValue(typeof v.version_id === "string" && /^[A-Za-z0-9._~+/=-]{1,1024}$/.test(v.version_id) && v.version_id !== "null" && v.deleted_version_id === v.version_id && deleted <= observed &&
      deleted - created >= 86400_000, "Exact-version 24-hour retention unconfirmed");
    Object.assign(summary, {version_id: v.version_id, created_at: v.created_at, deleted_at: v.deleted_at});
  }
  if (profile === "jamf") {
    requireValue([v.device_ref, v.os_build, v.harness_build].every(id), "Missing device or build");
    const p95 = latencyP95(v.hook_latency_ms, 20);
    requireValue(p95 <= 75, "Managed-device latency budget exceeded");
    Object.assign(summary, {device_ref:v.device_ref, os_build:v.os_build, harness_build:v.harness_build, samples:v.hook_latency_ms.length, p95_ms:p95});
  }
  if (managed) {
    const pinned = managedBuilds[profile.split("_")[2]];
    requireValue([v.cohort, v.device_ref, v.comparison_device_ref].every(id) && v.device_ref !== v.comparison_device_ref && v.package_version === managedPackageVersion &&
      digest.test(v.package_sha256) && v.client_version === "2.1.337" && v.os_version === pinned.version && v.os_build === pinned.build && Number.isSafeInteger(v.block_revision) &&
      Number.isSafeInteger(v.removal_revision) && v.block_revision > 0 && v.removal_revision > v.block_revision,
    "Wrong cohort, device, package, Claude Code version or policy revision");
    requireValue(fields(v.calls, managedTransports) && managedTransports.every(transport =>
      fields(v.calls[transport], managedCallPhases) && Object.values(v.calls[transport]).every(id)), "Invalid call correlation");
    requireValue(new Set(Object.values(v.calls).flatMap(Object.values)).size === managedTransports.length * managedCallPhases.length, "Expected distinct call tags");
    if (destination) {
      requireValue(fields(v.destination_counts, managedTransports) && managedTransports.every(transport =>
        isDeepStrictEqual(v.destination_counts[transport], {allowed: 1, blocked: 0, restored: 1, comparison: 1})),
      "Destination did not confirm allow, block, comparison and rollback");
      summary.destination_counts = v.destination_counts;
    } else {
      summary.measurements = managedMeasurements(v.measurements);
    }
    for (const field of managedFields) summary[field] = v[field];
  }
  return summary;
}

export async function verifyPilot({commit, environment, trustFile, trustDigest, directory, stagedRoot, releaseKey, lane = "staging", now = Date.now(), profileSet = "core"}) {
  requireValue(["fixture","staging"].includes(lane) && commitID.test(commit) && id(environment) && digest.test(trustDigest) && Number.isSafeInteger(now), "Expected release SHA, trusted digest, lane and staging Environment");
  requireValue(Object.hasOwn(managedProfileSets, profileSet), "Unexpected evidence profile set");
  const selectedPlatforms = managedProfileSets[profileSet];
  const includeCore = profileSet === "core" || profileSet === "managed-mcp";
  const requiredProfiles = includeCore ? {...profiles} : {};
  for (const platform of selectedPlatforms) {
    const endpoint = `managed_mcp_${platform}`, destination = `${endpoint}_destination`;
    requiredProfiles[endpoint] = managedMCPProfiles[endpoint];
    requiredProfiles[destination] = managedMCPProfiles[destination];
  }
  const data = await bounded(trustFile);
  requireValue(sha(data) === trustDigest, "Pilot trust file differs from approved digest");
  const trust = JSON.parse(data);
  const releaseKeyBytes = await bounded(releaseKey);
  requireValue(fields(trust, ["lane","environment","keys","release_key_sha256"]) && trust.environment === environment && trust.lane === lane &&
    trust.keys && typeof trust.keys === "object" && !Array.isArray(trust.keys) &&
    Object.keys(requiredProfiles).every(profile => Object.hasOwn(trust.keys, profile)) &&
    Object.keys(trust.keys).every(profile => Object.hasOwn(profiles, profile) || Object.hasOwn(managedMCPProfiles, profile)) &&
    sha(releaseKeyBytes) === trust.release_key_sha256, "Unexpected trust domain");
  const receipts = [];
  const keyFingerprints = new Map();
  for (const [profile, requiredEvidence] of Object.entries(requiredProfiles)) {
    const key = publicKey(trust.keys[profile]);
    keyFingerprints.set(profile, sha(key.export({type:"spki",format:"der"})));
    const names = profile === "jamf" ? ["jamf-1","jamf-2"] : [profile];
    for (const name of names) {
      const raw = await bounded(path.join(directory,name+".json"));
      const signature = await bounded(path.join(directory,name+".sig"));
      receipts.push(verifyEntry(raw,signature,key,profile,requiredEvidence,{environment,commit,lane,now}));
    }
  }
  let endpointManifest;
  if (selectedPlatforms.length) {
    endpointManifest = await managedPackageManifest(directory, publicKey(releaseKeyBytes.toString("utf8")), lane, environment, commit, selectedPlatforms);
    for (const platform of selectedPlatforms) {
      const name = `managed_mcp_${platform}`;
      const endpoint = receipts.find(r => r.profile === name);
      const destination = receipts.find(r => r.profile === `${name}_destination`);
      requireValue(keyFingerprints.get(name) !== keyFingerprints.get(destination.profile) &&
        managedFields.every(field => isDeepStrictEqual(endpoint[field], destination[field])), "Destination record must independently bind the endpoint scenarios");
      requireValue(endpoint.package_sha256 === endpointManifest.manifest.packages[platform], "Managed package differs from the protected release manifest");
    }
  }
  if (includeCore) {
    const devices = receipts.filter(v => v.profile === "jamf").map(v => v.device_ref);
    requireValue(new Set(devices).size === 2, "Expected two distinct enrolled devices");
    const native = receipts.find(r => r.profile === "native_signing");
    const checked = verifyBundle(native.version,commit,releaseKey,path.join(stagedRoot,"public/downloads/zaspctl",native.version));
    const pin = JSON.parse(await bounded(path.join(stagedRoot,"app/features/tools/cli-release-pin.json")));
    requireValue(isDeepStrictEqual(pin,checked) && native.manifest_sha256 === checked.manifest_sha256 &&
      isDeepStrictEqual(checked.assets.map(a => a.name).sort(),assets), "Staged binaries, manifest or console pin differ from the signed source");
  }
  const report = {schema:"zasp.live-pilot-assessment.v1",lane,environment,commit,assessed_at:new Date(now).toISOString(),trust_sha256:trustDigest,receipts};
  if (endpointManifest) {
    report.profile_set = profileSet;
    report.endpoint_package_manifest_sha256 = endpointManifest.checksum;
  }
  return report;
}

if (process.argv[1] && import.meta.url === pathToFileURL(path.resolve(process.argv[1])).href) {
  try {
    const [lane,commit,environment,trustFile,trustDigest,directory,stagedRoot,releaseKey,target,profileSet] = process.argv.slice(2);
    if (![11, 12].includes(process.argv.length)) throw new Error("Usage: verify-live-pilot.mjs LANE SHA ENV TRUST TRUST_SHA RECEIPTS STAGED_ROOT RELEASE_PUBLIC_KEY NEW_REPORT [core|managed-mcp|managed-mcp-jamf|managed-mcp-intune]");
    const result = await verifyPilot({lane,commit,environment,trustFile,trustDigest,directory,stagedRoot,releaseKey,profileSet});
    await writeFile(target, JSON.stringify(result,null,2)+"\n", {flag:"wx",mode:0o600});
    console.log(`Verified ${lane} pilot receipts.`);
  } catch (error) {
    console.error(error.code === "ENOENT" ? "A required pilot file is missing." : "Pilot verification failed.");
    process.exitCode=1;
  }
}
