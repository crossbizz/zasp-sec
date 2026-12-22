export function validEvidenceReleaseKeys(section, required, runtime = false) {
  if (!section || typeof section !== "object" || Array.isArray(section)) return false;
  const mode = runtime ? "rawEncryption" : "evidenceEncryption";
  const key = runtime ? section.rawKMSKeyArn : section.evidenceKMSKeyArn;
  const owner = runtime ? section.rawBucketOwner : section.evidenceBucketOwner;
  const keys = Object.keys(section).filter(k => k !== mode && !(runtime && k === "cacheKMSKeyArn")).sort();
  if (keys.join("\0") !== [...required].sort().join("\0")) return false;
  if (Object.hasOwn(section, mode) && !["aws-kms", "provider-managed"].includes(section[mode])) return false;
  if (runtime && Object.hasOwn(section, "cacheKMSKeyArn") && section.cacheKMSKeyArn !== "" &&
      !validPin(section.cacheKMSKeyArn, section.awsRegion, owner)) return false;
  return (section[mode] === "provider-managed" && key === "") || validPin(key, section.awsRegion, owner);
}

function validPin(arn, region, owner) {
  const key = typeof arn === "string" && /^arn:aws:kms:([a-z]{2}(?:-gov)?-[a-z]+-[0-9]):([0-9]{12}):key\/[0-9a-f]{8}-[0-9a-f]{4}-[1-5][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/.exec(arn);
  return Boolean(key && key[1] === region && key[2] === owner);
}
