import { isDeepStrictEqual } from "node:util";
import { load } from "js-yaml";

function check(value) {
  if (!value) throw new Error("release rejected: OpenBao credential projection");
}

export function normalizeOpenBaoClients(value) {
  if (value === undefined) return undefined;
  const keys = ["namespace", "connectorSecretsProvider", "recoverySigningProvider", "kvMount",
    "transitKey", "secretsProvider", "appKvMount", "encryptionKey", "transitMount"];
  check(value && Object.getPrototypeOf(value) === Object.prototype);
  for (const key of Reflect.ownKeys(value)) {
    const field = Object.getOwnPropertyDescriptor(value, key);
    check(keys.includes(key) && field.enumerable && typeof field.value === "string" && /^[a-zA-Z0-9._-]{0,127}$/.test(field.value));
  }
  // Keep the renderer and all admission checks on the same pre-await values.
  return { ...value };
}

export function startupObjects(provider, clients) {
  check(provider?.spec && typeof provider.metadata?.name === "string");
  const { parameters, provider: source } = provider.spec;
  const bao = clients?.secretsProvider === "openbao";
  check(source === (bao ? "openbao" : "aws") && typeof parameters?.objects === "string");
  let objects;
  try { objects = load(parameters.objects); } catch { check(false); }
  check(Array.isArray(objects) && objects.length > 0);
  if (!bao) return objects;

  const role = provider.metadata.name;
  check(isDeepStrictEqual(parameters, {
    roleName: role, openbaoAddress: `https://openbao.${clients.namespace}.svc:8200`, objects: parameters.objects,
  }));
  const names = new Set();
  for (const item of objects) {
    const alias = item?.objectName;
    check(typeof alias === "string" && /^[a-z][a-z0-9.-]+$/.test(alias) && !names.has(alias));
    names.add(alias);
    check(isDeepStrictEqual(item, {
      objectName: alias, secretPath: `${clients.appKvMount}/data/startup/${role}/${alias}`,
      secretKey: "value", filePermission: alias === "canary-read-token" ? 444 : 440,
    }));
  }
  return objects;
}

export function validateStartupDSN(provider, awsRegion, awsSecret, clients) {
  check(provider.spec.secretObjects === undefined);
  const objects = startupObjects(provider, clients);
  if (clients?.secretsProvider === "openbao") {
    check(objects.length === 1 && objects[0].objectName === "postgres-dsn");
  } else {
    check(provider.spec.parameters.region === awsRegion);
    check(isDeepStrictEqual(Object.keys(provider.spec.parameters).sort(), ["objects", "region"]));
    check(isDeepStrictEqual(objects, [{ objectName: awsSecret, objectType: "secretsmanager", objectAlias: "postgres-dsn" }]));
  }
}

// When the API or target adapter participates in multiple workflows, allow
// exactly the initializer that copies its own token to owner-only memory.
export function credentialInitCount(pod, clients, role) {
  if (clients?.secretsProvider !== "openbao" && !(role === "api" && clients?.connectorSecretsProvider === "openbao")) return 0;
  const matches = pod.initContainers?.filter(c => c.name === "prepare-openbao-credentials");
  check(matches?.length === 1);
  const init = matches[0], uid = role === "api" ? 65532 : 1000;
  check(init.image === pod.containers[0].image && isDeepStrictEqual(init.command, ["/bin/sh", "-ec"]));
  check(isDeepStrictEqual(init.args, [`umask 077
mkdir -p /staging/private
chmod 700 /staging/private
rm -f /staging/private/token /staging/private/ca.crt
cp /source/token /staging/private/token
cp /source/ca.crt /staging/private/ca.crt
chmod 400 /staging/private/token /staging/private/ca.crt
`]));
  check(isDeepStrictEqual(init.securityContext, { allowPrivilegeEscalation: false, capabilities: { drop: ["ALL"] }, readOnlyRootFilesystem: true, runAsNonRoot: true, runAsUser: uid, runAsGroup: uid }));
  check(!init.env && !init.envFrom && !init.lifecycle && isDeepStrictEqual(init.volumeMounts, [
    { name: "openbao-source", mountPath: "/source", readOnly: true }, { name: "openbao-private", mountPath: "/staging" },
  ]));
  check(isDeepStrictEqual(pod.volumes.find(v => v.name === "openbao-source")?.projected, {
    defaultMode: 288, sources: [
      { secret: { name: `zasp-openbao-${role}`, items: [{ key: "token", path: "token" }] } },
      { configMap: { name: "zasp-openbao-ca", items: [{ key: "ca.crt", path: "ca.crt" }] } },
    ],
  }));
  check(pod.volumes.find(v => v.name === "openbao-private")?.emptyDir?.medium === "Memory");
  return 1;
}
