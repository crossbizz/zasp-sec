// The optional export and reconciler profiles predate managed PostgreSQL
// baseline installs. Their standalone validators use the historical Neon
// release settings when no explicit database configuration is supplied.
export function databaseWorkerSettings({ provider = "neon", caSecretName } = {}) {
  const env = [{ name: "DATABASE_PROVIDER", value: provider }];
  const volumeMounts = [];
  const volumes = [];
  if (caSecretName) {
    const mountPath = "/var/run/secrets/zasp-database";
    env.push({ name: "PGSSLROOTCERT", value: `${mountPath}/ca.crt` });
    volumeMounts.push({ name: "database-ca", mountPath, readOnly: true });
    volumes.push({ name: "database-ca", secret: { secretName: caSecretName, items: [{ key: "ca.crt", path: "ca.crt" }] } });
  }
  return { env, volumeMounts, volumes };
}
