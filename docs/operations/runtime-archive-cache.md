# Runtime sensor archive reuse

Archive, indexing, correlation, projection and session search run under separate worker leases. Each used to fetch the same version of the sensor batch from S3. Completion reads the projection receipt. When the cache is enabled, the normal path makes one S3 HEAD and one S3 GET for the raw batch across those five consumers. Receipt reads and the ingest upload verification are separate.

## Configuration

Apply the product schema with `agentsec-migrate ensure-baseline` before switching producers. Roll out the readers before the first SSE-S3 upload. [The hybrid example](../../deploy/examples/infrastructure-providers/hybrid-openbao.values.yaml) includes the runtime settings.

- Set `runtime.rawEncryption: provider-managed` for SSE-S3. The raw bucket must be versioned, owned by the configured account and use AES256 by default. For older SSE-KMS objects, retain `runtime.rawKMSKeyArn` and grant the readers access to that key until the objects expire. Select `aws-kms` and a matching key ARN for new SSE-KMS writes. With no explicit mode, a configured ARN retains the existing SSE-KMS behavior.
- To enable reuse, give the archive, index, correlation and projection workers access to the same dedicated OpenBao Transit encryption key. Set `openbaoClients.encryptionKey` to its name and `openbaoClients.transitMount` to its mount. Each worker role needs `update` on the key's encrypt and decrypt paths. Keep the recovery signing key separate.
- To wrap data keys with AWS KMS instead, clear the Transit encryption key and set `runtime.cacheKMSKeyArn` to a key in the configured account and region. Grant those workers `kms:Encrypt` and `kms:Decrypt` with encryption context `purpose=zasp-runtime-cache-v1`. Setting both key providers is invalid. With neither key, workers read verified S3 versions directly.

The product database stores a temporary encrypted copy in `public.zasp_runtime_archive_cache`. The worker compresses large batches when useful, then encrypts each entry with a random AES-256-GCM data key. Only the wrapped key and ciphertext enter the cache. The scope, sensor, batch, generation, S3 version, checksum, bucket owner and encryption settings are bound to the entry. Each reader must present a current stage or session-search lease. Workers verify the decrypted checksum before use.

Session search removes the entry on read. Abandoned entries become unreadable after five minutes and the next insertion removes expired rows. The cache admits up to 4,096 entries and 512 MiB of encrypted payload, excluding PostgreSQL overhead. The unlogged table can be empty after crash recovery or failover. Cache contention, missing or corrupt entries, key service outages and retries can result in additional S3 reads. S3 remains the recovery source. Keep versioned object permissions on the raw readers.

## Verification

From `services/platform`, run the executor and adapter tests. The second command starts its own local PostgreSQL cluster and needs PostgreSQL 16 or later with pgcrypto, with the PostgreSQL tools on PATH and an unprivileged OS user.

```sh
go test ./runtimeevent/... ./agentsec-worker -run 'TestRuntime(Archive|SSES3|Delivery|Raw)'
ZASP_RUNTIME_CACHE_POSTGRES_TEST=1 go test ./agentsec-worker -run '^TestRuntimeArchiveCacheOnPostgres$' -count=1 -v
go test -C ../event-ingest ./...
```

For a combined run, use the repository root and install `moto[server]==5.2.5` in an isolated Python environment. The drill also requires Docker, OpenSSL, Go and the PostgreSQL tools described above.

```sh
ZASP_TEST_RUNTIME_STORAGE=1 python3 deploy/vps/openbao/tests/restore_drill.py
```

The drill uses real OpenBao over TLS and a fresh PostgreSQL database. It sends AWS SDK requests to temporary loopback Moto services using test-only credentials. It checks a versioned SSE-S3 upload, work queue and DLQ attributes, a send and receive carrying the test version, five authorized reads with a single GET, cache cleanup and message acknowledgment. The separate executor test exercises stage receipts. Production IAM, encryption and redrive behavior still require checks in the intended AWS account.
