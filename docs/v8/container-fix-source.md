# Container Fix source evidence

A draft Container Fix requires a live GitHub draft writer grant and a reviewed mapping to a repository occurrence. The mapping ties the canonical GitHub tool ID and commit to the exact Dockerfile path, line, file SHA-256 and current base image digest. The evidence ID must match the repository occurrence. A source association inferred from matching names does not qualify this mapping.

Using the database-owning rollout operator session, call `zasp_code_cloud.register_container_fix_source` with the organization, workspace, environment, a new binding ID, finding ID, source occurrence ID, canonical repository ID, source commit, Dockerfile path, file digest, current base digest, line, evidence ID, and UTC expiry. Confirm the mapping against the provider before registering it. The expiry can be up to one hour after registration. The proposal points to this mapping with `source_binding_id`. Repeating the same registration preserves it.

Call `zasp_code_cloud.revoke_container_fix_source` with the organization, workspace, environment, and binding ID to withdraw the mapping. Qualify new evidence under a new binding ID. An expired or revoked mapping leaves the reviewed diff available for manual handoff and blocks new draft writes. Existing authorized draft receipts retain their review history.

The base image digest identifies the Dockerfile change. Production verification uses separate evidence for the built image digest and the affected workload rollout.
