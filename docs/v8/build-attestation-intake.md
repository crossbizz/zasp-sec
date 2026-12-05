# Other-CI build provenance

The build attestation API returns a receipt that binds a canonical GitHub repository and commit to one image digest. Assessment reports continue to record SBOM coverage independently. Repository-to-application membership, workload membership, and remediation verification use their own evidence.

Start with a completed selected GitHub repository assessment and an enrolled runtime occurrence with a fresh complete deployment read-back. The deployed digest must occur in an eligible replica of the exact enrolled container. Give the CI job a dedicated assessment token and configure a digest-bound assessment producer grant for that token and its application. Use a separate Ed25519 key pair for build provenance. Keep both private keys in the corresponding CI signer.

The existing database-owning rollout operator configures trust using the supported native operation `zasp_code_cloud.configure_build_attestation(organization_id, workspace_id, environment_id, producer_id, expected_version, settings)`. No product API credential can call that operation. Supply the ProductIDs of the completed GitHub assessment and the runtime occurrence’s finding and occurrence, the exact issuer, builder and workflow, the hex-encoded build public key, and its expiry.

```json
{
  "assessment_id": "<completed GitHub assessment ProductID>",
  "finding_id": "<runtime finding ProductID>",
  "occurrence_id": "<runtime occurrence ProductID>",
  "issuer": "https://ci.example.invalid",
  "builder": "ci.example.invalid/builders/release-v1",
  "workflow": "example/repository/workflows/release@refs/heads/main",
  "public_key": "<64 lowercase hex characters>",
  "expires_at": "<UTC RFC3339 timestamp before the producer grant expires>"
}
```

Start with expected version 0. Use the returned version in each signed claim. Rotation and revocation require the current version. To revoke, use `{"revoke":true}` as settings. Changing the assessment producer grant version also invalidates its build enrollment. A stale expected version returns SQL NULL.

Submit `claim` and its base64 Ed25519 `signature` to `POST /api/v1/build-attestations`. The signing bytes are the version line `zasp-build-provenance.v1` plus a newline and the compact JSON encoding produced by `assessmentreport.BuildProvenance.SigningMessage`. The claim includes the producer, application, trust version, organization, workspace, environment, kind, issuer, builder, workflow, repository, commit, exact image digest, CI run ID, and UTC observation time. The signed kind is `build_provenance`.

A successful retry returns its original receipt while the trust and independent evidence remain current. A changed statement under the same producer, repository, digest and run ID conflicts. Revoked trust, removed repository access, stale deployment evidence, and a rollback away from the digest deny submission or retry. A separate GitHub Artifact Attestations trust verifier and real partner qualification remain pending.
