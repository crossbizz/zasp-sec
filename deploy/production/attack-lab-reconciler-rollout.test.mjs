import assert from "node:assert/strict";
import test from "node:test";
import { renderRelease, validateRenderedRelease } from "./release-contract.mjs";
import { productionReleaseFixture } from "./release-fixture.mjs";
import { attackLabReconcilerReleaseFixture } from "./attack-lab-reconciler-release-fixture.mjs";
import { auditExportReleaseFixture } from "./audit-export-release-fixture.mjs";
import { testReconcilerReleaseFixture } from "./test-reconciler-release-fixture.mjs";
import { complianceExportReleaseFixture } from "./compliance-export-release-fixture.mjs";

test("57 mounts dedicated settlement authority and rejects additive credentials/network/RBAC", async () => {
  const attack = attackLabReconcilerReleaseFixture();
  const rows = await renderRelease(productionReleaseFixture, { schemaVersion: 57, sessionSearchPhase: "precision-intake", attackLabReconciler: attack });
  const name = "security-agent-attack-lab-reconciler";
  const deployment = rs => rs.find(r => r.kind === "Deployment" && r.metadata.name === name);
  const pod = rs => deployment(rs).spec.template.spec;
  const check = rs => validateRenderedRelease(rs,"123456789012",57,"precision-intake",undefined,undefined,undefined,attack);
  assert.doesNotThrow(() => check(rows));
  assert.equal(pod(rows).serviceAccountName,name);
  assert.equal(pod(rows).containers[0].env.find(e=>e.name==="ZASP_DATABASE_AUTHORITY").value,"zasp_security_agent_attack_lab_reconciler");
  const job=rows.find(r=>r.kind==="Job"&&r.metadata.name==="agentsec-schema-v57");
  assert.match(job.spec.template.spec.containers[0].args[0],/up-to-57.*register-security-agent-attack-lab-reconciler/);
  for(const mutate of [rs=>pod(rs).containers[0].env.push({name:"ZASP_ATTACK_LAB_ROLE_ARN",value:attack.roleArn}),rs=>pod(rs).containers[0].args=["exec /app/other"],rs=>pod(rs).volumes[1].projected.sources[0].serviceAccountToken.audience="other",rs=>rs.push({kind:"NetworkPolicy",metadata:{name:"wide"},spec:{podSelector:{},policyTypes:["Egress"],egress:[{}]}}),rs=>rs.push({kind:"ClusterRoleBinding",metadata:{name:"wide"},subjects:[{kind:"Group",name:"system:authenticated"}],roleRef:{kind:"ClusterRole",name:"admin"}})]){
    const changed=structuredClone(rows);mutate(changed);assert.throws(()=>check(changed),/release rejected/);
  }
  for(const schemaVersion of [49,56,59]) await assert.rejects(renderRelease(productionReleaseFixture,{schemaVersion,sessionSearchPhase:"precision-intake",attackLabReconciler:attack}),/release rejected/);
  for(const change of [
    rs=>{delete deployment(rs).spec.template.metadata.annotations["eks.amazonaws.com/skip-containers"];},
    rs=>{deployment(rs).spec.template.metadata.annotations["eks.amazonaws.com/skip-containers"]="other-container";},
    rs=>{delete deployment(rs).spec.template.metadata.annotations["eks.amazonaws.com/skip-containers"];deployment(rs).metadata.annotations={"eks.amazonaws.com/skip-containers":"worker"};},
    rs=>{rs.find(r=>r.kind==="ServiceAccount"&&r.metadata.name===name).metadata.annotations={};},
  ]){const changed=structuredClone(rows);change(changed);assert.throws(()=>check(changed),/release rejected/);}
});

test("57 keeps audit, existing-test and compliance registration commands in both phases",async()=>{
  for(const phase of ["precision-consumers","precision-intake"]){
    const audit=auditExportReleaseFixture(),existing=testReconcilerReleaseFixture(),compliance=complianceExportReleaseFixture(),attack=attackLabReconcilerReleaseFixture();
    const rows=await renderRelease(productionReleaseFixture,{schemaVersion:57,sessionSearchPhase:phase,auditExports:audit,testReconciler:existing,complianceExports:compliance,attackLabReconciler:attack});
    assert.doesNotThrow(()=>validateRenderedRelease(rows,"123456789012",57,phase,audit,existing,compliance,attack));
    const command=rows.find(r=>r.kind==="Job"&&r.metadata.name==="agentsec-schema-v57").spec.template.spec.containers[0].args[0];
    for(const part of ["up-to-57","register-audit-export-api","register-audit-export-workers","configure-audit-exports","register-compliance-workers","register-security-agent-attack-lab-reconciler"]) assert.ok(command.includes(part),part);
  }
});

test("legacy rollout uses OpenBao and managed encryption for reconciler and compliance reads while preserving audit policy pins", async () => {
  const options = {
    schemaVersion: 58, sessionSearchPhase: "precision-intake", queueEncryption: "provider-managed",
    openbaoClients: { namespace: "openbao-system", secretsProvider: "openbao", appKvMount: "zasp-app" },
    auditExports: auditExportReleaseFixture(),
    complianceExports: { ...complianceExportReleaseFixture(), evidenceEncryption: "provider-managed", kmsKeyArn: "" },
    testReconciler: { ...testReconcilerReleaseFixture(), evidenceEncryption: "provider-managed", evidenceKMSKeyArn: "", kmsCIDRs: [] },
    attackLabReconciler: { ...attackLabReconcilerReleaseFixture(), evidenceEncryption: "provider-managed", evidenceKMSKeyArn: "" },
  };
  const rows = await renderRelease(productionReleaseFixture, options);
  const env = (name) => Object.fromEntries(rows.find(r => r.kind === "Deployment" && r.metadata.name === name)
    .spec.template.spec.containers[0].env.map(e => [e.name, e.value]));
  for (const name of ["zasp-test-reconciler", "security-agent-attack-lab-reconciler"]) {
    assert.equal(env(name).ZASP_EVIDENCE_ENCRYPTION, "provider-managed");
    assert.equal(env(name).ZASP_EVIDENCE_KMS_KEY_ARN, "");
  }
  for (const name of ["agentsec-api", "zasp-compliance-export-worker", "zasp-compliance-cleanup-worker"]) {
    assert.equal(env(name).ZASP_EVIDENCE_ENCRYPTION, "provider-managed");
    assert.equal(env(name).ZASP_COMPLIANCE_EXPORT_KMS_KEY_ARN, "");
  }
  assert.equal(env("zasp-audit-export-worker").ZASP_AUDIT_EXPORT_QUEUE_ENCRYPTION, "provider-managed");
  await assert.rejects(renderRelease(productionReleaseFixture, {
    ...options, complianceExports: { ...options.complianceExports, evidenceEncryption: "aws-kms" },
  }), /release rejected/);
});
