#!/usr/bin/env bash
# Rehearse supported predecessor upgrades and compare each to a fresh install.
set -euo pipefail
case "${1:-}" in
  "") upgrade_only=false ;;
  --upgrade-only) upgrade_only=true ;;
  *) echo "Usage: $0 [--upgrade-only]" >&2; exit 2 ;;
esac
repo_dir="$(git rev-parse --show-toplevel)"
fixture_dir="$(mktemp -d)"
pg_bin="${ZASP_BASELINE_PG_BIN:-$(pg_config --bindir)}"
pg_data="$fixture_dir/cluster"
socket_dir="$fixture_dir/socket"
cleanup() {
  if [[ -f "$pg_data/postmaster.pid" ]]; then "$pg_bin/pg_ctl" -D "$pg_data" -m fast -w stop >/dev/null; fi
  rm -rf -- "$fixture_dir"
}
trap cleanup EXIT
mkdir "$socket_dir"
"$pg_bin/initdb" -D "$pg_data" -U postgres --auth=trust --no-locale --encoding=UTF8 >/dev/null
"$pg_bin/pg_ctl" -D "$pg_data" -l "$fixture_dir/server.log" -w -o "-k $socket_dir -c listen_addresses='' -c unix_socket_permissions=0700" start >/dev/null
export PGHOST="$socket_dir" PGPORT=5432 PGUSER=postgres
"$pg_bin/psql" -X -v ON_ERROR_STOP=1 -d postgres -c "CREATE ROLE zasp_operator LOGIN CREATEROLE BYPASSRLS" >/dev/null
"$pg_bin/createdb" -O zasp_operator -T template0 v2_upgrade
previous=2f2ad720f069180dfa473b63e435a608c57aa865
git -C "$repo_dir" archive "$previous" services/platform services/health | tar -x -C "$fixture_dir"
export ZASP_V2_UPGRADE_TEST_DSN="postgres://zasp_operator@/v2_upgrade?host=$socket_dir&sslmode=disable"
export ZASP_V2_UPGRADE_ADMIN_TEST_DSN="postgres://postgres@/v2_upgrade?host=$socket_dir&sslmode=disable"
# Compile the identical contract test against each release's own application
# and migrations. The overlay supplies the driver without changing either tree.
build_probe() {
  local tree="$1" label="$2"
  python3 - "$tree" "$repo_dir" "$fixture_dir/$label-overlay.json" <<'PYTHON'
import json, sys
from pathlib import Path
# Go resolves module directories before applying overlay file names. macOS
# commonly returns /var or /tmp symlinks for the disposable directory.
source, repo, output = (Path(arg).resolve() for arg in sys.argv[1:])
output.write_text(json.dumps({"Replace": {
    str(source / "services/platform/apiserver/v2_upgrade_binary_test.go"):
    str(repo / "scripts/upgrade-fixtures/api_runtime_test.go")
}}))
PYTHON
  go test -C "$tree/services/platform" -overlay "$fixture_dir/$label-overlay.json" -c -o "$fixture_dir/$label-api" ./apiserver
}
build_probe "$fixture_dir" predecessor
build_probe "$repo_dir" candidate
export ZASP_V2_UPGRADE_PREDECESSOR_API="$fixture_dir/predecessor-api"
export ZASP_V2_UPGRADE_CANDIDATE_API="$fixture_dir/candidate-api"
go build -C "$fixture_dir/services/platform" -o "$fixture_dir/prior-migrate" ./agentsec-migrate
go build -C "$repo_dir/services/platform" -o "$fixture_dir/current-migrate" ./agentsec-migrate
export ZASP_POSTGRES_DSN="$ZASP_V2_UPGRADE_TEST_DSN"
"$fixture_dir/prior-migrate" install-baseline
"$fixture_dir/prior-migrate" verify-baseline
go test -C "$repo_dir/services/platform" -count=1 -v ./migrations/baseline -run '^TestV2UpgradePopulatedBaseline$'
"$fixture_dir/current-migrate" upgrade-feature-v2
"$fixture_dir/current-migrate" verify-baseline
# The predecessor's operator verifier pins its artifact even when its API can
# still read the upgraded catalog. Inspect the reason for a nonzero exit.
if "$fixture_dir/prior-migrate" verify-baseline >"$fixture_dir/prior-check.json"; then
  echo "The old operator unexpectedly accepted the new artifact." >&2
  exit 1
fi
python3 - "$fixture_dir/prior-check.json" <<'PYTHON'
import json, sys
with open(sys.argv[1]) as contents:
    state = json.load(contents)
if state.get("sealed") is not True or state.get("intact") is not True or state.get("current") is not False:
    raise SystemExit("Expected an intact catalog sealed by a different release.")
PYTHON
"$pg_bin/createdb" -O zasp_operator -T template0 v2_fresh
export ZASP_POSTGRES_DSN="postgres://zasp_operator@/v2_fresh?host=$socket_dir&sslmode=disable"
"$fixture_dir/current-migrate" install-baseline
fresh_catalog="$("$pg_bin/psql" -XAt "$ZASP_POSTGRES_DSN" -c "SELECT zasp_baseline.content()")"
upgraded_catalog="$("$pg_bin/psql" -XAt "$ZASP_V2_UPGRADE_TEST_DSN" -c "SELECT zasp_baseline.content()")"
if [[ -z "$fresh_catalog" || "$fresh_catalog" != "$upgraded_catalog" ]]; then
  # Emit object names and definition hashes, never table contents.
  awk '/^  WITH scope\(oid\)/ {emit=1} emit && /^  SELECT encode\(sha256/ {exit} emit {print}' \
      "$repo_dir/services/platform/migrations/baseline/prelude.sql" >"$fixture_dir/facts.sql"
  echo "  SELECT split_part(v,'|',1),split_part(v,'|',2),md5(v) FROM facts ORDER BY 1,2,3" >>"$fixture_dir/facts.sql"
  for db in v2_upgrade v2_fresh; do
    PGOPTIONS="-c search_path=pg_catalog" "$pg_bin/psql" -XAt -v ON_ERROR_STOP=1 -U zasp_operator -d "$db" -f "$fixture_dir/facts.sql" >"$fixture_dir/$db.catalog"
  done
  diff -u "$fixture_dir/v2_fresh.catalog" "$fixture_dir/v2_upgrade.catalog" >&2 || true
  echo "The upgraded catalog differs from the fresh release." >&2
  exit 1
fi
echo "The populated upgrade preserves the fixture and matches the fresh catalog."

# Exercise the intermediate managed-agent release as an independently sealed
# predecessor too. Keep one existing reviewed skill visible across the upgrade.
framework_previous=840fd1f0293a875d35403e37b37f56810d557e2c
mkdir "$fixture_dir/managed"
git -C "$repo_dir" archive "$framework_previous" services/platform services/health | tar -x -C "$fixture_dir/managed"
go build -C "$fixture_dir/managed/services/platform" -o "$fixture_dir/managed-migrate" ./agentsec-migrate
"$pg_bin/createdb" -O zasp_operator -T template0 managed_upgrade
managed_dsn="postgres://zasp_operator@/managed_upgrade?host=$socket_dir&sslmode=disable"
ZASP_POSTGRES_DSN="$managed_dsn" "$fixture_dir/managed-migrate" install-baseline
"$pg_bin/psql" -X -v ON_ERROR_STOP=1 -d managed_upgrade <<'SQL'
INSERT INTO public.zasp_addon_versions
 (organization_id,workspace_id,environment_id,id,manifest_digest,origin,origin_credential,ruleset,findings,review_state)
VALUES ('org','workspace','staging','pid_10000001-0000-4000-8000-000000000001','sha256:'||repeat('b',64),
 'local','staging-credential','zasp-static.v1','[]','approved');
SQL
ZASP_POSTGRES_DSN="$managed_dsn" "$fixture_dir/current-migrate" upgrade-feature-v2
ZASP_POSTGRES_DSN="$managed_dsn" "$fixture_dir/current-migrate" verify-baseline
[[ "$("$pg_bin/psql" -XAt "$managed_dsn" -c "SELECT zasp_baseline.content()")" == "$fresh_catalog" ]]
[[ "$("$pg_bin/psql" -XAt -d managed_upgrade -c "SELECT review_state FROM public.zasp_addon_versions WHERE origin_credential='staging-credential'")" == "approved" ]]

# The last full V2 release is the normal production upgrade into V3. Its
# sealed artifact and installer must agree before the candidate can run.
v2_release=1e485d70a893d9ed18cc198dc17226d6774cf5e7
mkdir "$fixture_dir/v2-release"
git -C "$repo_dir" archive "$v2_release" services/platform services/health | tar -x -C "$fixture_dir/v2-release"
go build -C "$fixture_dir/v2-release/services/platform" -o "$fixture_dir/v2-release-migrate" ./agentsec-migrate
"$pg_bin/createdb" -O zasp_operator -T template0 v3_upgrade
v3_dsn="postgres://zasp_operator@/v3_upgrade?host=$socket_dir&sslmode=disable"
ZASP_POSTGRES_DSN="$v3_dsn" "$fixture_dir/v2-release-migrate" install-baseline
ZASP_POSTGRES_DSN="$v3_dsn" "$fixture_dir/v2-release-migrate" verify-baseline
for pass in 1 2; do
  ZASP_POSTGRES_DSN="$v3_dsn" "$fixture_dir/current-migrate" upgrade-feature-v3
  ZASP_POSTGRES_DSN="$v3_dsn" "$fixture_dir/current-migrate" verify-baseline
done
v3_catalog="$("$pg_bin/psql" -XAt "$v3_dsn" -c "SELECT zasp_baseline.content()")"
if [[ -z "$v3_catalog" || "$fresh_catalog" != "$v3_catalog" ]]; then
  echo "V2-to-V3 upgraded catalog differs from a fresh installation" >&2
  exit 1
fi

# Exercise the installed V4 release against a populated member directory.
v4_release=a647c7a25fc48b9a0c78167db2782ac8a6a4d6c3
mkdir "$fixture_dir/v4-release"
git -C "$repo_dir" archive "$v4_release" services/platform services/health | tar -x -C "$fixture_dir/v4-release"
go build -C "$fixture_dir/v4-release/services/platform" -o "$fixture_dir/v4-release-migrate" ./agentsec-migrate
"$pg_bin/createdb" -O zasp_operator -T template0 v5_upgrade
v5_dsn="postgres://zasp_operator@/v5_upgrade?host=$socket_dir&sslmode=disable"
ZASP_POSTGRES_DSN="$v5_dsn" "$fixture_dir/v4-release-migrate" install-baseline
snapshots="$repo_dir/services/platform/migrations/baseline/testdata"
"$pg_bin/psql" -Xq -v ON_ERROR_STOP=1 --single-transaction -d v5_upgrade -f "$snapshots/v2_predecessor_seed.sql"
"$pg_bin/psql" -XqAt -v ON_ERROR_STOP=1 -d v5_upgrade -f "$snapshots/v2_predecessor_snapshot.sql" > "$fixture_dir/v4-members.before"
for pass in 1 2; do
  if [[ "$pass" == 1 ]]; then
    ZASP_POSTGRES_DSN="$v5_dsn" "$fixture_dir/current-migrate" ensure-baseline
  else
    ZASP_POSTGRES_DSN="$v5_dsn" "$fixture_dir/current-migrate" upgrade-feature-v5
  fi
  ZASP_POSTGRES_DSN="$v5_dsn" "$fixture_dir/current-migrate" verify-baseline
  [[ "$("$pg_bin/psql" -XAt "$v5_dsn" -c 'SELECT zasp_baseline.content()')" == "$fresh_catalog" ]]
  "$pg_bin/psql" -XqAt -v ON_ERROR_STOP=1 -d v5_upgrade -f "$snapshots/v2_predecessor_snapshot.sql" > "$fixture_dir/v5-members.after"
  cmp "$fixture_dir/v4-members.before" "$fixture_dir/v5-members.after"
done

# V5 records local reviews. The V6 scanner also records reviews from endpoints.
# Exercise the operator shipped with each release and preserve its reviewed row.
check_skill_predecessor() {
  local release="$1" commit="$2" origin="$3" ruleset="$4" upgrade_command="${5:-upgrade-feature-v6}"
  local tree="$fixture_dir/$release"
  local database="${release}_upgrade"
  local dsn="postgres://zasp_operator@/$database?host=$socket_dir&sslmode=disable"
  local -a connection=(env "ZASP_POSTGRES_DSN=$dsn")
  if [[ "${6:-}" == supabase ]]; then
    connection=(env -u ZASP_POSTGRES_DSN DATABASE_PROVIDER=supabase ZASP_POSTGRES_TRANSPORT=tcp "SUPABASE_MIGRATION_DATABASE_URL=$dsn")
  fi
  mkdir "$tree"
  git -C "$repo_dir" archive "$commit" services/platform services/health | tar -x -C "$tree"
  go build -C "$tree/services/platform" -o "$tree/migrate" ./agentsec-migrate
  "$pg_bin/createdb" -O zasp_operator -T template0 "$database"
  "${connection[@]}" "$tree/migrate" install-baseline
  "${connection[@]}" "$tree/migrate" verify-baseline
  if [[ "$release" == v8_production ]]; then
    ZASP_V8_UPGRADE_TEST_DSN="$dsn" go test -C "$repo_dir/services/platform" -count=1 -v \
      -run '^TestV8PatchUpgradeRollsBack$' ./migrations/baseline
  fi
  if [[ "$release" == v10_production ]]; then
    ZASP_V10_ENCRYPTION_UPGRADE_TEST_DSN="$dsn" go test -C "$repo_dir/services/platform" -count=1 -v \
      -run '^TestV10EncryptionUpgradeRollsBack$' ./migrations/baseline
  fi
  if [[ "$release" == v8_patched ]]; then
    ZASP_V9_UPGRADE_TEST_DSN="$dsn" go test -C "$repo_dir/services/platform" -count=1 -v \
      -run '^TestV9UpgradeRollsBack$' ./migrations/baseline
  fi
  "$pg_bin/psql" -X -v ON_ERROR_STOP=1 -v origin="$origin" -v ruleset="$ruleset" -d "$database" <<'SQL'
INSERT INTO public.zasp_addon_versions
 (organization_id,workspace_id,environment_id,id,manifest_digest,origin,origin_credential,ruleset,findings,review_state)
VALUES ('org','workspace','staging','pid_10000001-0000-4000-8000-000000000001','sha256:'||repeat('b',64),
 :'origin','staging-credential',:'ruleset','[]','approved');
SQL
  for operation in ensure-baseline "$upgrade_command"; do
    "${connection[@]}" "$fixture_dir/current-migrate" "$operation"
    "${connection[@]}" "$fixture_dir/current-migrate" verify-baseline
    [[ "$("$pg_bin/psql" -XAt "$dsn" -c 'SELECT zasp_baseline.content()')" == "$fresh_catalog" ]]
    [[ "$("$pg_bin/psql" -XAt -d "$database" -c "SELECT review_state FROM public.zasp_addon_versions WHERE origin_credential='staging-credential'")" == approved ]]
  done
  if [[ "$release" == v8_production ]]; then
    ZASP_AUTHORIZATION_WAKEUP_TEST_DSN="$dsn" go test -C "$repo_dir/services/platform" -count=1 -v \
      -run '^TestAuthorizationWakeupOnInstalledBaseline$' ./migrations/baseline
  fi
}
check_skill_predecessor v5_skill 299c429062f360148da0f9d79d1bbc4a00c386c8 local zasp-static.v1
check_skill_predecessor v6_skill 168624a82590029639dc024f9d7ebd713501e553 endpoint zasp-static.v2

check_skill_predecessor v7_graph afbcb82fb9e8b466d7de8acb2dbbc856365d9b06 endpoint zasp-static.v2 upgrade-feature-v7
check_skill_predecessor v7_production 90b1c97daf0ac5cfc156108229e41ca6640cca7a endpoint zasp-static.v2 upgrade-feature-v8
check_skill_predecessor supabase_main 56670add2db4ed9601ad0db9638622f90e235c39 endpoint zasp-static.v2 upgrade-feature-v8 supabase
check_skill_predecessor v8_production eed559f2edf06219c07d2f4e267aac775828fa4a endpoint zasp-static.v2 upgrade-feature-v8 supabase
check_skill_predecessor v8_patched 67fadc95cee95ff31b747f0ad5334f508946c492 endpoint zasp-static.v2 upgrade-feature-v9 supabase
check_skill_predecessor v10_production f5e4b30292834d3ada385588872e2234dab642cd endpoint zasp-static.v2 upgrade-feature-v10

"$pg_bin/createdb" -O zasp_operator -T template0 wakeup_fresh
export ZASP_AUTHORIZATION_WAKEUP_TEST_DSN="postgres://zasp_operator@/wakeup_fresh?host=$socket_dir&sslmode=disable"
ZASP_POSTGRES_DSN="$ZASP_AUTHORIZATION_WAKEUP_TEST_DSN" "$fixture_dir/current-migrate" ensure-baseline
go test -C "$repo_dir/services/platform" -count=1 -v -run '^TestAuthorizationWakeupOnInstalledBaseline$' ./migrations/baseline
unset ZASP_AUTHORIZATION_WAKEUP_TEST_DSN

# Exercise organization plan grants on the exact installed predecessor and
# compare the resulting release catalog with a fresh installation.
v10_previous=e84df7b0fdb7d44791d96ee358ddc79afd334560
v10_before="$fixture_dir/v10-before"
mkdir "$v10_before"
git -C "$repo_dir" archive "$v10_previous" services/platform services/health | tar -x -C "$v10_before"
go build -C "$v10_before/services/platform" -o "$v10_before/migrate" ./agentsec-migrate
"$pg_bin/createdb" -O zasp_operator -T template0 v10_upgrade
v9_dsn="postgres://zasp_operator@/v10_upgrade?host=$socket_dir&sslmode=disable"
ZASP_POSTGRES_DSN="$v9_dsn" "$v10_before/migrate" install-baseline
# Prove the exact predecessor seal survives a disposable backup and restore
# before changing the catalog.
"$pg_bin/psql" -X -v ON_ERROR_STOP=1 -d v10_upgrade -c \
  "INSERT INTO public.zasp_organizations(id,name,domain) VALUES('pid_71000000-0000-4000-8000-000000000007','Restore fixture','v10-restore.invalid')"
"$pg_bin/pg_dump" -Fc -f "$fixture_dir/v10-predecessor.dump" v10_upgrade
"$pg_bin/createdb" -O zasp_operator -T template0 v10_restore
"$pg_bin/pg_restore" --exit-on-error --single-transaction -d v10_restore "$fixture_dir/v10-predecessor.dump"
restore_dsn="postgres://zasp_operator@/v10_restore?host=$socket_dir&sslmode=disable"
ZASP_POSTGRES_DSN="$restore_dsn" "$v10_before/migrate" verify-baseline
[[ "$("$pg_bin/psql" -XAt "$restore_dsn" -c "SELECT count(*) FROM public.zasp_organizations WHERE domain='v10-restore.invalid'")" == 1 ]]
export ZASP_V10_PLAN_PREDECESSOR_DSN="$restore_dsn"
export ZASP_V10_PLAN_FRESH_DSN="postgres://zasp_operator@/v2_fresh?host=$socket_dir&sslmode=disable"
export ZASP_V10_PLAN_APP_DSN="postgres://zasp_svc_api@/v2_fresh?host=$socket_dir&sslmode=disable"
export ZASP_V10_PLAN_SCHEDULER_DSN="postgres://zasp_svc_scheduler@/v2_fresh?host=$socket_dir&sslmode=disable"
export ZASP_V10_PLAN_RED_TEAM_WORKER_DSN="postgres://zasp_svc_red_team_worker@/v2_fresh?host=$socket_dir&sslmode=disable"
go test -C "$repo_dir/services/platform" -race -count=1 -v ./migrations/baseline ./cmd/zasp-plan -run '^(TestOrganizationPlan|TestPlanOperator|TestAuditExportEncryptionOnInstalledBaseline)'
ZASP_POSTGRES_DSN="$ZASP_V10_PLAN_PREDECESSOR_DSN" "$fixture_dir/current-migrate" upgrade-feature-v10
[[ "$("$pg_bin/psql" -XAt "$ZASP_V10_PLAN_PREDECESSOR_DSN" -c 'SELECT zasp_baseline.content()')" == "$fresh_catalog" ]]
[[ "$("$pg_bin/psql" -XAt "$restore_dsn" -c "SELECT status FROM zasp_org_plan.effective('pid_71000000-0000-4000-8000-000000000007')")" == legacy ]]
unset ZASP_V10_PLAN_PREDECESSOR_DSN ZASP_V10_PLAN_FRESH_DSN ZASP_V10_PLAN_APP_DSN ZASP_V10_PLAN_SCHEDULER_DSN ZASP_V10_PLAN_RED_TEAM_WORKER_DSN

if [[ "$upgrade_only" == true ]]; then exit 0; fi

# Exercise the installed public authorization and data paths, including compiled
# CLI and endpoint clients. The release fixture runs only in this throwaway DB.
export ZASP_BASELINE_RELEASE_TEST_DSN="postgres://postgres@/v2_fresh?host=$socket_dir&sslmode=disable"
go test -C "$repo_dir/services/platform" -count=1 -timeout=20m -v -run \
  '^Test((Addon|AgentPurpose|AgentActionAnalysis|TicketCohort|AgentSuggestions|CLILogin|EndpointFleet|EndpointMCP|MCPPolicy|ManagedBrowserProfile|ImportedTicketProof|EndpointPolicy|EndpointPretool|Pretool|ClaudeEnterpriseHook|Framework|Intent|PolicyReplay|Pilot|PrivateAddon|Workload|ProductionFindingVerification|TG01RepositoryIdentity|G03ApplicationInventory|TG04TG05CodeCloudGraph|TG08AdvisoryInventory|TG08bSourceLinkReview|TG12BuildAttestation|E01GitHubCoverage|E02FindingTicket|P04P05GitHubChecks|TP08RemediationReliability|TP09CRMPermissionWorkflow).*OnInstalledBaselinePostgres|ManagedEnrollmentInstalledPostgres|AssessmentReportTR07TR08TE04InstalledPostgres|T_F11T_F14InstalledFindingFixDraft|T_F15InstalledContainerFixRequiresExactSourceAuthority|T_F11T_F16InstalledFindingFixRequests|TE03CodeCloudPeriodEvidenceSnapshot|TE07CodeCloudSLAAndControlEvidenceAsOfPeriod|V8TF06TF07FindingDispositionOnInstalledBaseline)$' ./apiserver
go test -C "$repo_dir/services/platform" -count=1 -timeout=5m -v \
  -run '^Test(V8TF01FindingOccurrencesOnInstalledBaseline|V8TP02GitHubSourceRetentionOnInstalledBaseline|T_F12GitHubAssessmentPublishesExactNPMFixOnInstalledBaseline)$' ./migrations/baseline
go test -C "$repo_dir/services/platform" -count=1 -timeout=10m -v \
  -run '^TestComplianceExportOnInstalledBaselinePostgres$' ./agentsec-worker

# Exercise V3 routes against the installed database and its real role grants.
go test -C "$repo_dir/services/platform" -count=1 -timeout=15m -v -run \
  '^Test(V3|AIControlsInstalled|PrivatePlannerPricingInstalled|Calibration.*OnInstalledPostgres|QualificationRequestOnInstalledPostgres|CustomStudioRevisionProofOnInstalledDatabase|DeploymentReviewReopens|AgentPostureSeparates|RuntimeDelegationOnInstalledPostgres|ProductMCPTenantIsolated|InventoryReviewQualifiedDispatch|SyncDiscoveryReviewQualifies|OfflineAddonObservationBinds|WorkforceInventoryRegisters)' ./apiserver

# Customer administration uses the installed, sealed artifact and the API login.
go test -C "$repo_dir/services/platform" -count=1 -timeout=10m -v \
  -run '^Test(OrganizationRenameInstalled|MemberLifecycleInstalled)$' ./apiserver
