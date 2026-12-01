#!/usr/bin/env bash
# Exercise the product handlers against this checkout's installed, sealed database.
set -euo pipefail
if [[ "$#" -ne 1 ]]; then
  echo "Usage: $0 GO_TEST_EVENT_FILE" >&2
  exit 2
fi
events="$1"
repo_dir="$(git rev-parse --show-toplevel)"
pg_bin="$(pg_config --bindir)"
fixture_dir="$(mktemp -d)"
pg_data="$fixture_dir/data"
socket_dir="$fixture_dir/socket"
cleanup() {
  if [[ -f "$pg_data/postmaster.pid" ]]; then
    "$pg_bin/pg_ctl" -D "$pg_data" -m fast -w stop >/dev/null
  fi
  rm -rf -- "$fixture_dir"
}
trap cleanup EXIT
mkdir -m 0700 "$socket_dir"
case "$("$pg_bin/postgres" --version)" in
  "postgres (PostgreSQL) 18."*) ;;
  *) echo "Core access acceptance requires PostgreSQL 18" >&2; exit 1 ;;
esac
"$pg_bin/initdb" -D "$pg_data" -U postgres --auth=trust --no-locale --encoding=UTF8 >/dev/null
"$pg_bin/pg_ctl" -D "$pg_data" -l "$fixture_dir/postgres.log" -w \
  -o "-k $socket_dir -c listen_addresses='' -c unix_socket_permissions=0700" start >/dev/null
export PGHOST="$socket_dir" PGPORT=5432 PGUSER=postgres
"$pg_bin/psql" -X -v ON_ERROR_STOP=1 -d postgres -c 'CREATE ROLE zasp_operator LOGIN CREATEROLE BYPASSRLS' >/dev/null
"$pg_bin/createdb" -O zasp_operator -T template0 core_acceptance
export ZASP_POSTGRES_DSN="postgres://zasp_operator@/core_acceptance?host=$socket_dir&sslmode=disable"
go build -C "$repo_dir/services/platform" -o "$fixture_dir/agentsec-migrate" ./agentsec-migrate
"$fixture_dir/agentsec-migrate" install-baseline
"$fixture_dir/agentsec-migrate" verify-baseline
export ZASP_BASELINE_RELEASE_TEST_DSN="postgres://postgres@/core_acceptance?host=$socket_dir&sslmode=disable"

cases=(
  TestCoreReleaseRoutes
  TestCoreReleaseComplianceSurfaces
  TestCoreEdgeAcceptsTraefikHostnameOnlyFromTrustedIngress
  TestCoreReleaseBootstrapCapabilities
  TestCoreReleaseRuntimeScope
  TestRelationshipGraphQuery
  TestInstalledRelationshipGraphRead
  TestTwoRouteProviderCollection
  TestTwoRouteProviderReconciliationPostgres
  TestProviderRemediationOnInstalledBaselinePostgres
  TestHostedGatewayOnInstalledBaselinePostgres
  TestRelationshipGraphReconciliation
  TestRelationshipMigrationPinsTheCompiledRuleCatalogDigest
  TestMemberLifecycleInstalled
  TestMemberManagementThroughProductRouter
  TestMemberInvitationRecoveryAndOrganizationBinding
  TestMemberDirectoryFillsHistoricalProfilesOnlyFromMatchingProviderRecords
  TestMemberInvitationToExistingProviderAccount
  TestOrganizationRenameInstalled
  TestBuiltInRolePermissionSnapshot
  TestOrganizationIdentityBinding
  TestDeploymentConsole
  TestDeploymentAdminPointersAndDisabledRoute
  TestConsoleCredentialLoadingFailsClosed
  TestRuntimeConfigServesSaaSOnlyWithNango
  TestConfiguredIntegrationsUsesTheServiceKeyPublicInventory
  TestWorkflowCatalogFollowsLiveNangoAvailability
  TestNangoCatalogSurfaceUsesCurrentProviderBindings
  TestNangoCatalogSurfacePreservesRequestBoundary
  TestWorkflowHandlerPublishesReferenceConnectorsOnlyWhenTheirLiveCapabilityIsReady
  TestNangoOAuthProviderBindsLifecycleToExactTenantAndPrivateAuthority
  TestNangoOAuthProviderRejectsAuthorityDriftBeforeNangoIO
  TestNangoOAuthProviderRejectsMalformedWorkspaceProofBeforeActivation
  TestProductionProxyClientUsesOnlyPrivateNangoAuthorityAndOpaqueConnection
  TestEnrollmentBindingPinsEveryScopeDimensionAndSensor
  TestSensorEnrollmentRotationHeartbeatAndScope
  TestSensorEnrollmentBindingStableAcrossRotationAndScopedAgainstReuse
  TestSensorPublicHTTPHandlerRevealsFreshCredentialOnceAndRejectsReplay
)
selection="$(IFS='|'; echo "${cases[*]}")"
TEST_POSTGRES_DSN="$ZASP_BASELINE_RELEASE_TEST_DSN" \
  go test -C "$repo_dir/services/platform" -race -count=1 -timeout=12m -json -run "^($selection)$" \
  ./apiserver ./identity ./authorization ./deploymentadmin ./agentsec-api ./connectors/nango ./sensor ./migrations/baseline | tee "$events"
go test -C "$repo_dir/services/event-ingest" -race -count=1 -timeout=3m -json -run '^TestCoreEventIngress' . | tee -a "$events"
cases+=(TestCoreEventIngressPreservesTokenAndScopeChecks TestCoreEventIngressRequiresExplicitPeerNetworks)
# Require each provider's acceptance scenario as well as the top-level result.
for provider in microsoft gcp; do
  cases+=("TestTwoRouteProviderCollection/$provider" "TestTwoRouteProviderReconciliationPostgres/$provider")
done
# Go also succeeds for an empty selection and for skipped opt-in tests.
python3 - "$events" "${cases[@]}" <<'PY'
import json
import sys

with open(sys.argv[1], encoding="utf-8") as source:
    events = (json.loads(line) for line in source)
    passed = {e.get("Test") for e in events if e.get("Action") == "pass"}
missing = set(sys.argv[2:]) - passed
if missing:
    sys.exit("Missing passing core access tests: " + ", ".join(sorted(missing)))
PY
