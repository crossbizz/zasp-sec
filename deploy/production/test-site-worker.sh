#!/usr/bin/env bash
set -euo pipefail

cd "$(dirname "$0")/../../services/platform/agentsec-worker"
# Compile the production files for this build tag and only its offline fixtures.
selected=$(go list -tags siteworker -f '{{range .GoFiles}}{{println .}}{{end}}' .)
sources=()
while IFS= read -r source; do
  sources+=("$source")
done <<< "$selected"
checks='TestSite.*|TestDiscoveryProcessorAppliesCompleteSnapshotAndAcknowledgesLast|TestDiscoveryProcessorRejectsForeignHydratedInputBeforeCollectorFactory'
checks+='|TestOutboxProcessorRejectsForeignTopicAndScopeBeforePublish|TestOutboxProcessorRejectsPayloadDigestDriftBeforePublish'
checks+='|TestOutboxProcessorPublishesDiscoveryJobsAndAcknowledgesProviderMessages|TestSchedulerProcessorRequestsDeterministicSyncBeforeAdvancing'
go test -tags siteworker -count=1 -run "^(${checks})$" "${sources[@]}" \
  site_worker_test.go site_worker_queue_test.go discovery_siteworker_test.go \
  execution_runtime_test.go outbox_runtime_test.go scheduler_runtime_test.go
go test -tags siteworker -count=1 -run '^TestSite' ../redteam/probes ../cmd/zasp-authorization-reconcile
