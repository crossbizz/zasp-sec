//go:build !siteworker

package main

import (
	"context"

	"github.com/zasp-ai/zasp-sec/services/platform/apiserver"
	"github.com/zasp-ai/zasp-sec/services/platform/internal/siteworker"
)

const siteWorkerBuild = siteworker.Enabled

func buildWorkerRuntime(ctx context.Context, config workerRuntimeConfig) (workerRuntimeDependencies, error) {
	return buildWorkerRuntimeWithIO(ctx, config, productionWorkerIO())
}

func newWorkerDiscoveryOutboxAuthority(database apiserver.JSONDatabase) (productionOutboxAuthority, error) {
	return apiserver.NewDiscoveryExecutionOutboxRepository(database)
}
