//go:build siteworker

package main

import (
	"context"
	"time"

	"github.com/zasp-ai/zasp-sec/services/platform/apiserver"
	"github.com/zasp-ai/zasp-sec/services/platform/internal/siteworker"
	"github.com/zasp-ai/zasp-sec/services/platform/runtimeservices"
)

const siteWorkerBuild = siteworker.Enabled

func validGitHubChecksWorkerConfig(config workerRuntimeConfig) bool {
	return config.GitHubChecksReadAppID == "" && config.GitHubChecksReadKeyReference == "" && config.GitHubChecksWriteAppID == "" && config.GitHubChecksWriteKeyReference == ""
}

func addGitHubChecksQueue(_ context.Context, base workerProcessor, _ apiserver.JSONDatabase, config workerRuntimeConfig) (workerProcessor, func(), error) {
	if !validGitHubChecksWorkerConfig(config) {
		return nil, nil, errRuntimeUnavailable
	}
	return base, func() {}, nil
}

func buildWorkerRuntime(ctx context.Context, config workerRuntimeConfig) (workerRuntimeDependencies, error) {
	return buildSiteWorkerRuntime(ctx, config)
}

func buildSiteWorkerRuntime(ctx context.Context, config workerRuntimeConfig) (workerRuntimeDependencies, error) {
	if !siteWorkerModeAllowed(config.Mode) || !validWorkerRuntimeConfig(config) {
		return workerRuntimeDependencies{}, errWorkerConfiguration
	}
	// The installed action worker has a gateway signing key, but no authority
	// to modify provider resources. Require the site's existing identity.
	if config.RemediationRoleARN != "" || config.RemediationTokenFile != "" || config.RemediationSecretPrefix != "" {
		return workerRuntimeDependencies{}, errWorkerConfiguration
	}
	if config.GitHubOpenGrepScannerFile != "" || config.GitHubTrivyScannerFile != "" {
		return workerRuntimeDependencies{}, errWorkerConfiguration
	}

	connectCtx, cancel := context.WithTimeout(ctx, minDuration(config.LeaseDuration/2, 5*time.Second))
	defer cancel()
	connection, err := openWorkerRuntimeDatabase(connectCtx, config)
	if err != nil {
		return workerRuntimeDependencies{}, err
	}
	database := (*siteWorkerDatabase)(connection)
	external := workerExternalIO{discovery: newProductionDiscoveryIO, outbox: newProductionOutboxIO}
	if config.Mode == workerModeDiscovery || config.Mode == workerModeScheduler {
		installed, err := database.TemporalDiscoveryAvailable(connectCtx, config.DatabaseAuthority)
		if err != nil {
			_ = database.Close()
			return workerRuntimeDependencies{}, errRuntimeUnavailable
		}
		if installed {
			return buildTemporalDiscoveryRuntime(ctx, config, database, external)
		}
	}

	enterStartupStage("compose:" + string(config.Mode))
	dependencies, err := composeInstalledWorkerRuntime(connectCtx, config, database, external)
	if err != nil {
		_ = database.Close()
		return workerRuntimeDependencies{}, err
	}
	dependencies.Close = closeWorkerRuntimeDatabase(config.Mode, dependencies.Close, database.Close)
	enterStartupStage("runtime-services")
	services, err := runtimeservices.Connect(ctx, config.RuntimeServices)
	if err != nil {
		_ = dependencies.Close()
		return workerRuntimeDependencies{}, errRuntimeUnavailable
	}
	if services != nil {
		ready := dependencies.Ready
		dependencies.Ready = func(ctx context.Context) error {
			if err := services.Ready(ctx); err != nil {
				return err
			}
			return ready(ctx)
		}
		dependencies.Close = closeWorkerRuntimeServices(dependencies.Close, services.Close)
	}
	if config.Mode == workerModeOutbox {
		dependencies = joinDiscoveryOutboxRuntime(dependencies, config.ShutdownTimeout)
	}
	return dependencies, nil
}
