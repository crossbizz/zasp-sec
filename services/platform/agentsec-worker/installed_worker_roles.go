package main

import (
	"context"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/zasp-ai/zasp-sec/services/platform/apiserver"
	"github.com/zasp-ai/zasp-sec/services/platform/runtimepostgres"
)

// Projection initialization jobs run once through main. The remaining modes
// have an exact constructor in composeInstalledWorkerRuntime.
func siteWorkerModeAllowed(mode workerMode) bool {
	switch mode {
	case workerModeScheduler, workerModeDiscovery, workerModeOutbox,
		workerModeProjectionRisk, workerModeProjectionSearch, workerModeProjectionGraph,
		workerModeSecurityAgentAction, workerModeProjectionSearchInit, workerModeProjectionGraphInit:
		return true
	default:
		return false
	}
}

func openWorkerRuntimeDatabase(connectCtx context.Context, config workerRuntimeConfig) (*apiserver.PostgresJSONDatabase, error) {
	enterStartupStage("database-connect")
	poolConfig, err := runtimepostgres.ParsePoolConfig(config.PostgresDSN)
	if err != nil {
		return nil, errRuntimeUnavailable
	}
	poolConfig.MaxConns, poolConfig.MinConns = int32(config.BatchSize+2), 1
	poolConfig.HealthCheckPeriod = config.PollInterval
	pool, err := pgxpool.NewWithConfig(connectCtx, poolConfig)
	if err != nil {
		return nil, errRuntimeUnavailable
	}
	if err := pool.Ping(connectCtx); err != nil {
		pool.Close()
		return nil, errRuntimeUnavailable
	}
	enterStartupStage("database-startup-profile")
	if workerStartupGate(connectCtx, pool, config) != nil {
		pool.Close()
		return nil, errRuntimeUnavailable
	}
	database, err := apiserver.NewPostgresJSONDatabase(&workerPostgresDriver{pool: pool})
	if err != nil {
		pool.Close()
		return nil, errRuntimeUnavailable
	}
	return database, nil
}

// These roles use the same persistence, authorization and provider checks in
// both worker builds. Every unlisted mode fails closed.
func composeInstalledWorkerRuntime(ctx context.Context, config workerRuntimeConfig, database apiserver.JSONDatabase, external workerExternalIO) (workerRuntimeDependencies, error) {
	switch config.Mode {
	case workerModeOutbox:
		publisher, err := newProductionOutboxPublisherWithIO(ctx, config, external.outbox)
		if err != nil {
			return workerRuntimeDependencies{}, errRuntimeUnavailable
		}
		dependencies, err := composeOutboxWorkerRuntime(config, database, publisher.publisher, publisher.ready)
		if err != nil {
			_ = publisher.close()
			return workerRuntimeDependencies{}, errRuntimeUnavailable
		}
		dependencies.Close = publisher.close
		return dependencies, nil
	case workerModeScheduler:
		repository, err := apiserver.NewDiscoveryExecutionRepository(database, apiserver.DiscoveryExecutionAuthorityScheduler)
		if err != nil {
			return workerRuntimeDependencies{}, errRuntimeUnavailable
		}
		processor, err := newSchedulerProcessor(schedulerProcessorConfig{Authority: repository, WorkerID: config.WorkerID, LeaseSeconds: int(config.LeaseDuration / time.Second), BatchSize: config.BatchSize, ParserVersion: config.ParserVersion, ToolVersion: config.ToolVersion, Now: func() time.Time { return time.Now().UTC() }, NewLeaseToken: newWorkerLeaseToken})
		if err != nil {
			return workerRuntimeDependencies{}, errRuntimeUnavailable
		}
		return workerRuntimeDependencies{Processor: readinessGatedWorkerProcessor{delegate: processor, ready: repository.Ready}, Ready: repository.Ready, Close: func() error { return nil }}, nil
	case workerModeSecurityAgentAction:
		privateKey, err := loadSecurityAgentActionPrivateKey(config.GatewaySigningPrivateFile)
		if err != nil {
			return workerRuntimeDependencies{}, errRuntimeUnavailable
		}
		return composeSecurityAgentActionWorkerRuntime(config, database, privateKey)
	case workerModeDiscovery:
		discovery, err := newProductionDiscoveryDependenciesWithIO(productionDiscoveryDependenciesConfig(config), external.discovery)
		if err != nil {
			return workerRuntimeDependencies{}, errRuntimeUnavailable
		}
		dependencies, err := composeDiscoveryWorkerRuntime(config, database, discovery)
		if err != nil {
			_ = discovery.Close()
			return workerRuntimeDependencies{}, errRuntimeUnavailable
		}
		return dependencies, nil
	case workerModeProjectionRisk:
		enterStartupStage("projection-risk-authority")
		repository, err := apiserver.NewDiscoveryExecutionRepository(database, apiserver.DiscoveryExecutionAuthorityProjectionRisk)
		if err != nil {
			return workerRuntimeDependencies{}, errRuntimeUnavailable
		}
		projector, err := newProductionRiskProjection(repository)
		if err != nil {
			return workerRuntimeDependencies{}, errRuntimeUnavailable
		}
		return composeProjectionWorkerRuntime(config, database, projector)
	case workerModeProjectionSearch:
		projector, err := newProductionSearchProjection(ctx, config)
		if err != nil {
			return workerRuntimeDependencies{}, errRuntimeUnavailable
		}
		return composeProjectionWorkerRuntime(config, database, projector)
	case workerModeProjectionGraph:
		projector, err := newProductionGraphProjection(ctx, config)
		if err != nil {
			return workerRuntimeDependencies{}, errRuntimeUnavailable
		}
		return composeProjectionWorkerRuntime(config, database, projector)
	default:
		return workerRuntimeDependencies{}, errRuntimeUnavailable
	}
}
