// Package rolloutreadback composes scoped provider reads with the rollout store.
package rolloutreadback

import (
	"context"
	"slices"
	"time"

	"github.com/aws/aws-sdk-go-v2/service/ecr"
	"github.com/zasp-ai/zasp-sec/services/platform/assessmentreport"
	"github.com/zasp-ai/zasp-sec/services/platform/connectors/collection"
	"github.com/zasp-ai/zasp-sec/services/platform/connectors/ecrdiscovery"
	"github.com/zasp-ai/zasp-sec/services/platform/connectors/githubdiscovery"
	"github.com/zasp-ai/zasp-sec/services/platform/connectors/kubernetesdiscovery"
	"github.com/zasp-ai/zasp-sec/services/platform/deploymentverification"
	"github.com/zasp-ai/zasp-sec/services/platform/domain"
)

type EvidencePosition struct {
	ReaderID, EvidenceID domain.ProductID
	Cursor               uint64
}

type KubernetesReader interface {
	ReadDeployment(context.Context, []byte, kubernetesdiscovery.DeploymentReadbackRequest) (kubernetesdiscovery.DeploymentReadback, error)
}

type RolloutStore interface {
	Target(context.Context, deploymentverification.Key) (deploymentverification.Target, error)
	ApplyDeployment(context.Context, deploymentverification.Key, deploymentverification.Deployment, time.Time) (deploymentverification.Status, error)
	RunningImageTarget(context.Context, deploymentverification.Key, deploymentverification.RunningImage, time.Time) (deploymentverification.Target, error)
	ApplyRunningImageAssessment(context.Context, deploymentverification.Key, deploymentverification.RunningImage, deploymentverification.Assessment, time.Time) (deploymentverification.Status, error)
}

type Observer struct {
	Store RolloutStore
	Clock func() time.Time
}

func (observer Observer) ObserveDeployment(ctx context.Context, key deploymentverification.Key, request kubernetesdiscovery.DeploymentReadbackRequest, position EvidencePosition, reader KubernetesReader, credential []byte) (deploymentverification.Status, error) {
	var empty deploymentverification.Status
	if observer.Store == nil || observer.Clock == nil || reader == nil || request.Scope != key.Scope || !position.valid() {
		return empty, deploymentverification.ErrEvidence
	}
	if err := collection.RequireScopedProductEffect(ctx, request.EffectID, key.Scope); err != nil {
		return empty, err
	}
	target, err := observer.Store.Target(ctx, key)
	if err != nil {
		return empty, err
	}
	if position.ReaderID != target.DeploymentReaderID || request.DeploymentUID != target.DeploymentUID || request.ServiceUID != target.ServiceUID || request.ContainerName != target.ContainerName {
		return empty, deploymentverification.ErrEvidence
	}
	readback, providerErr := reader.ReadDeployment(ctx, credential, request)
	if err := collection.CheckEffectBoundary(ctx); err != nil {
		return empty, err
	}
	if providerErr == nil && (readback.DeploymentUID != target.DeploymentUID || readback.ServiceUID != target.ServiceUID || readback.ContainerName != target.ContainerName || readback.ObservedAt.IsZero()) {
		return empty, deploymentverification.ErrEvidence
	}
	now := observer.Clock().UTC()
	value := deploymentverification.Deployment{
		Observation: position.observation(key.Scope, now, now), WorkloadID: target.WorkloadID,
		DeploymentUID: target.DeploymentUID, ServiceUID: target.ServiceUID, ContainerName: target.ContainerName,
	}
	if providerErr == nil {
		value.ObservedAt, value.ExpectedReplicas, value.Instances, value.Complete = readback.ObservedAt, readback.ExpectedReplicas, readback.Instances, true
	}
	status, err := observer.Store.ApplyDeployment(ctx, key, value, now)
	if err != nil {
		return empty, err
	}
	return status, providerErr
}

type NPMImageReader struct {
	Registry   ecrdiscovery.Client
	Source     ecrdiscovery.Source
	Platform   ecrdiscovery.Platform
	Advisories githubdiscovery.NPMAdvisorySnapshot
}

type ImageReadback struct {
	EffectID, RunningDigest string
	DeploymentEvidenceID    domain.ProductID
	Grant                   assessmentreport.Grant
	Envelope                assessmentreport.Envelope
	Report, Signature       []byte
}

func (observer Observer) ObserveNPMImage(ctx context.Context, key deploymentverification.Key, request ImageReadback, position EvidencePosition, reader NPMImageReader) (deploymentverification.Status, error) {
	var empty deploymentverification.Status
	if observer.Store == nil || observer.Clock == nil || reader.Registry == nil || reader.Source.Scope != key.Scope || request.Grant.Scope != key.Scope || !position.valid() {
		return empty, deploymentverification.ErrEvidence
	}
	if err := collection.RequireScopedProductEffect(ctx, request.EffectID, key.Scope); err != nil {
		return empty, err
	}
	source := reader.Source
	running := deploymentverification.RunningImage{
		DeploymentEvidenceID: request.DeploymentEvidenceID,
		Digest:               request.RunningDigest,
		Repository:           source.AccountID + ".dkr.ecr." + source.Region + ".amazonaws.com/" + source.Repository,
		EffectID:             request.EffectID,
	}
	target, err := observer.Store.RunningImageTarget(ctx, key, running, observer.Clock().UTC())
	if err != nil {
		return empty, err
	}
	if position.ReaderID != target.AssessmentReaderID || request.Grant.ProducerID != target.AssessmentReaderID || request.Grant.Subject.ImageDigest != target.ReplacementDigest || target.Ecosystem != "npm" {
		return empty, deploymentverification.ErrEvidence
	}
	manifest, providerErr := ecrdiscovery.ReadManifest(ctx, guardedRegistry{reader.Registry}, source, running.Digest, reader.Platform)
	now := observer.Clock().UTC()
	value := deploymentverification.Assessment{
		Observation: position.observation(key.Scope, now, now),
		Digest:      target.ReplacementDigest, Ecosystem: target.Ecosystem, Package: target.Package, Advisory: target.Advisory,
	}
	if providerErr == nil {
		if manifest.ImageDigest != target.ReplacementDigest {
			return empty, deploymentverification.ErrEvidence
		}
		inventory, bindErr := ecrdiscovery.BindNPMInventory(manifest, request.Grant, request.Envelope, request.Report, request.Signature, now)
		if bindErr != nil {
			return empty, bindErr
		}
		value.AssessedAt, value.ReportReceipt = inventory.AssessedAt, inventory.ReportReceipt
		value.Versions, value.AdvisorySnapshot, value.Affected = classifyNPMImage(ctx, inventory, target, reader.Advisories)
		value.Complete = value.AdvisorySnapshot != ""
	}
	if err := collection.CheckEffectBoundary(ctx); err != nil {
		return empty, err
	}
	now = observer.Clock().UTC()
	value.IngestedAt = now
	status, err := observer.Store.ApplyRunningImageAssessment(ctx, key, running, value, now)
	if err != nil {
		return empty, err
	}
	return status, providerErr
}

func classifyNPMImage(ctx context.Context, inventory ecrdiscovery.NPMInventory, target deploymentverification.Target, feed githubdiscovery.NPMAdvisorySnapshot) ([]string, string, bool) {
	if inventory.Coverage != "complete" {
		return nil, "", false
	}
	return matchNPMVersions(ctx, inventory.Packages, target, feed)
}

func matchNPMVersions(ctx context.Context, packages []assessmentreport.Package, target deploymentverification.Target, feed githubdiscovery.NPMAdvisorySnapshot) ([]string, string, bool) {
	var versions []string
	for _, component := range packages {
		if component.Ecosystem == target.Ecosystem && component.Name == target.Package {
			versions = append(versions, component.Version)
		}
	}
	slices.Sort(versions)
	versions = slices.Compact(versions)
	if feed == nil || ctx.Err() != nil || len(versions) > 1000 {
		return nil, "", false
	}
	queries := make([]githubdiscovery.NPMIdentity, 0, len(versions))
	for _, version := range versions {
		queries = append(queries, githubdiscovery.NPMIdentity{Name: target.Package, Version: version})
	}
	snapshot, matches, err := feed.MatchNPMVersions(ctx, queries)
	if err != nil || snapshot == "" || ctx.Err() != nil || len(matches) > 10_000 {
		return versions, "", false
	}
	affected := false
	for _, match := range matches {
		if !slices.Contains(queries, match.NPMIdentity) || match.AdvisoryID == "" {
			return versions, "", false
		}
		affected = affected || match.AdvisoryID == target.Advisory
	}
	return versions, snapshot, affected
}

func (position EvidencePosition) valid() bool {
	return !position.ReaderID.IsZero() && !position.EvidenceID.IsZero() && position.Cursor != 0
}

func (position EvidencePosition) observation(scope domain.Scope, observed, ingested time.Time) deploymentverification.Observation {
	return deploymentverification.Observation{Scope: scope, ReaderID: position.ReaderID, EvidenceID: position.EvidenceID, Cursor: position.Cursor, ObservedAt: observed, IngestedAt: ingested}
}

type guardedRegistry struct{ client ecrdiscovery.Client }

func (registry guardedRegistry) BatchGetImage(ctx context.Context, input *ecr.BatchGetImageInput, options ...func(*ecr.Options)) (*ecr.BatchGetImageOutput, error) {
	if err := collection.CheckEffectBoundary(ctx); err != nil {
		return nil, err
	}
	return registry.client.BatchGetImage(ctx, input, options...)
}
