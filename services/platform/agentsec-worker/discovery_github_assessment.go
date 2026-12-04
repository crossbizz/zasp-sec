package main

import (
	"context"
	"strconv"
	"time"

	"github.com/zasp-ai/zasp-sec/services/platform/connectors/collection"
	"github.com/zasp-ai/zasp-sec/services/platform/connectors/githubdiscovery"
)

type githubRepositoryAssessor interface {
	AssessSelectedNPMLock(context.Context, []byte, githubdiscovery.SelectedRepositoryAssessment, func(context.Context, githubdiscovery.SelectedRepositoryAssessment) error, githubdiscovery.NPMAdvisorySnapshot) (githubdiscovery.NPMAssessment, error)
}

// AssessGitHubRepository borrows the existing read-only installation credential
// for the exact scoped collection effect. checkSelection must confirm the
// durable requested repository, commit and scan-enabled state on every call.
func (api *discoveryBearerCollectionAPI) AssessGitHubRepository(ctx context.Context, material *collection.CredentialMaterial, credential collection.CredentialRequest, target githubdiscovery.SelectedRepositoryAssessment, checkSelection func(context.Context, githubdiscovery.SelectedRepositoryAssessment) error, advisories githubdiscovery.NPMAdvisorySnapshot) (githubdiscovery.NPMAssessment, error) {
	var result githubdiscovery.NPMAssessment
	if api == nil || api.provider != collection.ProviderGitHub || credential.Provider != collection.ProviderGitHub || credential.Class != collection.CredentialGitHubInstallation || credential.Scope != target.Scope ||
		credential.ExpectedSubject.Kind != "github_installation" || credential.ExpectedSubject.ID != strconv.FormatInt(target.InstallationID, 10) || checkSelection == nil {
		return result, discoveryCredentialFailure(ctx, collection.FailureMalformed)
	}
	if err := collection.RequireScopedProductEffect(ctx, credential.EffectID, target.Scope); err != nil {
		return result, err
	}
	if err := checkSelection(ctx, target); err != nil {
		return result, err
	}
	assessor, ok := api.github.(githubRepositoryAssessor)
	if !ok || nilDiscoveryClientDependency(assessor) {
		return result, discoveryCredentialFailure(ctx, collection.FailureMalformed)
	}
	err := material.Use(credential, func(raw []byte) error {
		envelope, err := decodeDiscoveryCredentialEnvelope(raw)
		if err != nil {
			return discoveryCredentialFailure(ctx, collection.FailureMalformed)
		}
		defer envelope.Destroy()
		if envelope.Provider != collection.ProviderGitHub || envelope.SubjectKind != credential.ExpectedSubject.Kind || envelope.SubjectID != credential.ExpectedSubject.ID {
			return discoveryCredentialFailure(ctx, collection.FailureMalformed)
		}
		if !envelope.ExpiresAt.After(time.Now()) {
			return discoveryCredentialFailure(ctx, collection.FailureRetryable)
		}
		result, err = assessor.AssessSelectedNPMLock(ctx, envelope.BearerToken, target, func(checkCtx context.Context, selection githubdiscovery.SelectedRepositoryAssessment) error {
			if selection != target {
				return collection.ErrContract
			}
			if err := collection.RequireScopedProductEffect(checkCtx, credential.EffectID, target.Scope); err != nil {
				return err
			}
			return checkSelection(checkCtx, selection)
		}, advisories)
		return err
	})
	if err != nil {
		return githubdiscovery.NPMAssessment{}, err
	}
	if result.Subject != target.NPMAssessmentSubject {
		return githubdiscovery.NPMAssessment{}, collection.ErrContract
	}
	if err := collection.RequireScopedProductEffect(ctx, credential.EffectID, target.Scope); err != nil {
		return githubdiscovery.NPMAssessment{}, err
	}
	if err := checkSelection(ctx, target); err != nil {
		return githubdiscovery.NPMAssessment{}, err
	}
	return result, nil
}
