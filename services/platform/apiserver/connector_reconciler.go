package apiserver

import (
	"context"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"sync"
	"sync/atomic"
	"time"

	"github.com/zasp-ai/zasp-sec/services/platform/domain"
)

type ConnectorReconciliationRepository interface {
	RecoverExpiredFinalAttempts(context.Context, string, int, int) (int, error)
	ClaimReconciliation(context.Context, string, int, int) ([]ConnectorEffectLease, error)
	CompleteOAuthReconciliation(context.Context, ConnectorEffectLease, OAuthCompletion) (OAuthCompletionRecord, error)
	CompleteConnectorCleanupReconciliation(context.Context, ConnectorEffectLease) (ConnectorEffectTransition, error)
	CompletePKCECleanupReconciliation(context.Context, ConnectorEffectLease) (ConnectorEffectTransition, error)
	QuarantineConnectorReconciliation(context.Context, ConnectorEffectLease, string) (ConnectorEffectTransition, error)
	FailConnectorReconciliation(context.Context, ConnectorEffectLease, string) (ConnectorEffectTransition, error)
	CompleteConnectorRevocation(context.Context, ConnectorEffectLease) (ConnectorEffectTransition, error)
}

type connectorReconciliationAdmission interface {
	checkReconciliationAdmission(context.Context, ConnectorEffectLease) error
}

type ConnectorReconcilerConfig struct {
	Repository   ConnectorReconciliationRepository
	Workflows    connectorWorkflowReader
	Registry     *ConnectorProviderRegistry
	Secrets      ConnectorOAuthSecretStore
	Owner        string
	LeaseSeconds int
	Limit        int
	Interval     time.Duration
}

type ConnectorReconciler struct {
	repository   ConnectorReconciliationRepository
	workflows    connectorWorkflowReader
	registry     *ConnectorProviderRegistry
	secrets      ConnectorOAuthSecretStore
	owner        string
	leaseSeconds int
	limit        int
	interval     time.Duration
	ready        atomic.Bool
	slots        chan struct{}
	workers      sync.WaitGroup
}

func NewConnectorReconciler(config ConnectorReconcilerConfig) (*ConnectorReconciler, error) {
	if nilInterface(config.Repository) || nilInterface(config.Workflows) || nilInterface(config.Secrets) || config.Registry == nil || len(config.Owner) < 3 || len(config.Owner) > 128 || config.LeaseSeconds < 5 || config.LeaseSeconds > 300 || config.Limit < 1 || config.Limit > 100 || config.Interval < 10*time.Millisecond || config.Interval > time.Minute {
		return nil, ErrRepositoryConfiguration
	}
	return &ConnectorReconciler{repository: config.Repository, workflows: config.Workflows, registry: config.Registry, secrets: config.Secrets, owner: config.Owner, leaseSeconds: config.LeaseSeconds, limit: config.Limit, interval: config.Interval, slots: make(chan struct{}, config.Limit)}, nil
}

func (reconciler *ConnectorReconciler) Ready() bool {
	return reconciler != nil && reconciler.ready.Load()
}

func (reconciler *ConnectorReconciler) Run(ctx context.Context) error {
	if reconciler == nil || ctx == nil {
		return ErrRepositoryConfiguration
	}
	ctx = withConnectorMaintenance(ctx)
	delay := time.Duration(0)
	for {
		if delay > 0 {
			timer := time.NewTimer(delay)
			select {
			case <-ctx.Done():
				if !timer.Stop() {
					<-timer.C
				}
				return reconciler.waitForShutdown(ctx)
			case <-timer.C:
			}
		}
		claimHealthy, err := reconciler.dispatchAvailable(ctx)
		if err != nil && !claimHealthy {
			reconciler.ready.Store(false)
			if delay < 30*time.Second {
				if delay == 0 {
					delay = reconciler.interval
				} else {
					delay *= 2
				}
				if delay > 30*time.Second {
					delay = 30 * time.Second
				}
			}
		} else {
			reconciler.ready.Store(true)
			delay = reconciler.interval
		}
	}
}

func (reconciler *ConnectorReconciler) dispatchAvailable(ctx context.Context) (bool, error) {
	if reconciler == nil || ctx == nil || ctx.Err() != nil {
		return false, ErrRepositoryOperation
	}
	if _, err := reconciler.repository.RecoverExpiredFinalAttempts(ctx, reconciler.owner, reconciler.leaseSeconds, reconciler.limit); err != nil {
		return false, err
	}
	available := cap(reconciler.slots) - len(reconciler.slots)
	if available < 1 {
		return true, nil
	}
	leases, err := reconciler.repository.ClaimReconciliation(ctx, reconciler.owner, reconciler.leaseSeconds, available)
	if err != nil {
		return false, err
	}
	for _, lease := range leases {
		reconciler.slots <- struct{}{}
		reconciler.workers.Add(1)
		go func(item ConnectorEffectLease) {
			defer reconciler.workers.Done()
			defer func() { <-reconciler.slots }()
			_ = reconciler.reconcileLease(ctx, item)
		}(lease)
	}
	return true, nil
}

func (reconciler *ConnectorReconciler) waitForShutdown(ctx context.Context) error {
	done := make(chan struct{})
	go func() {
		reconciler.workers.Wait()
		close(done)
	}()
	timer := time.NewTimer(2 * time.Second)
	defer timer.Stop()
	select {
	case <-done:
	case <-timer.C:
	}
	return ctx.Err()
}

func (reconciler *ConnectorReconciler) reconcileOnce(ctx context.Context) error {
	_, err := reconciler.reconcileBatch(ctx)
	return err
}

func (reconciler *ConnectorReconciler) reconcileBatch(ctx context.Context) (bool, error) {
	if reconciler == nil || ctx == nil || ctx.Err() != nil {
		return false, ErrRepositoryOperation
	}
	ctx = withConnectorMaintenance(ctx)
	if _, err := reconciler.repository.RecoverExpiredFinalAttempts(ctx, reconciler.owner, reconciler.leaseSeconds, reconciler.limit); err != nil {
		return false, err
	}
	leases, err := reconciler.repository.ClaimReconciliation(ctx, reconciler.owner, reconciler.leaseSeconds, reconciler.limit)
	if err != nil {
		return false, err
	}
	if len(leases) == 0 {
		return true, nil
	}
	return true, runConnectorReconciliationBatch(ctx, leases, reconciler.reconcileLease)
}

func runConnectorReconciliationBatch(ctx context.Context, leases []ConnectorEffectLease, reconcile func(context.Context, ConnectorEffectLease) error) error {
	results := make(chan error, len(leases))
	var workers sync.WaitGroup
	workers.Add(len(leases))
	for _, lease := range leases {
		go func(item ConnectorEffectLease) {
			defer workers.Done()
			results <- reconcile(ctx, item)
		}(lease)
	}
	workers.Wait()
	close(results)
	var result error
	for err := range results {
		result = errors.Join(result, err)
	}
	return result
}

func (reconciler *ConnectorReconciler) reconcileLease(ctx context.Context, lease ConnectorEffectLease) error {
	now := time.Now()
	finalizationDeadline := lease.LeaseExpiresAt.Add(-100 * time.Millisecond)
	if !finalizationDeadline.After(now) {
		return reconciler.quarantineExpiredFinalAttempt(ctx, lease)
	}
	providerReserve := 2 * time.Second
	if available := finalizationDeadline.Sub(now); providerReserve >= available {
		providerReserve = available / 3
	}
	providerDeadline := finalizationDeadline.Add(-providerReserve)
	if !providerDeadline.After(now) {
		return reconciler.quarantineExpiredFinalAttempt(ctx, lease)
	}
	providerContext, cancel := context.WithDeadline(ctx, providerDeadline)
	defer cancel()
	finalizationContext, finalize := context.WithDeadline(context.WithoutCancel(ctx), finalizationDeadline)
	defer finalize()
	if lease.Operation == "pkce_cleanup" {
		if err := reconciler.secrets.Delete(providerContext, lease.ConnectionReference); err != nil {
			if lease.Attempt >= 100 {
				_, quarantineErr := reconciler.repository.QuarantineConnectorReconciliation(finalizationContext, lease, "pkce_cleanup_ambiguous")
				return quarantineErr
			}
			return err
		}
		_, err := reconciler.repository.CompletePKCECleanupReconciliation(finalizationContext, lease)
		return reconciler.quarantineFinalAttempt(finalizationContext, lease, "pkce_cleanup_ambiguous", err)
	}
	if lease.Operation == "revoke" {
		return reconciler.reconcileRevocation(providerContext, finalizationContext, lease)
	}
	if lease.Operation != "authorize" {
		return reconciler.failAfterCleanup(providerContext, finalizationContext, lease, nil, "unsupported_reconciliation")
	}
	if admission, ok := reconciler.repository.(connectorReconciliationAdmission); ok && lease.LastErrorCode != "cleanup_pending" {
		if err := admission.checkReconciliationAdmission(providerContext, lease); err != nil {
			if errors.Is(err, errOrganizationPlanRequired) {
				return reconciler.failAfterCleanup(providerContext, finalizationContext, lease, nil, "plan_required")
			}
			return err
		}
	}
	scope, err := connectorLeaseScope(lease)
	if err != nil {
		return err
	}
	workflow, err := reconciler.workflows.GetWorkflow(withConnectorLease(providerContext, lease), scope, "integration", lease.IntegrationID)
	providerKey, configuration, valid := authorizedOAuthIntegration(workflow, lease.IntegrationID)
	definition, ready := reconciler.registry.Provider(providerContext, providerKey)
	if lease.LastErrorCode == "cleanup_pending" {
		provider, providerErr := connectorOAuthProvider(definition, configuration)
		if err != nil || !valid || !ready || definition.AuthorityProvider != lease.Provider || providerErr != nil {
			return reconciler.quarantineFinalAttempt(finalizationContext, lease, "provider_cleanup_ambiguous", ErrRepositoryUnavailable)
		}
		if err := provider.Discard(providerContext, lease.ID, false); err != nil {
			if lease.Attempt >= 100 {
				_, quarantineErr := reconciler.repository.QuarantineConnectorReconciliation(finalizationContext, lease, "provider_cleanup_ambiguous")
				return quarantineErr
			}
			return err
		}
		_, err = reconciler.repository.CompleteConnectorCleanupReconciliation(finalizationContext, lease)
		return reconciler.quarantineFinalAttempt(finalizationContext, lease, "provider_cleanup_ambiguous", err)
	}
	if err != nil || !valid || !ready {
		return reconciler.quarantineFinalAttempt(finalizationContext, lease, "provider_outcome_ambiguous", ErrRepositoryUnavailable)
	}
	if definition.AuthorityProvider != lease.Provider || !equalStringSet(definition.RequestedScopes, lease.RequestedScopes) {
		return reconciler.failAfterCleanup(providerContext, finalizationContext, lease, nil, "authorization_intent_changed")
	}
	expected := connectorAuthorizationIntentDigestValues(scope, lease.PrincipalID, workflow, lease.IntegrationID, lease.OAuthAttemptID, lease.Provider, configuration, definition.RequestedScopes)
	actual, decodeErr := hex.DecodeString(lease.RequestDigest)
	provider, providerErr := connectorOAuthProvider(definition, configuration)
	if decodeErr != nil || subtle.ConstantTimeCompare(actual, expected[:]) != 1 || providerErr != nil {
		return reconciler.failAfterCleanup(providerContext, finalizationContext, lease, provider, "authorization_intent_changed")
	}
	grant := ConnectorOAuthGrant{}
	recoverErr := error(nil)
	if recoverer, ok := provider.(ConnectorAuthorizationRecoverer); ok {
		grant, recoverErr = recoverer.RecoverAuthorization(providerContext, ConnectorAuthorizationRecovery{
			Scope: scope, PrincipalID: lease.PrincipalID, IntegrationID: lease.IntegrationID, AttemptID: lease.OAuthAttemptID,
			EffectID: lease.ID, ConnectorKey: providerKey, AuthorityProvider: definition.AuthorityProvider,
		})
	} else {
		grant, recoverErr = provider.Recover(providerContext, lease.ID)
	}
	if errors.Is(recoverErr, ErrConnectorOutcomeNotFound) {
		if lease.Attempt < 100 {
			return recoverErr
		}
		_, err := reconciler.repository.QuarantineConnectorReconciliation(finalizationContext, lease, "provider_outcome_ambiguous")
		return err
	}
	if recoverErr != nil || !validConnectorOAuthGrant(grant, definition.CredentialClass) {
		if lease.Attempt >= 100 {
			return reconciler.failAfterCleanup(providerContext, finalizationContext, lease, provider, "reconciliation_exhausted")
		}
		if recoverErr != nil {
			return recoverErr
		}
		return ErrRepositoryUnavailable
	}
	completion := OAuthCompletion{AttemptID: lease.OAuthAttemptID, EffectID: lease.ID, ConnectionID: connectorDeterministicID(scope, lease.OAuthAttemptID, "connection"), ConnectionReference: grant.ConnectionReference, ProviderSubject: grant.ProviderSubject, CredentialID: connectorDeterministicID(scope, lease.OAuthAttemptID, "credential"), CredentialClass: grant.CredentialClass, Metadata: grant.Metadata}
	if _, err := reconciler.repository.CompleteOAuthReconciliation(finalizationContext, lease, completion); err != nil {
		// Completion may have committed before its response was lost. Preserve the
		// leased row until expiry so the database recovery authority can inspect
		// whether it is still provider_effect_started or already cleanup_pending.
		return err
	}
	if err := provider.Discard(providerContext, lease.ID, false); err != nil {
		return reconciler.quarantineFinalAttempt(finalizationContext, lease, "provider_cleanup_ambiguous", err)
	}
	_, err = reconciler.repository.CompleteConnectorCleanupReconciliation(finalizationContext, lease)
	return reconciler.quarantineFinalAttempt(finalizationContext, lease, "provider_cleanup_ambiguous", err)
}

func (reconciler *ConnectorReconciler) quarantineExpiredFinalAttempt(ctx context.Context, lease ConnectorEffectLease) error {
	if lease.Attempt < 100 {
		return ErrRepositoryConflict
	}
	code := "provider_outcome_ambiguous"
	if lease.Operation == "pkce_cleanup" {
		code = "pkce_cleanup_ambiguous"
	} else if lease.Operation == "revoke" {
		code = "provider_revocation_ambiguous"
	} else if lease.LastErrorCode == "cleanup_pending" {
		code = "provider_cleanup_ambiguous"
	}
	finalizationContext, cancel := context.WithTimeout(context.WithoutCancel(ctx), 2*time.Second)
	defer cancel()
	_, err := reconciler.repository.QuarantineConnectorReconciliation(finalizationContext, lease, code)
	return err
}

func (reconciler *ConnectorReconciler) reconcileRevocation(providerContext, finalizationContext context.Context, lease ConnectorEffectLease) error {
	scope, err := connectorLeaseScope(lease)
	if err != nil {
		return err
	}
	workflow, err := reconciler.workflows.GetWorkflow(withConnectorLease(providerContext, lease), scope, "integration", lease.IntegrationID)
	if referenceConnectorKey(lease.Provider) {
		return reconciler.reconcileReferenceRevocation(finalizationContext, lease, workflow, err)
	}
	providerKey, configuration, valid := authorizedOAuthIntegrationStatus(workflow, lease.IntegrationID, "revoking")
	definition, ready := reconciler.registry.Provider(providerContext, providerKey)
	provider, providerErr := connectorOAuthProvider(definition, configuration)
	if err != nil || !valid || !ready || definition.AuthorityProvider != lease.Provider || providerErr != nil {
		if lease.Attempt >= 100 {
			_, quarantineErr := reconciler.repository.QuarantineConnectorReconciliation(finalizationContext, lease, "provider_revocation_ambiguous")
			return quarantineErr
		}
		return ErrRepositoryUnavailable
	}
	revokeErr := error(nil)
	if revoker, ok := provider.(ConnectorAuthorizationRevoker); ok {
		revokeErr = revoker.RevokeAuthorization(providerContext, ConnectorAuthorizationRevocation{
			Scope: scope, IntegrationID: lease.IntegrationID, EffectID: lease.ID, ConnectorKey: providerKey,
			AuthorityProvider: definition.AuthorityProvider, ConnectionReference: lease.ConnectionReference,
		})
	} else {
		revokeErr = provider.Revoke(providerContext, lease.ConnectionReference)
	}
	if revokeErr != nil {
		if lease.Attempt >= 100 {
			_, quarantineErr := reconciler.repository.QuarantineConnectorReconciliation(finalizationContext, lease, "provider_revocation_ambiguous")
			return quarantineErr
		}
		return revokeErr
	}
	_, err = reconciler.repository.CompleteConnectorRevocation(finalizationContext, lease)
	return reconciler.quarantineFinalAttempt(finalizationContext, lease, "provider_revocation_ambiguous", err)
}

// referenceConnectorKey reports the connectors that are authorized by a
// reference to an identity the customer owns (an AWS role and its external-ID
// reference, a Kubernetes connection reference, a Microsoft or Salesforce
// client secret reference, a Nango connection of a saas platform) instead of
// an OAuth grant. CombinedConnectorCapabilities routes the same keys to the
// reference registry.
//
// It is every reference-authorized provider. While it named AWS and
// Kubernetes only, the revocation that deleting an authorized Microsoft,
// Salesforce or saas integration leaves was taken for an OAuth revocation, no
// OAuth provider answered for it, and the integration stayed "revoking" until
// its hundredth attempt quarantined it.
func referenceConnectorKey(key string) bool {
	return isReferenceAuthorizedProvider(key)
}

// reconcileReferenceRevocation completes the revocation of a reference
// connector. The product holds no grant at the provider for these connectors:
// the verified connection is only the stored reference, and the customer
// owns the role or cluster credential it names. Revoking it is therefore
// the local transition alone, which the database performs under the lease
// (credential and connection revoked, integration deleted, receipt settled).
// The integration must still be the reference connector of the lease, in
// "revoking", naming the reference the revocation was requested for.
func (reconciler *ConnectorReconciler) reconcileReferenceRevocation(finalizationContext context.Context, lease ConnectorEffectLease, workflow WorkflowValue, readErr error) error {
	valid := false
	if readErr == nil && workflow.Version >= 1 && len(workflow.Body) >= 2 && len(workflow.Body) <= 16<<10 {
		var body struct {
			ID            string          `json:"id"`
			ConnectorKey  string          `json:"connector_key"`
			Status        string          `json:"status"`
			Configuration json.RawMessage `json:"configuration"`
		}
		if json.Unmarshal(workflow.Body, &body) == nil && body.ID == lease.IntegrationID && body.ConnectorKey == lease.Provider && body.Status == "revoking" {
			_, reference, parsed := parseReferenceAuthorizationConfiguration(lease.Provider, body.Configuration)
			valid = parsed && reference == lease.ConnectionReference
		}
	}
	if !valid {
		if lease.Attempt >= 100 {
			_, quarantineErr := reconciler.repository.QuarantineConnectorReconciliation(finalizationContext, lease, "provider_revocation_ambiguous")
			return quarantineErr
		}
		return ErrRepositoryUnavailable
	}
	_, err := reconciler.repository.CompleteConnectorRevocation(finalizationContext, lease)
	return reconciler.quarantineFinalAttempt(finalizationContext, lease, "provider_revocation_ambiguous", err)
}

func (reconciler *ConnectorReconciler) failAfterCleanup(providerContext, finalizationContext context.Context, lease ConnectorEffectLease, provider ConnectorOAuthProvider, reason string) error {
	providerKey := ""
	if provider == nil {
		definition, resolvedProviderKey, ready := reconciler.registry.ProviderForAuthority(providerContext, lease.Provider)
		providerKey = resolvedProviderKey
		if ready {
			workflow, err := reconciler.workflows.GetWorkflow(withConnectorLease(providerContext, lease), mustConnectorLeaseScope(lease), "integration", lease.IntegrationID)
			workflowProviderKey, configuration, valid := authorizedOAuthIntegration(workflow, lease.IntegrationID)
			if err == nil && valid && workflowProviderKey == providerKey && definition.AuthorityProvider == lease.Provider {
				provider, _ = connectorOAuthProvider(definition, configuration)
			}
		}
	}
	if provider == nil {
		return reconciler.quarantineFinalAttempt(finalizationContext, lease, "provider_outcome_ambiguous", ErrRepositoryUnavailable)
	}
	if providerKey == "" && reconciler.registry != nil {
		providerKey = reconciler.registry.authorityToKey[lease.Provider]
	}
	discardErr := error(nil)
	if discarder, ok := provider.(ConnectorAuthorizationDiscarder); ok {
		discardErr = discarder.DiscardAuthorization(providerContext, ConnectorAuthorizationDiscard{
			Scope: mustConnectorLeaseScope(lease), PrincipalID: lease.PrincipalID, IntegrationID: lease.IntegrationID, AttemptID: lease.OAuthAttemptID,
			EffectID: lease.ID, ConnectorKey: providerKey, AuthorityProvider: lease.Provider, Revoke: true,
		})
	} else {
		discardErr = provider.Discard(providerContext, lease.ID, true)
	}
	if discardErr != nil {
		return reconciler.quarantineFinalAttempt(finalizationContext, lease, "provider_cleanup_ambiguous", discardErr)
	}
	_, err := reconciler.repository.FailConnectorReconciliation(finalizationContext, lease, reason)
	return reconciler.quarantineFinalAttempt(finalizationContext, lease, "provider_outcome_ambiguous", err)
}

func (reconciler *ConnectorReconciler) quarantineFinalAttempt(ctx context.Context, lease ConnectorEffectLease, code string, cause error) error {
	if cause == nil || lease.Attempt < 100 {
		return cause
	}
	_, err := reconciler.repository.QuarantineConnectorReconciliation(ctx, lease, code)
	return err
}

func connectorLeaseScope(lease ConnectorEffectLease) (domain.Scope, error) {
	organizationID, organizationErr := domain.ParseProductID(lease.OrganizationID)
	workspaceID, workspaceErr := domain.ParseProductID(lease.WorkspaceID)
	environmentID, environmentErr := domain.ParseProductID(lease.EnvironmentID)
	if organizationErr != nil || workspaceErr != nil || environmentErr != nil {
		return domain.Scope{}, ErrRepositoryUnavailable
	}
	scope, err := domain.NewScope(organizationID, workspaceID, environmentID)
	if err != nil {
		return domain.Scope{}, ErrRepositoryUnavailable
	}
	return scope, nil
}

func mustConnectorLeaseScope(lease ConnectorEffectLease) domain.Scope {
	scope, _ := connectorLeaseScope(lease)
	return scope
}
