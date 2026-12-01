package apiserver

import (
	"context"
	"encoding/json"
	"strings"
	"time"

	"github.com/zasp-ai/zasp-sec/services/platform/domain"
	"github.com/zasp-ai/zasp-sec/services/platform/migrations"
)

const (
	ReferenceSchemaVersion                    = "reference-authorization-v1"
	postgresReferenceAuthorizationReadySQL    = `SELECT to_jsonb(zasp_reference_authorization_readiness($1,$2))`
	postgresReplayReferenceAuthorizationSQL   = `SELECT zasp_reference_authorization_replay($1,$2,$3,$4,$5,$6,$7)`
	postgresCompleteReferenceAuthorizationSQL = `SELECT zasp_complete_reference_authorization($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11::jsonb,$12::jsonb,$13,$14,$15)`
	postgresExecutionCompleteReferenceSQL     = `SELECT zasp_execution_complete_reference_authorization($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11::jsonb,$12::jsonb,$13,$14,$15,$16,$17)`
	postgresCurrentReferenceReplaySQL         = `SELECT zasp_authorization80.integration_reference_replay($1,$2,$3,$4,$5,$6,$7)`
	postgresCurrentReferenceValueSQL          = `SELECT zasp_authorization80.integration_reference_value($1,$2,$3,$4)`
	postgresCurrentReferenceCompleteSQL       = `SELECT zasp_authorization80.integration_reference_complete($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11::jsonb,$12::jsonb,$13,$14,$15,$16,$17)`
	referenceAuthorizationOperation           = "completeIntegrationReferenceAuthorization"
)

type ReferenceAuthorizationCompletion struct {
	IntegrationID, Provider, ConnectionID, ConnectionReference string
	SubjectKind, SubjectID                                     string
	IdempotencyKey                                             string
	ExpectedVersion                                            int64
	Configuration, Intent                                      json.RawMessage
	AuditID, CorrelationID, ReceiptID                          string
}

type ReferenceAuthorizationReplay struct {
	IntegrationID, IdempotencyKey string
	ExpectedVersion               int64
}

type ReferenceAuthorizationAuthority interface {
	Replay(context.Context, RequestIdentity, ReferenceAuthorizationReplay) (WorkflowMutationResult, bool, error)
	Complete(context.Context, RequestIdentity, ReferenceAuthorizationCompletion) (WorkflowMutationResult, error)
}

type ReferenceAuthorizationRepository struct{ database JSONDatabase }

func NewReferenceAuthorizationRepository(database JSONDatabase) (*ReferenceAuthorizationRepository, error) {
	if nilInterface(database) {
		return nil, ErrRepositoryConfiguration
	}
	version, err := database.SchemaVersion(context.Background())
	if err != nil || version != ReferenceSchemaVersion && !isDiscoveryExecutionSchema(version) {
		return nil, ErrRepositoryConfiguration
	}
	repository := &ReferenceAuthorizationRepository{database: database}
	if err := repository.Ready(context.Background()); err != nil {
		return nil, ErrRepositoryConfiguration
	}
	return repository, nil
}

func (repository *ReferenceAuthorizationRepository) Ready(ctx context.Context) error {
	if repository == nil || nilInterface(repository.database) || ctx == nil || ctx.Err() != nil {
		return ErrRepositoryUnavailable
	}
	version, err := repository.database.SchemaVersion(ctx)
	if err != nil || version != ReferenceSchemaVersion && !isDiscoveryExecutionSchema(version) {
		return ErrRepositoryUnavailable
	}
	readySQL, checksum, fingerprint := postgresReferenceAuthorizationReadySQL, migrations.ReferenceAuthorization().Checksum(), migrations.ReferenceAuthorizationSemanticFingerprint()
	if exactSQL, exactChecksum, exactFingerprint, ok := exactProductReadiness(version); ok {
		readySQL, checksum, fingerprint = exactSQL, exactChecksum, exactFingerprint
	}
	payload, err := repository.database.QueryJSON(ctx, readySQL, checksum, fingerprint)
	var ready bool
	if err != nil || decodeStrictDiscovery(payload, &ready) != nil || !ready {
		return ErrRepositoryUnavailable
	}
	return nil
}

func (repository *ReferenceAuthorizationRepository) Replay(ctx context.Context, identity RequestIdentity, input ReferenceAuthorizationReplay) (WorkflowMutationResult, bool, error) {
	if repository == nil || nilInterface(repository.database) || ctx == nil || ctx.Err() != nil || !validRequestIdentity(identity, false) || !validProductID(input.IntegrationID) || len(input.IdempotencyKey) < 16 || len(input.IdempotencyKey) > 128 || !workflowKeyPattern.MatchString(input.IdempotencyKey) || input.ExpectedVersion < 1 || input.ExpectedVersion > 1000000 {
		return WorkflowMutationResult{}, false, ErrRepositoryOperation
	}
	statement := postgresReplayReferenceAuthorizationSQL
	if grant, checked := requestAuthorizationFromContext(ctx); checked && grant.OperationID == "authorizeIntegrationReference" {
		statement = postgresCurrentReferenceReplaySQL
	}
	payload, err := repository.database.QueryJSON(ctx, statement, identity.Scope.OrganizationID().String(), identity.Scope.WorkspaceID().String(), identity.Scope.EnvironmentID().String(), identity.PrincipalID.String(), input.IntegrationID, input.IdempotencyKey, input.ExpectedVersion)
	if err != nil {
		if statement == postgresCurrentReferenceReplaySQL {
			return WorkflowMutationResult{}, false, currentIntegrationPreparationError(err)
		}
		return WorkflowMutationResult{}, false, discoveryProviderError(err)
	}
	var envelope struct {
		Found  bool                   `json:"found"`
		Result WorkflowMutationResult `json:"result"`
	}
	if decodeStrictDiscovery(payload, &envelope) != nil {
		return WorkflowMutationResult{}, false, ErrRepositoryUnavailable
	}
	if !envelope.Found {
		return WorkflowMutationResult{}, false, nil
	}
	mutation := WorkflowMutation{Action: "update", Kind: "integration", ID: input.IntegrationID, Operation: referenceAuthorizationOperation, IdempotencyKey: input.IdempotencyKey, ExpectedVersion: input.ExpectedVersion, ReceiptID: envelope.Result.ReceiptID}
	if envelope.Result.Version != input.ExpectedVersion+1 || envelope.Result.SecretGeneration < 0 || !canonicalReferenceAuthorizationResult(&envelope.Result, input.IntegrationID, "") || !validMutationResultIDs(envelope.Result, mutation) || !validMutationReceiptIdentity(identity, envelope.Result.ReceiptID) || !envelope.Result.Replayed {
		return WorkflowMutationResult{}, false, ErrRepositoryUnavailable
	}
	return envelope.Result, true, nil
}

func (repository *ReferenceAuthorizationRepository) Complete(ctx context.Context, identity RequestIdentity, input ReferenceAuthorizationCompletion) (WorkflowMutationResult, error) {
	if repository == nil || nilInterface(repository.database) || ctx == nil || ctx.Err() != nil || !validRequestIdentity(identity, false) {
		return WorkflowMutationResult{}, ErrRepositoryOperation
	}
	version, _ := repository.database.SchemaVersion(ctx)
	if !validReferenceAuthorizationCompletion(input, isDiscoveryExecutionSchema(version)) {
		return WorkflowMutationResult{}, ErrRepositoryOperation
	}
	args := []any{
		identity.Scope.OrganizationID().String(), identity.Scope.WorkspaceID().String(), identity.Scope.EnvironmentID().String(), identity.PrincipalID.String(),
		input.IntegrationID, input.Provider, input.ConnectionID, input.ConnectionReference, input.IdempotencyKey, input.ExpectedVersion,
		input.Configuration, input.Intent, input.AuditID, input.CorrelationID, input.ReceiptID,
	}
	statement := postgresCompleteReferenceAuthorizationSQL
	if isDiscoveryExecutionSchema(version) {
		statement = postgresExecutionCompleteReferenceSQL
		args = append(args, input.SubjectKind, input.SubjectID)
	}
	if grant, checked := requestAuthorizationFromContext(ctx); checked && grant.OperationID == "authorizeIntegrationReference" {
		statement = postgresCurrentReferenceCompleteSQL
		if len(args) == 15 {
			args = append(args, input.SubjectKind, input.SubjectID)
		}
	}
	payload, err := repository.database.QueryJSON(ctx, statement, args...)
	if err != nil {
		if statement == postgresCurrentReferenceCompleteSQL {
			return WorkflowMutationResult{}, currentIntegrationPreparationError(err)
		}
		return WorkflowMutationResult{}, discoveryProviderError(err)
	}
	var result WorkflowMutationResult
	mutation := WorkflowMutation{Action: "update", Kind: "integration", ID: input.IntegrationID, Operation: referenceAuthorizationOperation, IdempotencyKey: input.IdempotencyKey, ExpectedVersion: input.ExpectedVersion, Intent: input.Intent, AuditID: input.AuditID, CorrelationID: input.CorrelationID, ReceiptID: input.ReceiptID}
	if decodeStrictDiscovery(payload, &result) != nil || result.Version != input.ExpectedVersion+1 || result.SecretGeneration < 0 || !canonicalReferenceAuthorizationResult(&result, input.IntegrationID, input.Provider) || !validMutationResultIDs(result, mutation) {
		return WorkflowMutationResult{}, ErrRepositoryUnavailable
	}
	return result, nil
}

type referenceAuthorizedIntegration struct {
	ID            string          `json:"id"`
	ConnectorKey  string          `json:"connector_key"`
	Name          string          `json:"name"`
	Configuration json.RawMessage `json:"configuration"`
	Status        string          `json:"status"`
	CreatedAt     string          `json:"created_at"`
	UpdatedAt     string          `json:"updated_at"`
}

func canonicalReferenceAuthorizationResult(result *WorkflowMutationResult, integrationID, expectedProvider string) bool {
	if result == nil {
		return false
	}
	if len(result.Body) < 2 || len(result.Body) > 16<<10 || !validJSONObjectBody(result.Body) {
		return false
	}
	var value referenceAuthorizedIntegration
	if decodeStrictDiscovery(result.Body, &value) != nil || value.ID != integrationID || !validProductID(value.ID) || !isReferenceAuthorizedProvider(value.ConnectorKey) || expectedProvider != "" && value.ConnectorKey != expectedProvider || value.Status != "active" || len(value.Name) < 1 || len(value.Name) > 128 || strings.TrimSpace(value.Name) != value.Name {
		return false
	}
	configuration, _, valid := parseReferenceAuthorizationConfiguration(value.ConnectorKey, value.Configuration)
	createdAt, createdErr := time.Parse(time.RFC3339Nano, value.CreatedAt)
	updatedAt, updatedErr := time.Parse(time.RFC3339Nano, value.UpdatedAt)
	if !valid || createdErr != nil || updatedErr != nil || createdAt.Location() != time.UTC || updatedAt.Location() != time.UTC || updatedAt.Before(createdAt) {
		return false
	}
	value.Configuration = configuration
	canonical, err := json.Marshal(value)
	if err != nil || len(canonical) > 16<<10 {
		return false
	}
	result.Body = canonical
	return true
}

func referenceAuthorizationIntent(identity RequestIdentity, integrationID, provider, idempotencyKey string, expectedVersion int64, configuration json.RawMessage) json.RawMessage {
	intent, _ := json.Marshal(map[string]any{
		"configuration":    json.RawMessage(configuration),
		"expected_version": expectedVersion,
		"idempotency_key":  idempotencyKey,
		"integration_id":   integrationID,
		"provider":         provider,
		"scope": map[string]string{
			"environment_id":  identity.Scope.EnvironmentID().String(),
			"organization_id": identity.Scope.OrganizationID().String(),
			"workspace_id":    identity.Scope.WorkspaceID().String(),
		},
	})
	return intent
}

func validReferenceAuthorizationCompletion(input ReferenceAuthorizationCompletion, requireSubject bool) bool {
	if !validProductID(input.IntegrationID) || !validProductID(input.ConnectionID) || !isReferenceAuthorizedProvider(input.Provider) || len(input.IdempotencyKey) < 16 || len(input.IdempotencyKey) > 128 || !workflowKeyPattern.MatchString(input.IdempotencyKey) || input.ExpectedVersion < 1 || !validProductID(input.AuditID) || !validProductID(input.CorrelationID) || !validProductID(input.ReceiptID) || !validJSONObjectBody(input.Configuration) || !validJSONObjectBody(input.Intent) {
		return false
	}
	if requireSubject && !validReferenceAuthorizationSubject(input.Provider, ReferenceAuthorizationSubject{Kind: input.SubjectKind, ID: input.SubjectID}) {
		return false
	}
	configuration, reference, valid := parseReferenceAuthorizationConfiguration(input.Provider, input.Configuration)
	return valid && reference == input.ConnectionReference && json.Valid(configuration)
}

func parseReferenceAuthorizationConfiguration(provider string, raw json.RawMessage) (json.RawMessage, string, bool) {
	if !validJSONObjectBody(raw) || len(raw) > 4096 {
		return nil, "", false
	}
	switch provider {
	case "aws":
		var value struct {
			ConnectionReference string `json:"connection_reference,omitempty"`
			RoleARN             string `json:"role_arn"`
			ExternalIDReference string `json:"external_id_reference"`
			Region              string `json:"region"`
		}
		if decodeStrictDiscovery(raw, &value) != nil || !validAWSReferenceConfiguration(value.RoleARN, value.ExternalIDReference, value.Region) {
			return nil, "", false
		}
		reference := value.ExternalIDReference
		if strings.Contains(string(raw), `"connection_reference"`) {
			if !saasConnectionReferencePattern.MatchString(value.ConnectionReference) {
				return nil, "", false
			}
			reference = value.ConnectionReference
		}
		canonical, _ := json.Marshal(value)
		return canonical, reference, true
	case "kubernetes":
		var value struct {
			ConnectionReference string `json:"connection_reference"`
		}
		if decodeStrictDiscovery(raw, &value) != nil || !validKubernetesConnectionReference(value.ConnectionReference) {
			return nil, "", false
		}
		canonical, _ := json.Marshal(value)
		return canonical, value.ConnectionReference, true
	case "microsoft":
		// The members are declared in the order json.Marshal must write them:
		// the stored configuration is compared byte for byte by the worker.
		var value struct {
			ClientID              string `json:"client_id"`
			ClientSecretReference string `json:"client_secret_reference"`
			DataverseURL          string `json:"dataverse_url,omitempty"`
			TenantID              string `json:"tenant_id"`
		}
		if decodeStrictDiscovery(raw, &value) != nil || !validMicrosoftReferenceConfiguration(value.TenantID, value.ClientID, value.ClientSecretReference, value.DataverseURL) || strings.Contains(string(raw), `"dataverse_url"`) != (value.DataverseURL != "") {
			return nil, "", false
		}
		canonical, _ := json.Marshal(value)
		return canonical, value.ClientSecretReference, true
	case "salesforce":
		var value struct {
			ClientID              string `json:"client_id"`
			ClientSecretReference string `json:"client_secret_reference"`
			InstanceURL           string `json:"instance_url"`
			OrganizationID        string `json:"organization_id"`
		}
		if decodeStrictDiscovery(raw, &value) != nil || !validSalesforceReferenceConfiguration(value.InstanceURL, value.OrganizationID, value.ClientID, value.ClientSecretReference) {
			return nil, "", false
		}
		canonical, _ := json.Marshal(value)
		return canonical, value.ClientSecretReference, true
	case "gcp":
		// The members are declared in the order json.Marshal must write them.
		var value struct {
			Audience          string `json:"audience,omitempty"`
			IdentityReference string `json:"identity_reference"`
			Scope             string `json:"scope"`
		}
		if decodeStrictDiscovery(raw, &value) != nil || !validGCPReferenceConfiguration(value.Scope, value.IdentityReference, value.Audience) || strings.Contains(string(raw), `"audience"`) != (value.Audience != "") {
			return nil, "", false
		}
		canonical, _ := json.Marshal(value)
		return canonical, value.IdentityReference, true
	case "saas":
		// The reference is a Nango connection: Nango holds the provider
		// token and the configuration never does.
		var value struct {
			ConnectionReference string `json:"connection_reference"`
			Platform            string `json:"platform"`
			TenantID            string `json:"tenant_id"`
		}
		if decodeStrictDiscovery(raw, &value) != nil || !validSaaSReferenceConfiguration(value.Platform, value.TenantID, value.ConnectionReference) {
			return nil, "", false
		}
		canonical, _ := json.Marshal(value)
		return canonical, value.ConnectionReference, true
	default:
		return nil, "", false
	}
}

func referenceConnectionID(scope domain.Scope, integrationID, provider string) string {
	return connectorDeterministicID(scope, integrationID, "reference-connection:"+provider)
}
