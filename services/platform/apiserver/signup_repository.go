package apiserver

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"strings"

	"github.com/jackc/pgx/v5/pgconn"
)

var (
	errDiscoveryRateLimited = errors.New("discovery rate limited")
	errDiscoveryDisabled    = errors.New("discovery disabled")
)

type discoveryReservation struct {
	OrganizationID       string `json:"organization_id"`
	Name                 string `json:"name"`
	Kind                 string `json:"kind"`
	Nonce                string `json:"nonce"`
	ProviderOrganization string `json:"provider_organization"`
	ProviderMember       string `json:"provider_member"`
}

func (r discoveryReservation) slug() string {
	return "zasp-" + strings.TrimPrefix(r.OrganizationID, "pid_")
}

type discoveryOrganization struct {
	ID   string `json:"id"`
	Name string `json:"name"`
}

type discoveryFlow struct {
	Status            string                  `json:"status"`
	Organizations     []discoveryOrganization `json:"organizations"`
	CanCreate         bool                    `json:"can_create"`
	RetryAfterSeconds int                     `json:"retry_after_seconds,omitempty"`
}

type discoveryAction struct {
	discoveryFlow
	discoveryReservation
	Mode        string `json:"mode"`
	Sealed      string `json:"sealed"`
	ReturnPath  string `json:"return_path"`
	Fingerprint string `json:"fingerprint"`
	PrincipalID string `json:"principal_id"`
	Ready       bool   `json:"ready"`
}

type discoveryStore struct {
	repository *PostgresRepository
}

func (store discoveryStore) call(ctx context.Context, operation identityNativeOperation, args ...any) (discoveryAction, error) {
	db, err := store.repository.nativeIdentityDatabase()
	if err != nil {
		return discoveryAction{}, errDiscoveryUnavailable
	}
	var result discoveryAction
	_, err = db.identityTransaction(ctx, operation, args, func(raw json.RawMessage) error {
		if json.Unmarshal(raw, &result) != nil {
			return ErrRepositoryUnavailable
		}
		if operation == identitySignupFinalize {
			if !validProductID(result.OrganizationID) {
				return ErrRepositoryUnavailable
			}
			return nil
		}
		if !stringIn(result.Status, "started", "claimed", "bound", "verify", "choose_organization", "provisioning", "ready", "issued", "expired", "invalid", "disabled", "conflict", "authentication_required", "rate_limited") {
			return ErrRepositoryUnavailable
		}
		if operation == identityDiscoveryIssue && result.Status == "issued" && (!validProductID(result.OrganizationID) || !validProductID(result.PrincipalID)) {
			return ErrRepositoryUnavailable
		}
		return nil
	})
	if err != nil {
		var provider *pgconn.PgError
		if errors.Is(err, ErrRepositoryAuthorization) || errors.Is(err, ErrRepositoryAuthentication) ||
			errors.As(err, &provider) && provider.Code == "42501" && stringIn(provider.Message,
				"signup proof rejected", "signup reservation binding changed", "signup organization already bound",
				"identity self credential rejected", "identity resolution rejected", "identity credential rejected") {
			return discoveryAction{}, errDiscoveryAuthentication
		}
		return discoveryAction{}, errDiscoveryUnavailable
	}
	switch result.Status {
	case "expired":
		return discoveryAction{}, errDiscoveryExpired
	case "invalid":
		return discoveryAction{}, errDiscoveryInvalid
	case "disabled":
		return discoveryAction{}, errDiscoveryDisabled
	case "conflict":
		return discoveryAction{}, ErrRepositoryConflict
	case "authentication_required":
		return discoveryAction{}, errDiscoveryAuthentication
	case "rate_limited":
		return discoveryAction{}, errDiscoveryRateLimited
	}
	return result, nil
}

func validDiscoveryDigest(value string) bool {
	if len(value) != 64 || strings.ToLower(value) != value {
		return false
	}
	_, err := hex.DecodeString(value)
	return err == nil
}
