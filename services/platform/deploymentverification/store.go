package deploymentverification

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"time"

	"github.com/zasp-ai/zasp-sec/services/platform/connectors/collection"
	"github.com/zasp-ai/zasp-sec/services/platform/domain"
)

const loadTargetSQL = `SELECT zasp_code_cloud.load_rollout($1,$2,$3,$4,$5)`
const commitTargetSQL = `SELECT to_jsonb(zasp_code_cloud.commit_rollout($1,$2,$3,$4,$5,$6,$7::jsonb,$8::jsonb,$9,$10,$11::jsonb))`
const registerTargetSQL = `SELECT to_jsonb(zasp_code_cloud.register_rollout($1,$2,$3,$4,$5,$6::jsonb))`

var (
	ErrTargetUnavailable = errors.New("verification target unavailable")
	ErrConcurrentUpdate  = errors.New("verification evidence changed")
)

type QueryJSONDatabase interface {
	QueryJSON(context.Context, string, ...any) (json.RawMessage, error)
}

type Key struct {
	Scope                   domain.Scope
	FindingID, OccurrenceID domain.ProductID
}

type Store struct {
	database QueryJSONDatabase
}

type storedTarget struct {
	Target     Target      `json:"target"`
	Checkpoint *Checkpoint `json:"checkpoint"`
	Version    int64       `json:"version"`
}

func NewStore(database QueryJSONDatabase) (*Store, error) {
	if database == nil {
		return nil, ErrTargetUnavailable
	}
	return &Store{database: database}, nil
}

func (store *Store) Register(ctx context.Context, target Target) error {
	if store == nil || store.database == nil || ctx == nil || ctx.Err() != nil {
		return ErrTargetUnavailable
	}
	if _, err := NewRollout(target); err != nil {
		return err
	}
	binding, err := json.Marshal(target)
	if err != nil {
		return ErrEvidence
	}
	key := Key{Scope: target.Scope, FindingID: target.FindingID, OccurrenceID: target.OccurrenceID}
	registered, err := store.database.QueryJSON(ctx, registerTargetSQL, append(key.arguments(), string(binding))...)
	if err != nil {
		return err
	}
	var accepted bool
	if decodeStoredVerification(registered, &accepted) != nil || !accepted {
		return ErrTargetUnavailable
	}
	return nil
}

func (store *Store) Target(ctx context.Context, key Key) (Target, error) {
	state, err := store.load(ctx, key)
	return state.Target, err
}

func (store *Store) ApplyDeployment(ctx context.Context, key Key, value Deployment, now time.Time) (Status, error) {
	return store.update(ctx, key, now, nil, func(rollout *Rollout) (*Receipt, bool, error) {
		before := rollout.deployment.Cursor
		receipt, err := rollout.RecordDeployment(value, now)
		return receipt, rollout.deployment.Cursor != before, err
	})
}

func (store *Store) ApplyAssessment(ctx context.Context, key Key, value Assessment, now time.Time) (Status, error) {
	return store.applyAssessment(ctx, key, value, now, nil)
}

func (store *Store) applyAssessment(ctx context.Context, key Key, value Assessment, now time.Time, image *RunningImage) (Status, error) {
	return store.update(ctx, key, now, nil, func(rollout *Rollout) (*Receipt, bool, error) {
		if image != nil {
			if err := collection.RequireScopedProductEffect(ctx, image.EffectID, key.Scope); err != nil {
				return nil, false, err
			}
			if err := rollout.requireRunningImage(*image, now); err != nil {
				return nil, false, err
			}
		}
		before := rollout.assessment.Cursor
		receipt, err := rollout.RecordAssessment(value, now)
		return receipt, rollout.assessment.Cursor != before, err
	})
}

func (store *Store) update(ctx context.Context, key Key, now time.Time, advisory *advisoryCommitGuard, advance func(*Rollout) (*Receipt, bool, error)) (Status, error) {
	if now.IsZero() {
		return Status{}, ErrEvidence
	}
	args := key.arguments()
	for attempt := 0; attempt < 5; attempt++ {
		state, err := store.load(ctx, key)
		if err != nil {
			return Status{}, err
		}
		rollout, err := RestoreRollout(state.Target, state.Checkpoint, now)
		if err != nil {
			return Status{}, err
		}
		receipt, changed, err := advance(rollout)
		if err != nil {
			return Status{}, err
		}
		status := rollout.Status(now)
		if !changed {
			return status, nil
		}
		var expiresDeployment, expiresAssessment *time.Time
		if !rollout.deployment.EvidenceID.IsZero() {
			expires := rollout.deployment.ObservedAt.Add(rollout.target.Freshness)
			expiresDeployment = &expires
		}
		if !rollout.assessment.EvidenceID.IsZero() {
			expires := rollout.assessment.freshUntil(rollout.target.Freshness)
			expiresAssessment = &expires
		}
		checkpointJSON, checkpointErr := json.Marshal(rollout.checkpoint())
		statusJSON, statusErr := json.Marshal(status)
		receiptJSON, receiptErr := json.Marshal(receipt)
		if checkpointErr != nil || statusErr != nil || receiptErr != nil {
			return Status{}, ErrEvidence
		}
		statement := commitTargetSQL
		arguments := append(args, state.Version, string(checkpointJSON), string(statusJSON), expiresDeployment, expiresAssessment, string(receiptJSON))
		if advisory != nil {
			statement = commitAdvisoryRefreshSQL
			arguments = append(arguments, advisory.reportReceipt)
		}
		updated, err := store.database.QueryJSON(ctx, statement, arguments...)
		if err != nil {
			return Status{}, err
		}
		var committed *bool
		if decodeStoredVerification(updated, &committed) != nil || committed == nil {
			return Status{}, ErrTargetUnavailable
		}
		if *committed {
			return status, nil
		}
	}
	return Status{}, ErrConcurrentUpdate
}

func (store *Store) load(ctx context.Context, key Key) (storedTarget, error) {
	if store == nil || store.database == nil || ctx == nil || ctx.Err() != nil || key.Scope.Validate() != nil || key.FindingID.IsZero() || key.OccurrenceID.IsZero() {
		return storedTarget{}, ErrTargetUnavailable
	}
	raw, err := store.database.QueryJSON(ctx, loadTargetSQL, key.arguments()...)
	if err != nil {
		return storedTarget{}, err
	}
	var state *storedTarget
	if decodeStoredVerification(raw, &state) != nil || state == nil || state.Version < 0 || state.Target.FindingID != key.FindingID || state.Target.OccurrenceID != key.OccurrenceID ||
		(state.Version == 0) != (state.Checkpoint == nil) {
		return storedTarget{}, ErrTargetUnavailable
	}
	state.Target.Scope = key.Scope
	if _, err := NewRollout(state.Target); err != nil {
		return storedTarget{}, err
	}
	return *state, nil
}

func (key Key) arguments() []any {
	return []any{key.Scope.OrganizationID().String(), key.Scope.WorkspaceID().String(), key.Scope.EnvironmentID().String(), key.FindingID.String(), key.OccurrenceID.String()}
}

func decodeStoredVerification(raw json.RawMessage, value any) error {
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(value); err != nil {
		return err
	}
	if decoder.Decode(new(any)) != io.EOF {
		return ErrTargetUnavailable
	}
	return nil
}
