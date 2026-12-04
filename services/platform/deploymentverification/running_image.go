package deploymentverification

import (
	"context"
	"errors"
	"time"

	"github.com/zasp-ai/zasp-sec/services/platform/connectors/collection"
	"github.com/zasp-ai/zasp-sec/services/platform/domain"
)

var ErrRunningImageUnconfirmed = errors.New("running image has no current workload evidence")

// RunningImage selects an immutable digest and repository within a stored
// workload observation. Its effect must authorize the independent registry
// read both before the provider call and during the compare-and-swap update.
type RunningImage struct {
	DeploymentEvidenceID         domain.ProductID
	Digest, Repository, EffectID string
}

func (store *Store) RunningImageTarget(ctx context.Context, key Key, image RunningImage, now time.Time) (Target, error) {
	if err := collection.RequireScopedProductEffect(ctx, image.EffectID, key.Scope); err != nil {
		return Target{}, err
	}
	state, err := store.load(ctx, key)
	if err != nil {
		return Target{}, err
	}
	rollout, err := RestoreRollout(state.Target, state.Checkpoint, now)
	if err != nil {
		return Target{}, err
	}
	if err := rollout.requireRunningImage(image, now); err != nil {
		return Target{}, err
	}
	return state.Target, nil
}

func (store *Store) ApplyRunningImageAssessment(ctx context.Context, key Key, image RunningImage, value Assessment, now time.Time) (Status, error) {
	return store.applyAssessment(ctx, key, value, now, &image)
}

func (rollout *Rollout) requireRunningImage(image RunningImage, now time.Time) error {
	if image.DeploymentEvidenceID.IsZero() || !digestPattern.MatchString(image.Digest) ||
		!imageRepositoryPattern.MatchString(image.Repository) || now.IsZero() {
		return ErrEvidence
	}
	deployment := rollout.deployment
	if deployment.EvidenceID.IsZero() || deployment.EvidenceID != image.DeploymentEvidenceID ||
		!deployment.Complete || !rollout.fresh(deployment.Observation, now) || deployment.ExpectedReplicas < 1 {
		return ErrRunningImageUnconfirmed
	}
	for _, replica := range deployment.Instances {
		if replica.Eligible && replica.Digest == image.Digest && replica.ImageRepository == image.Repository {
			return nil
		}
	}
	return ErrRunningImageUnconfirmed
}
