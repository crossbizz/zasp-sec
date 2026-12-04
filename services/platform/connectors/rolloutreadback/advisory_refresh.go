package rolloutreadback

import (
	"context"
	"time"

	"github.com/zasp-ai/zasp-sec/services/platform/assessmentreport"
	"github.com/zasp-ai/zasp-sec/services/platform/connectors/githubdiscovery"
	"github.com/zasp-ai/zasp-sec/services/platform/deploymentverification"
)

type AdvisoryReplay struct {
	EffectID, PreviousSnapshot string
	Feed                       *githubdiscovery.PinnedNPMAdvisories
	Position                   EvidencePosition
}

func (replay AdvisoryReplay) Apply(ctx context.Context, store *deploymentverification.Store, key deploymentverification.Key, now time.Time) (deploymentverification.AdvisoryRefreshResult, error) {
	snapshot := replay.Feed.Digest()
	return store.ReplayNPMAdvisory(ctx, key, deploymentverification.AdvisoryRefresh{
		EffectID: replay.EffectID, PreviousSnapshot: replay.PreviousSnapshot, Snapshot: snapshot,
		ReaderID: replay.Position.ReaderID, EvidenceID: replay.Position.EvidenceID, Cursor: replay.Position.Cursor,
		Evaluate: func(ctx context.Context, target deploymentverification.Target, packages []assessmentreport.Package) ([]string, bool, error) {
			versions, matchedSnapshot, affected := matchNPMVersions(ctx, packages, target, replay.Feed)
			if matchedSnapshot == "" || matchedSnapshot != snapshot {
				return nil, false, deploymentverification.ErrEvidence
			}
			return versions, affected, nil
		},
	}, now)
}
