package main

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"reflect"
	"slices"
	"testing"
	"time"

	"github.com/zasp-ai/zasp-sec/services/platform/domain"
	"github.com/zasp-ai/zasp-sec/services/platform/graphstore"
	"github.com/zasp-ai/zasp-sec/services/platform/inventorysearch"
)

type codeCloudProjectionDBFunc func(context.Context, string, ...any) (json.RawMessage, error)

func (f codeCloudProjectionDBFunc) QueryJSON(ctx context.Context, statement string, args ...any) (json.RawMessage, error) {
	return f(ctx, statement, args...)
}

type codeCloudGraphRecorder struct{ calls []graphstore.CompleteSnapshot }

func (r *codeCloudGraphRecorder) ApplySnapshot(_ context.Context, s graphstore.CompleteSnapshot) (graphstore.SnapshotApplyResult, error) {
	r.calls = append(r.calls, s)
	nodes := []string{s.Projection.Nodes[0].NodeID.String(), s.Projection.Nodes[1].NodeID.String()}
	slices.Sort(nodes)
	return graphstore.SnapshotApplyResult{SnapshotID: s.SnapshotID, Source: s.Source, Generation: s.Generation, InputDigest: s.InputDigest,
		ContentDigest: sha256.Sum256([]byte("same topology")), NodeIDs: nodes, EdgeIDs: []string{s.Projection.Edges[0].EdgeID.String()}}, nil
}

type codeCloudSearchRecorder struct{ calls []inventorysearch.Snapshot }

func (r *codeCloudSearchRecorder) ApplySnapshot(_ context.Context, s inventorysearch.Snapshot) (inventorysearch.ApplyResult, error) {
	r.calls = append(r.calls, s)
	return inventorysearch.ApplyResult{SnapshotID: s.SnapshotID, Generation: s.Generation, InputDigest: s.InputDigest,
		ContentDigest: sha256.Sum256([]byte("same search record")), DocumentIDs: []string{"one"}}, nil
}

func TestTG04ProjectionConsumerReplaysExactScopedWritesAfterLostAcknowledgement(t *testing.T) {
	id := func() string {
		t.Helper()
		v, err := domain.NewProductID()
		if err != nil {
			t.Fatal(err)
		}
		return v.String()
	}
	row := codeCloudProjectionRow{Organization: id(), Workspace: id(), Environment: id(), OccurrenceID: id(), FindingID: id(),
		EvidenceID: id(), SubjectID: id(), SnapshotID: id(), EdgeID: id(), SubjectKind: "asset", Surface: "runtime", Title: "Update package",
		ObservedAt: time.Date(2026, 12, 3, 14, 1, 0, 0, time.UTC), Generation: 7}
	claimed, err := json.Marshal([]codeCloudProjectionRow{row})
	if err != nil {
		t.Fatal(err)
	}
	graph, search := &codeCloudGraphRecorder{}, &codeCloudSearchRecorder{}
	for target, writer := range map[string]codeCloudProjectionWriter{"graph": codeCloudGraphWriter(graph), "search": codeCloudSearchWriter(search)} {
		t.Run(target, func(t *testing.T) {
			lease, acknowledgements := "", 0
			p := codeCloudProjectionProcessor{target: target, limit: 4, leaseSeconds: 20, write: writer,
				database: codeCloudProjectionDBFunc(func(_ context.Context, statement string, args ...any) (json.RawMessage, error) {
					switch statement {
					case codeCloudProjectionClaimSQL:
						lease = args[1].(string)
						if args[0] != target || len(lease) != 32 || args[2] != 4 || args[3] != 20 {
							t.Fatalf("unbounded claim %v", args)
						}
						if acknowledgements > 1 {
							return json.RawMessage(`[]`), nil
						}
						return claimed, nil
					case codeCloudProjectionAckSQL:
						if !slices.Equal(args[:7], []any{row.Organization, row.Workspace, row.Environment, row.OccurrenceID, target, row.Generation, lease}) || len(args[7].(string)) != 64 {
							t.Fatalf("acknowledged different work %v", args)
						}
						acknowledgements++
						if acknowledgements == 1 {
							return nil, errors.New("acknowledgement interrupted")
						}
						return json.RawMessage(`true`), nil
					default:
						t.Fatalf("unexpected projection statement %s", statement)
						return nil, nil
					}
				})}
			if p.projectCommitted(context.Background()) == nil || p.projectCommitted(context.Background()) != nil || p.projectCommitted(context.Background()) != nil || acknowledgements != 2 {
				t.Fatalf("consumer did not retry and drain: %d", acknowledgements)
			}
		})
	}
	if len(graph.calls) != 2 || !reflect.DeepEqual(graph.calls[0], graph.calls[1]) || graph.calls[0].Projection.Edges[0].EdgeID.String() != row.EdgeID ||
		graph.calls[0].Projection.Edges[0].SourceID.String() != row.FindingID || graph.calls[0].Projection.Edges[0].TargetID.String() != row.SubjectID {
		t.Fatalf("graph replay changed stable scope, edge or endpoints: %+v", graph.calls)
	}
	if len(search.calls) != 2 || !reflect.DeepEqual(search.calls[0], search.calls[1]) || search.calls[0].Documents[0].EntityID.String() != row.FindingID {
		t.Fatalf("search replay changed stable scope or finding: %+v", search.calls)
	}
}
