package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"slices"
	"time"

	"github.com/zasp-ai/zasp-sec/services/platform/domain"
	"github.com/zasp-ai/zasp-sec/services/platform/graphstore"
	"github.com/zasp-ai/zasp-sec/services/platform/inventorysearch"
)

const (
	codeCloudProjectionClaimSQL = `SELECT zasp_authorization80_worker.code_cloud_projection_claim($1,$2,$3,$4)`
	codeCloudProjectionAckSQL   = `SELECT zasp_authorization80_worker.code_cloud_projection_ack($1,$2,$3,$4,$5,$6,$7,$8)`
)

type codeCloudProjectionRow struct {
	Organization string    `json:"organization_id"`
	Workspace    string    `json:"workspace_id"`
	Environment  string    `json:"environment_id"`
	OccurrenceID string    `json:"occurrence_id"`
	FindingID    string    `json:"finding_id"`
	EvidenceID   string    `json:"evidence_id"`
	SubjectID    string    `json:"subject_id"`
	SnapshotID   string    `json:"snapshot_id"`
	EdgeID       string    `json:"edge_id"`
	SubjectKind  string    `json:"subject_kind"`
	Surface      string    `json:"surface"`
	Title        string    `json:"title"`
	ObservedAt   time.Time `json:"observed_at"`
	Generation   int64     `json:"generation"`
}

type codeCloudProjectionInput struct {
	scope                                        domain.Scope
	occurrence, finding, subject, snapshot, edge domain.ProductID
	digest                                       [sha256.Size]byte
}

func (row codeCloudProjectionRow) input() (codeCloudProjectionInput, bool) {
	var value codeCloudProjectionInput
	scope, valid := recoveryScope(row.Organization, row.Workspace, row.Environment)
	_, evidenceErr := domain.ParseProductID(row.EvidenceID)
	if !valid || evidenceErr != nil || row.Generation < 1 || row.ObservedAt.IsZero() || row.ObservedAt.Year() < 1 || row.ObservedAt.Year() > 9999 ||
		!stringInWorker(row.SubjectKind, "asset", "tool", "agent", "runtime", "environment") ||
		!stringInWorker(row.Surface, "repository", "ci", "image", "runtime", "cloud", "external", "agent") ||
		row.FindingID == row.SubjectID || row.SubjectKind == "environment" && row.SubjectID != row.Environment {
		return value, false
	}
	ids := []*domain.ProductID{&value.occurrence, &value.finding, &value.subject, &value.snapshot, &value.edge}
	for n, raw := range []string{row.OccurrenceID, row.FindingID, row.SubjectID, row.SnapshotID, row.EdgeID} {
		id, err := domain.ParseProductID(raw)
		if err != nil {
			return codeCloudProjectionInput{}, false
		}
		*ids[n] = id
	}
	row.ObservedAt = row.ObservedAt.UTC()
	encoded, err := json.Marshal(row)
	if err != nil {
		return codeCloudProjectionInput{}, false
	}
	value.scope = scope
	value.digest = sha256.Sum256(append([]byte("zasp.code-cloud-projection.v1\x00"), encoded...))
	return value, true
}

type codeCloudProjectionWriter func(context.Context, codeCloudProjectionRow, codeCloudProjectionInput) ([sha256.Size]byte, error)

func codeCloudGraphWriter(store graphSnapshotStore) codeCloudProjectionWriter {
	return func(ctx context.Context, row codeCloudProjectionRow, input codeCloudProjectionInput) ([sha256.Size]byte, error) {
		projection := graphstore.Projection{
			Nodes: []graphstore.Node{
				{Scope: input.scope, NodeID: input.finding, Kind: "finding"},
				{Scope: input.scope, NodeID: input.subject, Kind: row.SubjectKind},
			},
			Edges: []graphstore.Edge{{Scope: input.scope, EdgeID: input.edge, Kind: "observed_on", SourceID: input.finding, TargetID: input.subject}},
		}
		result, err := store.ApplySnapshot(ctx, graphstore.CompleteSnapshot{
			Scope: input.scope, IntegrationID: input.occurrence, Source: "code_cloud", SnapshotID: input.snapshot,
			Generation: row.Generation, InputDigest: input.digest, Projection: projection,
		})
		ids := []string{row.FindingID, row.SubjectID}
		slices.Sort(ids)
		if err != nil || result.Source != "code_cloud" || result.SnapshotID != input.snapshot || result.Generation != row.Generation || result.InputDigest != input.digest ||
			!slices.Equal(result.NodeIDs, ids) || !slices.Equal(result.EdgeIDs, []string{row.EdgeID}) || result.ContentDigest == [sha256.Size]byte{} {
			return [sha256.Size]byte{}, errWorkerExecution
		}
		return result.ContentDigest, nil
	}
}

func codeCloudSearchWriter(store searchSnapshotStore) codeCloudProjectionWriter {
	return func(ctx context.Context, row codeCloudProjectionRow, input codeCloudProjectionInput) ([sha256.Size]byte, error) {
		result, err := store.ApplySnapshot(ctx, inventorysearch.Snapshot{
			Scope: input.scope, IntegrationID: input.occurrence, SnapshotID: input.snapshot, Generation: row.Generation, InputDigest: input.digest,
			Documents: []inventorysearch.Document{{EntityID: input.finding, Kind: "code_cloud_finding", DisplayName: row.Title, Attributes: []inventorysearch.Attribute{
				{Name: "evidence_id", Value: row.EvidenceID}, {Name: "subject_id", Value: row.SubjectID}, {Name: "surface", Value: row.Surface},
				{Name: "observed_at", Value: row.ObservedAt.UTC().Format(time.RFC3339Nano)}, {Name: "coverage", Value: "observed"},
			}}},
		})
		if err != nil || result.SnapshotID != input.snapshot || result.Generation != row.Generation || result.InputDigest != input.digest ||
			len(result.DocumentIDs) != 1 || result.ContentDigest == [sha256.Size]byte{} {
			return [sha256.Size]byte{}, errWorkerExecution
		}
		return result.ContentDigest, nil
	}
}

type codeCloudProjectionProcessor struct {
	discovery           workerProcessor
	database            recoveryJSONDatabase
	write               codeCloudProjectionWriter
	target              string
	limit, leaseSeconds int
}

func (p codeCloudProjectionProcessor) RunOnce(ctx context.Context) error {
	prior := p.discovery.RunOnce(ctx)
	if ctx.Err() != nil {
		return ctx.Err()
	}
	return errors.Join(prior, p.projectCommitted(ctx))
}

func (p codeCloudProjectionProcessor) projectCommitted(ctx context.Context) error {
	token, err := newWorkerLeaseToken()
	if err != nil {
		return errWorkerExecution
	}
	raw, err := p.database.QueryJSON(ctx, codeCloudProjectionClaimSQL, p.target, token, p.limit, p.leaseSeconds)
	var rows []codeCloudProjectionRow
	if err != nil || decodeStrictWorkerJSON(raw, &rows) != nil || rows == nil || len(rows) > p.limit {
		return errWorkerExecution
	}
	var failure error
	for _, row := range rows {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		input, ok := row.input()
		if !ok {
			failure = errWorkerExecution
			continue
		}
		digest, err := p.write(ctx, row, input)
		if err != nil {
			failure = errWorkerExecution
			continue
		}
		ack, err := p.database.QueryJSON(ctx, codeCloudProjectionAckSQL, row.Organization, row.Workspace, row.Environment,
			row.OccurrenceID, p.target, row.Generation, token, hex.EncodeToString(digest[:]))
		if err != nil || string(ack) != "true" {
			failure = errWorkerExecution
		}
	}
	return failure
}
