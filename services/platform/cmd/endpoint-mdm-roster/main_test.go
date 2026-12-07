package main

import (
	"context"
	"errors"
	"slices"
	"testing"
)

func TestRemovesOnlyAfterACompleteSnapshotAtTheReviewedVersion(t *testing.T) {
	ctx := context.Background()
	var steps []string
	version := func(context.Context) (int64, error) {
		steps = append(steps, "version")
		return 3, nil
	}
	apply := func(_ context.Context, expected int64, ids []string) error {
		steps = append(steps, "apply")
		if expected != 3 || ids == nil || len(ids) != 0 {
			t.Fatalf("a successful empty provider snapshot must carry the exact version: %d %v", expected, ids)
		}
		return nil
	}
	brokenRead := func(context.Context) ([]string, error) {
		steps = append(steps, "read")
		return []string{"partial-id"}, errors.New("throttled")
	}
	if err := refresh(ctx, version, brokenRead, apply); err == nil || !slices.Equal(steps, []string{"version", "read"}) {
		t.Fatalf("partial roster was not preserved: %v %v", steps, err)
	}
	steps = nil
	completeRead := func(context.Context) ([]string, error) {
		steps = append(steps, "read")
		return []string{}, nil
	}
	if err := refresh(ctx, version, completeRead, apply); err != nil || !slices.Equal(steps, []string{"version", "read", "apply"}) {
		t.Fatalf("complete roster was not written: %v %v", steps, err)
	}
}
