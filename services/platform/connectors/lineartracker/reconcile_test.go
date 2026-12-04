package lineartracker

import (
	"context"
	"net/http"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestTE05RoutineClosureReconciliationSurvivesMissedEventAndGrantLoss(t *testing.T) {
	fixture, _ := setup(t)
	fixture.config.ReconciliationDirectory = filepath.Join(t.TempDir(), "private-journal")
	now := fixtureNow
	newBridgeInstance := func() *bridge {
		t.Helper()
		handler, err := newBridge(fixture.config, fixture, func() time.Time { return now })
		if err != nil {
			t.Fatal(err)
		}
		return handler
	}
	handler := newBridgeInstance()
	if status, _ := fixture.send(handler, DeliveryPath, zaspDelivery(), nil); status != http.StatusCreated || fixture.created != 1 {
		t.Fatalf("initial ticket delivery=%d create calls=%d", status, fixture.created)
	}
	path := handler.journal.path(id)
	old, err := readIssueRecord(path)
	if err != nil || old.DeliveryID != id || old.FindingID != finding || old.TicketID != receipt || old.Closed {
		t.Fatalf("tracking receipt=%+v error=%v", old, err)
	}
	if info, err := os.Stat(path); err != nil || info.Mode().Perm() != 0600 {
		t.Fatalf("ticket journal lacks private mode: %v %v", info, err)
	}
	fixture.ticket["state"] = map[string]string{"type": "completed"}
	fixture.ticket["completedAt"] = fixtureNow.Add(-time.Second)
	now = now.Add(2 * time.Minute)
	handler = newBridgeInstance()
	if status, _ := fixture.send(handler, StatusPath, linearEvent(fixtureNow, linear), nil); status != http.StatusUnauthorized {
		t.Fatalf("fixture unexpectedly processed stale event HTTP %d", status)
	}

	fixture.providerRevoked = true
	if err := handler.Reconcile(context.Background()); err == nil || fixture.closures != 0 {
		t.Fatalf("revoked provider grant admitted closure: %v", err)
	}
	fixture.providerRevoked = false
	fixture.ticket["project"] = objectID(nextOwner)
	now = now.Add(reconcileDelay)
	if err := handler.Reconcile(context.Background()); err != nil || fixture.closures != 0 {
		t.Fatalf("foreign project received closure: %v", err)
	}
	fixture.ticket["project"] = objectID(project)
	fixture.ticket["assignee"] = objectID(nextOwner)
	fixture.callbackUnavailable = true
	now = now.Add(reconcileDelay)
	if err := handler.Reconcile(context.Background()); err == nil || fixture.closures != 0 {
		t.Fatalf("unavailable product accepted closure: %v", err)
	}
	pending, err := readIssueRecord(path)
	if err != nil || pending.Closed || !pending.CheckAfter.Equal(now.Add(reconcileDelay)) {
		t.Fatalf("ambiguous closure lost recovery state: %+v %v", pending, err)
	}
	fixture.callbackUnavailable = false
	now = now.Add(reconcileDelay)
	handler = newBridgeInstance()
	if err := handler.Reconcile(context.Background()); err != nil || fixture.closures != 1 || fixture.created != 1 || fixture.ticket["assignee"].(map[string]string)["id"] != nextOwner {
		t.Fatalf("routine recovery created or reassigned a ticket: %v, receipts=%d, creates=%d", err, fixture.closures, fixture.created)
	}
	done, err := readIssueRecord(path)
	if err != nil || !done.Closed {
		t.Fatalf("acknowledgement not durable: %+v %v", done, err)
	}
	now = now.Add(reconcileDelay)
	handler = newBridgeInstance()
	calls := fixture.requests
	if err := handler.Reconcile(context.Background()); err != nil || fixture.closures != 1 || fixture.requests != calls {
		t.Fatalf("acknowledged replay performed a provider read: %v, calls=%d", err, fixture.requests)
	}

	fixture.config.LinearProjectID = nextOwner
	if err := newBridgeInstance().Reconcile(context.Background()); err != nil || fixture.requests != calls {
		t.Fatalf("a separately enrolled project accessed another route's journal: %v", err)
	}
}

func TestTE05RoutineJournalRefusesSharedDirectory(t *testing.T) {
	fixture, _ := setup(t)
	directory := filepath.Join(t.TempDir(), "shared")
	if err := os.Mkdir(directory, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(directory, 0750); err != nil {
		t.Fatal(err)
	}
	fixture.config.ReconciliationDirectory = directory
	if _, err := newBridge(fixture.config, fixture, func() time.Time { return fixtureNow }); err == nil {
		t.Fatal("group-readable journal directory accepted")
	}
}
