package lineartracker

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"time"

	"github.com/zasp-ai/zasp-sec/services/platform/connectors/ticketwebhook"
)

const issueJournalVersion = "zasp.linear-ticket-reconciliation.v1"
const reconcileBatchSize = 4
const reconcileDelay = 5 * time.Minute

// Reconciler checks previously authenticated deliveries for a missed closure.
// It never enumerates Linear issues or changes an issue.
type Reconciler interface {
	Reconcile(context.Context) error
}

type issueJournal struct{ directory string }

type issueRecord struct {
	Version    string    `json:"version"`
	DeliveryID string    `json:"delivery_id"`
	FindingID  string    `json:"finding_id"`
	TicketID   string    `json:"ticket_id"`
	CheckAfter time.Time `json:"check_after"`
	Closed     bool      `json:"closure_acknowledged"`
}

func openIssueJournal(config Config) (*issueJournal, error) {
	root := config.ReconciliationDirectory
	if root == "" {
		return nil, nil
	}
	if !filepath.IsAbs(root) || filepath.Clean(root) != root || privateDirectory(root) != nil {
		return nil, ErrConfig
	}
	scope := config.Scope
	digest := sha256.Sum256([]byte(strings.Join([]string{issueJournalVersion, config.ProductOrigin,
		scope.OrganizationID().String(), scope.WorkspaceID().String(), scope.EnvironmentID().String(),
		config.LinearWorkspace, config.LinearOrganizationID, config.LinearTeamID, config.LinearProjectID}, "\x00")))
	directory := filepath.Join(root, hex.EncodeToString(digest[:]))
	if err := privateDirectory(directory); err != nil {
		return nil, err
	}
	return &issueJournal{directory: directory}, nil
}

func privateDirectory(path string) error {
	if err := os.Mkdir(path, 0700); err != nil && !errors.Is(err, os.ErrExist) {
		return err
	}
	info, err := os.Lstat(path)
	if err != nil || !info.IsDir() || info.Mode().Perm()&0077 != 0 {
		return ErrConfig
	}
	return nil
}

func (journal *issueJournal) track(delivery, finding, ticket string, now time.Time) error {
	record := issueRecord{Version: issueJournalVersion, DeliveryID: delivery, FindingID: finding, TicketID: ticket, CheckAfter: now.UTC()}
	path := journal.path(delivery)
	previous, err := readIssueRecord(path)
	if errors.Is(err, os.ErrNotExist) {
		if err = journal.write(path, record, false); !errors.Is(err, os.ErrExist) {
			return err
		}
		previous, err = readIssueRecord(path)
	}
	if err != nil || previous.DeliveryID != delivery || previous.FindingID != finding || previous.TicketID != ticket {
		return ErrConfig
	}
	return nil
}

func (journal *issueJournal) path(delivery string) string {
	return filepath.Join(journal.directory, delivery+".json")
}

func readIssueRecord(path string) (issueRecord, error) {
	file, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return issueRecord{}, err
	}
	defer file.Close()
	info, err := file.Stat()
	const maximum = 2048
	if err != nil || !info.Mode().IsRegular() || info.Mode().Perm()&0077 != 0 || info.Size() < 1 || info.Size() > maximum {
		return issueRecord{}, ErrConfig
	}
	var record issueRecord
	decoder := json.NewDecoder(io.LimitReader(file, maximum+1))
	decoder.DisallowUnknownFields()
	if decoder.Decode(&record) != nil || decoder.Decode(new(any)) != io.EOF || record.Version != issueJournalVersion ||
		!validProductID(record.DeliveryID) || !validProductID(record.FindingID) || filepath.Base(path) != record.DeliveryID+".json" ||
		len(record.TicketID) == 0 || len(record.TicketID) > 128 || record.CheckAfter.IsZero() {
		return issueRecord{}, ErrConfig
	}
	return record, nil
}

func (journal *issueJournal) write(path string, record issueRecord, replace bool) error {
	file, err := os.CreateTemp(journal.directory, ".issue-")
	if err != nil {
		return err
	}
	defer os.Remove(file.Name())
	defer file.Close()
	if err = json.NewEncoder(file).Encode(record); err != nil {
		return err
	}
	if err = file.Sync(); err != nil {
		return err
	}
	if err = file.Close(); err != nil {
		return err
	}
	if replace {
		err = os.Rename(file.Name(), path)
	} else {
		err = os.Link(file.Name(), path)
	}
	if err != nil {
		return err
	}
	dir, err := os.Open(journal.directory)
	if err != nil {
		return err
	}
	defer dir.Close()
	return dir.Sync()
}

func (bridge *bridge) Reconcile(ctx context.Context) error {
	if bridge.journal == nil {
		return nil
	}
	if ctx == nil || ctx.Err() != nil {
		return ErrConfig
	}
	journal := bridge.journal
	lock, err := os.OpenFile(filepath.Join(journal.directory, ".reconcile"), os.O_CREATE|os.O_RDWR|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0600)
	if err != nil {
		return err
	}
	defer lock.Close()
	info, err := lock.Stat()
	if err != nil || !info.Mode().IsRegular() || info.Mode().Perm()&0077 != 0 {
		return ErrConfig
	}
	if err := syscall.Flock(int(lock.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		if errors.Is(err, syscall.EWOULDBLOCK) {
			return nil
		}
		return err
	}
	now := bridge.now()
	entries, err := os.ReadDir(journal.directory)
	if err != nil {
		return err
	}
	var due []issueRecord
	var fault error
	for _, entry := range entries {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if id, ok := strings.CutSuffix(entry.Name(), ".json"); !ok || !validProductID(id) {
			continue
		}
		record, err := readIssueRecord(filepath.Join(journal.directory, entry.Name()))
		if err != nil {
			fault = ErrConfig
			continue
		}
		if !record.Closed && !record.CheckAfter.After(now) {
			due = append(due, record)
		}
	}
	slices.SortFunc(due, func(a, b issueRecord) int {
		if order := a.CheckAfter.Compare(b.CheckAfter); order != 0 {
			return order
		}
		return strings.Compare(a.DeliveryID, b.DeliveryID)
	})
	for _, record := range due[:min(reconcileBatchSize, len(due))] {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if err := bridge.reconcileIssue(ctx, &record); err != nil {
			fault = errUnavailable
		}
		record.CheckAfter = bridge.now().UTC().Add(reconcileDelay)
		if err := journal.write(journal.path(record.DeliveryID), record, true); err != nil {
			fault = errUnavailable
		}
	}
	return fault
}

func (bridge *bridge) reconcileIssue(ctx context.Context, record *issueRecord) error {
	id := strings.TrimPrefix(record.DeliveryID, "pid_")
	issue, err := bridge.linear.fetch(ctx, id)
	if err != nil {
		return err
	}
	if issue == nil || issue.Description != bridge.description(record.FindingID) || bridge.ticketLink(issue, id) != record.TicketID ||
		issue.State == nil || issue.State.Type != "completed" || issue.CompletedAt.IsZero() || issue.CompletedAt.After(bridge.now()) {
		return nil
	}
	closure := ticketwebhook.Closure{DeliveryID: record.DeliveryID, TicketID: record.TicketID, ClosedAt: issue.CompletedAt.UTC(), Event: "finding.ticket.closed", Version: 1}
	if err := bridge.sendClosure(ctx, closure); err != nil {
		return err
	}
	record.Closed = true
	return nil
}
