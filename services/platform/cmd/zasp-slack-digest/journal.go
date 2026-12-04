package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"time"
)

const receiptFormat = "zasp.slack-private-digest-receipt.v1"

type receipt struct {
	Schema         string    `json:"schema"`
	ID             string    `json:"id"`
	Actor          string    `json:"export_actor"`
	Snapshot       string    `json:"snapshot_id"`
	Channel        string    `json:"slack_channel_id"`
	State          string    `json:"state"`
	Reason         string    `json:"reason,omitempty"`
	SlackTimestamp string    `json:"slack_timestamp,omitempty"`
	Updated        time.Time `json:"updated_at"`
}

func (p publisher) publish(ctx context.Context, directory, snapshot string) (receipt, error) {
	if !absolutePath(directory) || !validID(snapshot) || ctx.Err() != nil {
		return receipt{}, invalidRoute
	}
	r := p.route
	digest := sha256.Sum256([]byte(strings.Join([]string{receiptFormat, r.Scope.OrganizationID().String(), r.Scope.WorkspaceID().String(), r.Scope.EnvironmentID().String(),
		r.Actor, r.ProductOrigin, r.SlackWorkspace, r.SlackChannel, r.SlackUser, r.SlackBot, snapshot}, "\x00")))
	id := hex.EncodeToString(digest[:])
	lock, err := lockDirectory(directory, id)
	if err != nil {
		return receipt{}, err
	}
	defer lock.Close()
	path := filepath.Join(directory, id+".json")
	raw, err := privateFile(path, 4<<10)
	switch {
	case err == nil:
		var retained receipt
		if json.Unmarshal(raw, &retained) != nil || !retained.valid(id, snapshot, r) {
			return receipt{}, invalidRoute
		}
		return retained, nil
	case !errors.Is(err, os.ErrNotExist):
		return receipt{}, err
	}
	result := receipt{Schema: receiptFormat, ID: id, Actor: r.Actor, Snapshot: snapshot, Channel: r.SlackChannel}
	finish := func(state, detail string) (receipt, error) {
		result.State, result.Updated = state, p.now().UTC()
		if state == "sent" {
			result.SlackTimestamp = detail
			result.Reason = ""
		} else {
			result.Reason = detail
		}
		return result, writeReceipt(path, result)
	}
	initial, err := p.snapshot(ctx, snapshot)
	if err != nil {
		return finish("failed", "snapshot_unavailable")
	}
	bot, allowed := p.checkSlackRoute(ctx)
	if !allowed || !p.currentSlackMembers(ctx, bot) {
		return finish("failed", "route_access_unverified")
	}
	// Persist uncertainty before crossing the outbound send boundary. If the
	// process stops or Slack loses the acknowledgement, replay reads this
	// receipt and never sends a duplicate message.
	if _, err := finish("unknown", "awaiting_acknowledgement"); err != nil {
		return receipt{}, err
	}
	if !p.currentSlackChannel(ctx) {
		return finish("failed", "route_access_unverified")
	}
	current, err := p.snapshot(ctx, snapshot)
	if err != nil || initial.payload != current.payload {
		return finish("failed", "snapshot_authority_changed")
	}
	if !p.currentFindings(ctx, current.groups) {
		return finish("failed", "finding_access_unverified")
	}
	if !p.currentSlackMembers(ctx, bot) {
		return finish("failed", "route_access_unverified")
	}
	state, detail := p.post(ctx, current.text)
	return finish(state, detail)
}

func (r receipt) valid(id, snapshot string, route route) bool {
	if r.Schema != receiptFormat || r.Snapshot != snapshot || r.ID != id || r.Actor != route.Actor || r.Channel != route.SlackChannel || r.Updated.IsZero() {
		return false
	}
	switch r.State {
	case "sent":
		return slackReceiptPattern.MatchString(r.SlackTimestamp) && r.Reason == ""
	case "failed", "unknown":
		return r.SlackTimestamp == "" && r.Reason != ""
	default:
		return false
	}
}

func lockDirectory(directory, id string) (*os.File, error) {
	if err := os.MkdirAll(directory, 0700); err != nil {
		return nil, err
	}
	info, err := os.Lstat(directory)
	if err != nil || !info.IsDir() || info.Mode().Perm()&0077 != 0 {
		return nil, invalidRoute
	}
	file, err := os.OpenFile(filepath.Join(directory, "."+id+".lock"), os.O_CREATE|os.O_RDWR|syscall.O_NOFOLLOW, 0600)
	if err != nil {
		return nil, err
	}
	if err := syscall.Flock(int(file.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		file.Close()
		return nil, err
	}
	return file, nil
}

func writeReceipt(path string, value receipt) error {
	directory := filepath.Dir(path)
	file, err := os.CreateTemp(directory, ".receipt-")
	if err != nil {
		return err
	}
	defer os.Remove(file.Name())
	defer file.Close()
	if err := json.NewEncoder(file).Encode(value); err != nil {
		return err
	}
	if err := file.Sync(); err != nil {
		return err
	}
	if err := file.Close(); err != nil {
		return err
	}
	if err := os.Rename(file.Name(), path); err != nil {
		return err
	}
	dir, err := os.Open(directory)
	if err != nil {
		return err
	}
	defer dir.Close()
	return dir.Sync()
}
