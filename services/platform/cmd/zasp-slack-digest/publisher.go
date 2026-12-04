package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/zasp-ai/zasp-sec/services/platform/domain"
)

const (
	periodPath = "/api/v1/code-cloud/evidence-exports/"
	slackAPI   = "https://slack.com/api/"
	maxGroups  = 12
)

var (
	invalidRoute        = errors.New("invalid Slack digest route or evidence")
	workspacePattern    = regexp.MustCompile(`^T[A-Z0-9]{8,20}$`)
	channelPattern      = regexp.MustCompile(`^[CG][A-Z0-9]{8,20}$`)
	userPattern         = regexp.MustCompile(`^[UW][A-Z0-9]{8,20}$`)
	botPattern          = regexp.MustCompile(`^B[A-Z0-9]{8,20}$`)
	slackReceiptPattern = regexp.MustCompile(`^[0-9]{10,16}[.][0-9]{6}$`)
)

type route struct {
	Scope                                             domain.Scope
	Actor, ProductOrigin                              string
	SlackWorkspace, SlackChannel, SlackUser, SlackBot string
}

type publisher struct {
	route                      route
	productSession, slackToken []byte
	client                     *http.Client
	now                        func() time.Time
}

type digest struct {
	text    string
	groups  []string
	payload [sha256.Size]byte
}

func validID(value string) bool {
	_, err := domain.ParseProductID(value)
	return err == nil
}

func (p publisher) snapshot(ctx context.Context, id string) (digest, error) {
	var raw json.RawMessage
	if !validID(id) || p.productRead(ctx, periodPath+id, 3<<20, &raw) != nil {
		return digest{}, invalidRoute
	}
	defer clear(raw)
	var snapshot struct {
		Schema       string    `json:"schema"`
		ID           string    `json:"id"`
		Organization string    `json:"organization_id"`
		Workspace    string    `json:"workspace_id"`
		Environment  string    `json:"environment_id"`
		Actor        string    `json:"export_actor"`
		Start        time.Time `json:"period_start"`
		End          time.Time `json:"period_end"`
		Captured     time.Time `json:"captured_at"`
		Expires      time.Time `json:"expires_at"`
		Occurrences  []struct {
			ID          string `json:"id"`
			Finding     string `json:"finding_id"`
			Disposition string `json:"disposition_at_capture"`
		} `json:"occurrences"`
	}
	scope, now := p.route.Scope, p.now()
	if json.Unmarshal(raw, &snapshot) != nil || snapshot.Schema != "code-cloud-period.v1" || snapshot.ID != id || snapshot.Actor != p.route.Actor ||
		snapshot.Organization != scope.OrganizationID().String() || snapshot.Workspace != scope.WorkspaceID().String() || snapshot.Environment != scope.EnvironmentID().String() ||
		snapshot.Start.IsZero() || !snapshot.End.After(snapshot.Start) || snapshot.End.Sub(snapshot.Start) > 366*24*time.Hour || snapshot.Captured.Before(snapshot.End) ||
		snapshot.Captured.After(now) || !snapshot.Expires.After(now) || snapshot.Expires.Sub(snapshot.Captured) > 7*24*time.Hour ||
		snapshot.Occurrences == nil || len(snapshot.Occurrences) > 2000 {
		return digest{}, invalidRoute
	}
	groups, seen := map[string]bool{}, map[string]bool{}
	var active, verified int
	for _, item := range snapshot.Occurrences {
		if !validID(item.ID) || !validID(item.Finding) || seen[item.ID] {
			return digest{}, invalidRoute
		}
		seen[item.ID], groups[item.Finding] = true, true
		switch item.Disposition {
		case "active":
			active++
		case "verified":
			verified++
		case "accepted_exception", "auto_ignored":
		default:
			return digest{}, invalidRoute
		}
	}
	if len(groups) > maxGroups {
		return digest{}, invalidRoute
	}
	result := digest{payload: sha256.Sum256(raw), groups: make([]string, 0, len(groups))}
	for id := range groups {
		result.groups = append(result.groups, id)
	}
	slices.Sort(result.groups)
	var message strings.Builder
	fmt.Fprintf(&message, "Zasp finding digest for %s to %s (end excluded)\nFinding groups %d · Occurrences %d · Active %d · Verified at capture %d",
		snapshot.Start.UTC().Format(time.RFC3339), snapshot.End.UTC().Format(time.RFC3339), len(groups), len(snapshot.Occurrences), active, verified)
	for _, finding := range result.groups {
		query := url.Values{"entity_id": {finding}, "organization_id": {snapshot.Organization}, "workspace_id": {snapshot.Workspace}, "environment_id": {snapshot.Environment}}
		link := strings.ReplaceAll(p.route.ProductOrigin+"/violations?"+query.Encode(), "&", "&amp;")
		fmt.Fprintf(&message, "\n<%s|%s>", link, finding)
	}
	result.text = message.String()
	if len(result.text) > 3900 {
		return digest{}, invalidRoute
	}
	return result, nil
}

func (p publisher) productRead(ctx context.Context, path string, maximum int64, value any) error {
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, p.route.ProductOrigin+path, nil)
	if err != nil {
		return invalidRoute
	}
	scope := p.route.Scope
	request.Header.Set("X-Zasp-Expected-Scope", strings.Join([]string{scope.OrganizationID().String(), scope.WorkspaceID().String(), scope.EnvironmentID().String()}, "/"))
	request.Header.Set("Cache-Control", "no-cache")
	request.AddCookie(&http.Cookie{Name: "__Host-zasp_session", Value: string(p.productSession)})
	return p.readJSON(request, maximum, value)
}

func (p publisher) currentFindings(ctx context.Context, ids []string) bool {
	for _, id := range ids {
		var result struct {
			ID string `json:"id"`
		}
		if !validID(id) || p.productRead(ctx, "/api/v1/findings/"+id, 1<<20, &result) != nil || result.ID != id {
			return false
		}
	}
	return true
}

func (p publisher) slackReader(ctx context.Context, path string, value any) error {
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, slackAPI+path, nil)
	if err != nil {
		return invalidRoute
	}
	request.Header.Set("Authorization", "Bearer "+string(p.slackToken))
	return p.readJSON(request, 64<<10, value)
}

func (p publisher) checkSlackRoute(ctx context.Context) (string, bool) {
	var account struct {
		OK   bool   `json:"ok"`
		Team string `json:"team_id"`
		User string `json:"user_id"`
		Bot  string `json:"bot_id"`
	}
	if p.slackReader(ctx, "auth.test", &account) != nil || !account.OK || account.Team != p.route.SlackWorkspace ||
		!userPattern.MatchString(account.User) || account.User == p.route.SlackUser || account.Bot != p.route.SlackBot {
		return "", false
	}
	return account.User, p.currentSlackChannel(ctx)
}

func (p publisher) currentSlackChannel(ctx context.Context) bool {
	var info struct {
		OK      bool `json:"ok"`
		Channel struct {
			ID            string `json:"id"`
			Private       bool   `json:"is_private"`
			Channel       bool   `json:"is_channel"`
			Group         bool   `json:"is_group"`
			Archived      *bool  `json:"is_archived"`
			Shared        *bool  `json:"is_shared"`
			External      bool   `json:"is_ext_shared"`
			Organization  bool   `json:"is_org_shared"`
			PendingShared bool   `json:"is_pending_ext_shared"`
		} `json:"channel"`
	}
	if p.slackReader(ctx, "conversations.info?channel="+p.route.SlackChannel, &info) != nil || !info.OK {
		return false
	}
	room := info.Channel
	return room.ID == p.route.SlackChannel && room.Private && (room.Channel || room.Group) && room.Archived != nil && !*room.Archived &&
		room.Shared != nil && !*room.Shared && !room.External && !room.Organization && !room.PendingShared
}

func (p publisher) currentSlackMembers(ctx context.Context, bot string) bool {
	var value struct {
		OK      bool     `json:"ok"`
		Members []string `json:"members"`
		Page    *struct {
			Next string `json:"next_cursor"`
		} `json:"response_metadata"`
	}
	if p.slackReader(ctx, "conversations.members?limit=100&channel="+p.route.SlackChannel, &value) != nil || !value.OK ||
		len(value.Members) != 2 || value.Page == nil || value.Page.Next != "" {
		return false
	}
	return slices.Contains(value.Members, p.route.SlackUser) && slices.Contains(value.Members, bot)
}

func (p publisher) post(ctx context.Context, text string) (string, string) {
	message, _ := json.Marshal(struct {
		Channel     string `json:"channel"`
		Text        string `json:"text"`
		UnfurlLinks bool   `json:"unfurl_links"`
		UnfurlMedia bool   `json:"unfurl_media"`
	}{Channel: p.route.SlackChannel, Text: text})
	defer clear(message)
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, slackAPI+"chat.postMessage", bytes.NewReader(message))
	if err != nil {
		return "failed", "provider_request_invalid"
	}
	request.Header.Set("Authorization", "Bearer "+string(p.slackToken))
	request.Header.Set("Content-Type", "application/json")
	var response struct {
		OK        *bool  `json:"ok"`
		Channel   string `json:"channel"`
		Timestamp string `json:"ts"`
	}
	if p.readJSON(request, 64<<10, &response) != nil || response.OK == nil {
		return "unknown", "acknowledgement_unavailable"
	}
	if !*response.OK {
		return "failed", "provider_rejected"
	}
	if response.Channel != p.route.SlackChannel || !slackReceiptPattern.MatchString(response.Timestamp) {
		return "unknown", "acknowledgement_unverified"
	}
	return "sent", response.Timestamp
}

func (p publisher) readJSON(request *http.Request, maximum int64, target any) error {
	request.Header.Set("Accept", "application/json")
	response, err := p.client.Do(request)
	if err != nil {
		return invalidRoute
	}
	defer response.Body.Close()
	media, _, err := mime.ParseMediaType(response.Header.Get("Content-Type"))
	if response.StatusCode != http.StatusOK || err != nil || media != "application/json" || response.Header.Get("Location") != "" {
		return invalidRoute
	}
	raw, err := io.ReadAll(io.LimitReader(response.Body, maximum+1))
	defer clear(raw)
	if err != nil || int64(len(raw)) > maximum || json.Unmarshal(raw, target) != nil {
		return invalidRoute
	}
	return nil
}
