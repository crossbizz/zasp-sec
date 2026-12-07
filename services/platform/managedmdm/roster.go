// Package managedmdm reads complete device assignments for endpoint enrollment.
package managedmdm

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"time"
)

const (
	maxRoster        = 1000
	maxPages         = 64
	maxResponseBytes = 4 << 20
)

var (
	ErrRosterUnavailable = errors.New("managed device roster unavailable")
	deviceUUID           = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)
	computerID           = regexp.MustCompile(`^[1-9][0-9]{0,19}$`)
)

type provider struct {
	client http.Client
	base   *url.URL
	token  string
}

func newProvider(client *http.Client, origin, token string) (provider, error) {
	base, err := url.Parse(origin)
	if err != nil || base.Scheme != "https" || base.Hostname() == "" || base.User != nil ||
		(base.Path != "" && base.Path != "/") || base.RawQuery != "" || base.Fragment != "" ||
		len(token) < 8 || len(token) > 8192 || strings.ContainsAny(token, " \t\r\n") {
		return provider{}, ErrRosterUnavailable
	}
	httpClient := http.Client{Timeout: 10 * time.Second}
	if client != nil {
		httpClient.Transport = client.Transport
	}
	httpClient.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	return provider{client: httpClient, base: base, token: token}, nil
}

func (p *provider) url(path string, query url.Values) *url.URL {
	return p.base.ResolveReference(&url.URL{Path: path, RawQuery: query.Encode()})
}

func (p *provider) get(ctx context.Context, target *url.URL, eventual bool, dst any) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, target.String(), nil)
	if err != nil {
		return ErrRosterUnavailable
	}
	req.Header.Set("Accept", "application/json")
	req.Header.Set("Authorization", "Bearer "+p.token)
	if eventual {
		req.Header.Set("ConsistencyLevel", "eventual")
	}
	resp, err := p.client.Do(req)
	if err != nil {
		return ErrRosterUnavailable
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return ErrRosterUnavailable
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxResponseBytes+1))
	if err != nil || len(body) > maxResponseBytes || json.Unmarshal(body, dst) != nil {
		return ErrRosterUnavailable
	}
	return nil
}

// JamfSmartGroup resolves numeric Jamf Pro computer IDs to the management
// UUID from General inventory. Any unresolved record invalidates the refresh.
func JamfSmartGroup(ctx context.Context, client *http.Client, origin, group, token string) ([]string, error) {
	p, err := newProvider(client, origin, token)
	if err != nil || !computerID.MatchString(group) {
		return nil, ErrRosterUnavailable
	}
	var membership struct {
		ComputerIDs []string `json:"computerIds"`
	}
	if err := p.get(ctx, p.url("/api/v3/computer-groups/smart-group-membership/"+group, nil), false, &membership); err != nil ||
		membership.ComputerIDs == nil || len(membership.ComputerIDs) > maxRoster {
		return nil, ErrRosterUnavailable
	}
	seen := make(map[string]bool, len(membership.ComputerIDs))
	roster := make([]string, 0, len(membership.ComputerIDs))
	for _, id := range membership.ComputerIDs {
		if !computerID.MatchString(id) {
			return nil, ErrRosterUnavailable
		}
		var record struct {
			ID      string `json:"id"`
			General struct {
				ManagementID     string `json:"managementId"`
				RemoteManagement struct {
					Managed *bool `json:"managed"`
				} `json:"remoteManagement"`
			} `json:"general"`
		}
		target := p.url("/api/v1/computers/inventory/"+id, url.Values{"section": {"GENERAL"}})
		if err := p.get(ctx, target, false, &record); err != nil || record.ID != id || record.General.RemoteManagement.Managed == nil {
			return nil, ErrRosterUnavailable
		}
		if !*record.General.RemoteManagement.Managed {
			continue
		}
		uuid := strings.ToLower(record.General.ManagementID)
		if !deviceUUID.MatchString(uuid) || seen[uuid] {
			return nil, ErrRosterUnavailable
		}
		seen[uuid] = true
		roster = append(roster, uuid)
	}
	slices.Sort(roster)
	return roster, nil
}

type graphPage[T any] struct {
	Value []T    `json:"value"`
	Count *int   `json:"@odata.count"`
	Next  string `json:"@odata.nextLink"`
}

// IntuneDirectGroup reads direct Entra device members and checks that each
// candidate has exactly one Windows management record in the same tenant.
func IntuneDirectGroup(ctx context.Context, client *http.Client, origin, group, token string) ([]string, error) {
	p, err := newProvider(client, origin, token)
	if err != nil || !deviceUUID.MatchString(group) {
		return nil, ErrRosterUnavailable
	}
	path := "/v1.0/groups/" + group + "/members/microsoft.graph.device"
	next := p.url(path, url.Values{"$count": {"true"}, "$select": {"deviceId"}, "$top": {"100"}})
	seen := make(map[string]bool)
	roster := []string{}
	total := -1
	for pageNumber := 0; next != nil; pageNumber++ {
		if pageNumber >= maxPages {
			return nil, ErrRosterUnavailable
		}
		var page graphPage[struct {
			ID string `json:"deviceId"`
		}]
		if p.get(ctx, next, true, &page) != nil || page.Value == nil || (pageNumber == 0 && page.Count == nil) {
			return nil, ErrRosterUnavailable
		}
		if page.Count != nil {
			if *page.Count < 0 || *page.Count > maxRoster || total >= 0 && total != *page.Count {
				return nil, ErrRosterUnavailable
			}
			total = *page.Count
		}
		for _, member := range page.Value {
			id := strings.ToLower(member.ID)
			if !deviceUUID.MatchString(id) || seen[id] || len(seen) >= total {
				return nil, ErrRosterUnavailable
			}
			seen[id] = true
			managed, err := p.windowsManaged(ctx, id)
			if err != nil {
				return nil, err
			}
			if managed {
				roster = append(roster, id)
			}
		}
		if page.Next == "" {
			break
		}
		next, err = url.Parse(page.Next)
		if err != nil || next.Scheme != p.base.Scheme || next.Host != p.base.Host || next.EscapedPath() != path || next.Fragment != "" || next.User != nil || next.RawQuery == "" {
			return nil, ErrRosterUnavailable
		}
	}
	if len(seen) != total {
		return nil, ErrRosterUnavailable
	}
	slices.Sort(roster)
	return roster, nil
}

func (p *provider) windowsManaged(ctx context.Context, id string) (bool, error) {
	var result graphPage[struct {
		ID            string `json:"id"`
		EntraDeviceID string `json:"azureADDeviceId"`
		OS            string `json:"operatingSystem"`
	}]
	target := p.url("/v1.0/deviceManagement/managedDevices", url.Values{
		"$filter": {"azureADDeviceId eq '" + id + "'"}, "$select": {"id,azureADDeviceId,operatingSystem"}, "$top": {"2"},
	})
	if p.get(ctx, target, false, &result) != nil || result.Value == nil || len(result.Value) > 1 || result.Next != "" {
		return false, ErrRosterUnavailable
	}
	if len(result.Value) == 0 {
		return false, nil
	}
	record := result.Value[0]
	if !deviceUUID.MatchString(strings.ToLower(record.ID)) || !strings.EqualFold(record.EntraDeviceID, id) || record.OS == "" {
		return false, ErrRosterUnavailable
	}
	return strings.EqualFold(record.OS, "Windows"), nil
}
