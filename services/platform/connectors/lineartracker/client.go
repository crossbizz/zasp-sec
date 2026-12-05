package lineartracker

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"time"
)

const endpoint = "https://api.linear.app/graphql"

const issueFields = `id identifier url description completedAt team { id } project { id } assignee { id } state { type }`

var errUnavailable = errors.New("tracker unavailable")

type issue struct {
	ID          string    `json:"id"`
	Identifier  string    `json:"identifier"`
	URL         string    `json:"url"`
	Description string    `json:"description"`
	CompletedAt time.Time `json:"completedAt"`
	Team        *struct {
		ID string `json:"id"`
	} `json:"team"`
	Project *struct {
		ID string `json:"id"`
	} `json:"project"`
	Assignee *struct {
		ID string `json:"id"`
	} `json:"assignee"`
	State *struct {
		Type string `json:"type"`
	} `json:"state"`
}

type linearClient struct {
	http           *http.Client
	token          string
	organizationID string
}

func (client linearClient) fetch(ctx context.Context, id string) (*issue, error) {
	query := `query ZaspFindIssue($id: ID!) { organization { id } issues(first: 2, includeArchived: true, filter: {id: {eq: $id}}) { nodes { ` + issueFields + ` } } }`
	var data struct {
		Organization *struct {
			ID string `json:"id"`
		} `json:"organization"`
		Issues *struct {
			Nodes []issue `json:"nodes"`
		} `json:"issues"`
	}
	if err := client.call(ctx, query, map[string]any{"id": id}, &data); err != nil || data.Organization == nil ||
		data.Organization.ID != client.organizationID || data.Issues == nil || data.Issues.Nodes == nil {
		return nil, errUnavailable
	}
	switch len(data.Issues.Nodes) {
	case 0:
		return nil, nil
	case 1:
		if data.Issues.Nodes[0].ID == id {
			return &data.Issues.Nodes[0], nil
		}
	}
	return nil, errUnavailable
}

func (client linearClient) create(ctx context.Context, input map[string]any) (*issue, error) {
	query := `mutation ZaspCreateIssue($input: IssueCreateInput!) { issueCreate(input: $input) { success issue { ` + issueFields + ` } } }`
	var data struct {
		Create *struct {
			Success bool   `json:"success"`
			Issue   *issue `json:"issue"`
		} `json:"issueCreate"`
	}
	if err := client.call(ctx, query, map[string]any{"input": input}, &data); err != nil || data.Create == nil || !data.Create.Success || data.Create.Issue == nil {
		return nil, errUnavailable
	}
	return data.Create.Issue, nil
}

func (client linearClient) call(ctx context.Context, query string, variables map[string]any, result any) error {
	serialized, err := json.Marshal(struct {
		Query     string         `json:"query"`
		Variables map[string]any `json:"variables"`
	}{Query: query, Variables: variables})
	if err != nil {
		return errUnavailable
	}
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(serialized))
	if err != nil {
		return errUnavailable
	}
	request.Header.Set("Authorization", "Bearer "+client.token)
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set("Accept", "application/json")
	response, err := client.http.Do(request)
	if err != nil || response == nil {
		return errUnavailable
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK || !isJSON(response.Header.Get("Content-Type")) {
		return errUnavailable
	}
	const maxResponse = 64 << 10
	body, err := io.ReadAll(io.LimitReader(response.Body, maxResponse+1))
	defer clear(body)
	var envelope struct {
		Data   json.RawMessage   `json:"data"`
		Errors []json.RawMessage `json:"errors"`
	}
	if err != nil || len(body) > maxResponse || json.Unmarshal(body, &envelope) != nil || len(envelope.Errors) != 0 ||
		len(envelope.Data) == 0 || bytes.Equal(envelope.Data, []byte("null")) || json.Unmarshal(envelope.Data, result) != nil {
		return errUnavailable
	}
	return nil
}
