package periodsnapshot

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"mime"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"syscall"
	"time"

	"github.com/zasp-ai/zasp-sec/services/platform/domain"
)

const periodPath = "/api/v1/code-cloud/evidence-exports/"

var (
	ErrAuthority = errors.New("period evidence authority unavailable")
	productHost  = regexp.MustCompile(`^[a-z0-9][a-z0-9.-]{0,251}[a-z0-9]$`)
	sessionValue = regexp.MustCompile(`^[A-Za-z0-9_.-]{20,512}$`)
)

// Source reads only from the configured product origin using the export actor's current session.
type Source struct {
	origin, actor string
	scope         domain.Scope
	session       []byte
	client        http.Client
}

func Open(origin, actor, sessionFile string, scope domain.Scope, client *http.Client) (Source, error) {
	parsed, err := url.Parse(origin)
	if err != nil || !validID(actor) || scope.Validate() != nil || client == nil ||
		!filepath.IsAbs(sessionFile) || filepath.Clean(sessionFile) != sessionFile {
		return Source{}, ErrAuthority
	}
	host := parsed.Hostname()
	if origin != "https://"+host || !productHost.MatchString(host) || !strings.Contains(host, ".") || net.ParseIP(host) != nil {
		return Source{}, ErrAuthority
	}
	file, err := os.OpenFile(sessionFile, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return Source{}, ErrAuthority
	}
	defer file.Close()
	info, err := file.Stat()
	if err != nil || !info.Mode().IsRegular() || info.Mode().Perm()&0077 != 0 || info.Size() < 1 || info.Size() > 1024 {
		return Source{}, ErrAuthority
	}
	raw, err := io.ReadAll(io.LimitReader(file, 1025))
	session := bytes.TrimSpace(raw)
	if err != nil || len(raw) > 1024 || !sessionValue.Match(session) {
		clear(raw)
		return Source{}, ErrAuthority
	}
	readClient := *client
	readClient.Jar = nil
	readClient.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	if readClient.Timeout <= 0 || readClient.Timeout > 10*time.Second {
		readClient.Timeout = 10 * time.Second
	}
	return Source{origin: origin, actor: actor, scope: scope, session: session, client: readClient}, nil
}

func (s Source) Close() {
	clear(s.session)
}

// Read retrieves the exact immutable export through the server's current authorization checks.
func (s Source) Read(ctx context.Context, id string) ([]byte, error) {
	if !validID(id) {
		return nil, ErrAuthority
	}
	raw, err := s.get(ctx, periodPath+id, 3<<20)
	if err != nil {
		return nil, err
	}
	var report struct {
		Schema       string `json:"schema"`
		ID           string `json:"id"`
		Organization string `json:"organization_id"`
		Workspace    string `json:"workspace_id"`
		Environment  string `json:"environment_id"`
		Actor        string `json:"export_actor"`
	}
	if json.Unmarshal(raw, &report) != nil || report.Schema != "code-cloud-period.v1" || report.ID != id || report.Actor != s.actor ||
		report.Organization != s.scope.OrganizationID().String() || report.Workspace != s.scope.WorkspaceID().String() ||
		report.Environment != s.scope.EnvironmentID().String() {
		clear(raw)
		return nil, ErrAuthority
	}
	return raw, nil
}

// CheckFinding verifies the linked finding still opens with that same current scope.
func (s Source) CheckFinding(ctx context.Context, id string) error {
	if !validID(id) {
		return ErrAuthority
	}
	raw, err := s.get(ctx, "/api/v1/findings/"+id, 1<<20)
	if err != nil {
		return err
	}
	defer clear(raw)
	var result struct {
		ID string `json:"id"`
	}
	if json.Unmarshal(raw, &result) != nil || result.ID != id {
		return ErrAuthority
	}
	return nil
}

func (s Source) get(ctx context.Context, path string, maximum int64) ([]byte, error) {
	if !sessionValue.Match(s.session) {
		return nil, ErrAuthority
	}
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, s.origin+path, nil)
	if err != nil {
		return nil, ErrAuthority
	}
	request.Header.Set("X-Zasp-Expected-Scope", strings.Join([]string{s.scope.OrganizationID().String(), s.scope.WorkspaceID().String(), s.scope.EnvironmentID().String()}, "/"))
	request.Header.Set("Cache-Control", "no-cache")
	request.Header.Set("Accept", "application/json")
	request.AddCookie(&http.Cookie{Name: "__Host-zasp_session", Value: string(s.session)})
	response, err := s.client.Do(request)
	if err != nil {
		return nil, ErrAuthority
	}
	defer response.Body.Close()
	media, _, err := mime.ParseMediaType(response.Header.Get("Content-Type"))
	if response.StatusCode != http.StatusOK || err != nil || media != "application/json" || response.Header.Get("Location") != "" {
		return nil, ErrAuthority
	}
	raw, err := io.ReadAll(io.LimitReader(response.Body, maximum+1))
	if err != nil || int64(len(raw)) > maximum {
		clear(raw)
		return nil, ErrAuthority
	}
	return raw, nil
}

func validID(value string) bool {
	_, err := domain.ParseProductID(value)
	return err == nil
}
