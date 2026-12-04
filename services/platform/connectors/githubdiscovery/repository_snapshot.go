package githubdiscovery

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"unicode/utf8"
)

const maximumCompressedSnapshot = 16 << 20
const maximumExpandedSnapshot = 32 << 20
const maximumSnapshotEntries = 4096

func (api *InstallationCollectionAPI) scanRepositorySnapshot(ctx context.Context, credential []byte, run SelectedRepositoryAssessment, checks SelectedRepositoryChecks) (*SecretAssessment, *NativeAssessment, error) {
	raw, err := api.fetchRepositorySnapshot(ctx, credential, run)
	defer clear(raw)
	if err != nil {
		return nil, nil, err
	}
	scratch, err := os.MkdirTemp("", "zasp-repository-")
	if err != nil {
		return nil, nil, ErrProvider
	}
	defer os.RemoveAll(scratch)
	source := filepath.Join(scratch, "source")
	if os.Mkdir(source, 0700) != nil {
		return nil, nil, ErrProvider
	}
	staged, partial, err := stageRepositorySnapshot(ctx, bytes.NewReader(raw), source, run)
	if err != nil {
		return nil, nil, err
	}
	var secret *SecretAssessment
	var native *NativeAssessment
	if checks.Secrets != nil {
		scanned, err := checks.Secrets.scanRepository(ctx, run, checks.FingerprintKey, scratch, source, staged, partial)
		if err == nil {
			secret = &scanned
		}
	}
	if checks.Native != nil {
		scanned := checks.Native.scanRepository(ctx, scratch, source, staged, partial)
		native = &scanned
	}
	return secret, native, nil
}

func (api *InstallationCollectionAPI) fetchRepositorySnapshot(ctx context.Context, credential []byte, run SelectedRepositoryAssessment) ([]byte, error) {
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, githubCollectionEndpoint+"/repos/"+url.PathEscape(run.Owner)+"/"+url.PathEscape(run.Repository)+"/tarball/"+run.Revision, nil)
	if err != nil {
		return nil, ErrInvalid
	}
	request.Header.Set("Authorization", "Bearer "+string(credential))
	request.Header.Set("Accept", "application/vnd.github+json")
	request.Header.Set("X-GitHub-Api-Version", "2022-11-28")
	first, err := api.client.Transport.RoundTrip(request)
	if err != nil || first == nil || first.Body == nil {
		closeInstallationResponse(first)
		return nil, ErrProvider
	}
	location := first.Header.Get("Location")
	first.Body.Close()
	if first.StatusCode != http.StatusFound && first.StatusCode != http.StatusTemporaryRedirect || !allowedSnapshotRedirect(location, run) {
		return nil, ErrProvider
	}
	request, err = http.NewRequestWithContext(ctx, http.MethodGet, location, nil)
	if err != nil {
		return nil, ErrProvider
	}
	// A private download URL can contain a temporary provider grant. The
	// installation bearer is restricted to the API origin.
	request.Header.Set("Accept-Encoding", "identity")
	response, err := api.client.Transport.RoundTrip(request)
	if err != nil || response == nil || response.Body == nil {
		closeInstallationResponse(response)
		return nil, ErrProvider
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK || response.Header.Get("Location") != "" || response.ContentLength > maximumCompressedSnapshot {
		return nil, ErrProvider
	}
	raw, err := io.ReadAll(io.LimitReader(response.Body, maximumCompressedSnapshot+1))
	if err != nil || len(raw) > maximumCompressedSnapshot {
		clear(raw)
		return nil, ErrProvider
	}
	return raw, nil
}

func allowedSnapshotRedirect(value string, run SelectedRepositoryAssessment) bool {
	if len(value) < 1 || len(value) > 4096 {
		return false
	}
	target, err := url.Parse(value)
	if err != nil || target.Scheme != "https" || target.Host != "codeload.github.com" || target.User != nil || target.Fragment != "" || target.RawPath != "" {
		return false
	}
	parts := strings.Split(target.Path, "/")
	return len(parts) == 5 && parts[0] == "" && strings.EqualFold(parts[1], run.Owner) && strings.EqualFold(parts[2], run.Repository) &&
		(parts[3] == "legacy.tar.gz" || parts[3] == "tar.gz") && parts[4] == run.Revision
}

func stageRepositorySnapshot(ctx context.Context, raw *bytes.Reader, source string, run SelectedRepositoryAssessment) (map[string]bool, bool, error) {
	compressor, err := gzip.NewReader(raw)
	if err != nil {
		return nil, false, ErrProvider
	}
	defer compressor.Close()
	compressor.Multistream(false)
	expanded := &io.LimitedReader{R: compressor, N: maximumExpandedSnapshot + 1}
	archive := tar.NewReader(expanded)
	staged, encountered := make(map[string]bool), make(map[string]bool)
	partial, root := false, ""
	for count := 0; ; count++ {
		header, err := archive.Next()
		if err == io.EOF {
			break
		}
		if err != nil || ctx.Err() != nil || count >= maximumSnapshotEntries || expanded.N <= 0 {
			return nil, false, ErrProvider
		}
		archiveRoot, name, _ := strings.Cut(strings.TrimSuffix(header.Name, "/"), "/")
		if root == "" {
			root = archiveRoot
			prefix := strings.ToLower(run.Owner + "-" + run.Repository + "-")
			commit := strings.TrimPrefix(strings.ToLower(root), prefix)
			if len(commit) < 7 || !strings.HasPrefix(strings.ToLower(root), prefix) || !strings.HasPrefix(run.Revision, commit) {
				return nil, false, ErrProvider
			}
		}
		if archiveRoot != root || name == "" && header.Typeflag != tar.TypeDir {
			return nil, false, ErrProvider
		}
		if name == "" {
			continue
		}
		if !validRepositoryPath(name) || encountered[name] || strings.Contains("/"+name+"/", "/.git/") {
			return nil, false, ErrProvider
		}
		encountered[name] = true
		if header.Typeflag == tar.TypeDir {
			continue
		}
		if header.Typeflag != tar.TypeReg || header.Size < 0 || header.Size > maximumSecretFileBytes {
			partial = true
			continue
		}
		content, err := io.ReadAll(archive)
		if err != nil || int64(len(content)) != header.Size {
			clear(content)
			return nil, false, ErrProvider
		}
		if !utf8.Valid(content) || bytes.IndexByte(content, 0) >= 0 {
			clear(content)
			partial = true
			continue
		}
		file := filepath.Join(source, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(file), 0700); err != nil {
			clear(content)
			return nil, false, ErrProvider
		}
		err = os.WriteFile(file, content, 0600)
		clear(content)
		if err != nil {
			return nil, false, ErrProvider
		}
		staged[name] = true
	}
	// Consume and validate the gzip trailer. Extra gzip members cannot add
	// source after the reviewed tar stream.
	if _, err := io.Copy(io.Discard, expanded); err != nil || expanded.N <= 0 || raw.Len() != 0 || root == "" {
		return nil, false, ErrProvider
	}
	return staged, partial, nil
}
