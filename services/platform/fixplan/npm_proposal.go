package fixplan

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"path"
	"reflect"
	"slices"
	"strings"
)

// NPMResolutionPair is an approved old/new pair of npm v3 package index
// entries. The trusted snapshot retains the resolution and integrity recorded
// by the resolver for each version, including its dependency metadata.
type NPMResolutionPair struct {
	Package     string          `json:"name"`
	Advisory    string          `json:"advisoryId"`
	Current     string          `json:"version"`
	Replacement string          `json:"fixedVersion"`
	Before      json.RawMessage `json:"before"`
	After       json.RawMessage `json:"after"`
}

func (e NPMResolutionPair) Valid() bool {
	if len(e.Package) > 214 || !packageName.MatchString(e.Package) || !advisoryName.MatchString(e.Advisory) ||
		!sameMinorPatchUpgrade(e.Current, e.Replacement) || len(e.Before) > 4096 || len(e.After) > 4096 {
		return false
	}
	before, after := strictNPMObject(e.Before), strictNPMObject(e.After)
	old, _ := before["integrity"].(string)
	next, _ := after["integrity"].(string)
	return old != next && validNPMPairIntegrity(old) && validNPMPairIntegrity(next) &&
		qualifiedLockEntry(before, after, e.Package, e.Current, e.Replacement)
}

func validNPMPairIntegrity(value string) bool {
	digest, err := base64.StdEncoding.Strict().DecodeString(strings.TrimPrefix(value, "sha512-"))
	return err == nil && npmIntegrity.MatchString(value) && len(digest) == 64
}

type NPMPatch struct {
	Dependency DependencyChange `json:"dependency"`
	Edits      []Edit           `json:"edits"`
}

// BuildPinnedNPMPatch reviews the exact selected source bytes. It generates
// line edits only when all edited lines contain just the expected property.
// This keeps unrelated source out of the proposal and preserves original
// formatting. A mismatch leaves the existing manual dependency handoff.
func BuildPinnedNPMPatch(lockPath string, manifest, lock []byte, pair NPMResolutionPair) (NPMPatch, error) {
	if !validFilePath(lockPath) || path.Base(lockPath) != "package-lock.json" || !pair.Valid() {
		return NPMPatch{}, ErrInvalid
	}
	packagePath := "node_modules/" + pair.Package
	change := DependencyChange{Package: pair.Package, Advisory: pair.Advisory, Current: pair.Current, Replacement: pair.Replacement, Transitive: []string{}}
	manifestObject := strictNPMObject(manifest)
	lockObject := strictNPMObject(lock)
	_, overrides := manifestObject["overrides"]
	_, workspaces := manifestObject["workspaces"]
	if overrides || workspaces {
		return NPMPatch{}, ErrInvalid
	}
	section, good := updatePinnedRequirement(manifestObject, change)
	index, _ := lockObject["packages"].(map[string]any)
	if !good || index == nil || !sameNPMEntry(index[packagePath], pair.Before) {
		return NPMPatch{}, ErrInvalid
	}
	manifestPath := path.Join(path.Dir(lockPath), "package.json")
	manifestEdits, err := npmEdits(manifestPath, manifest, []npmChange{{[]string{section, pair.Package}, pair.Current, pair.Replacement}})
	if err != nil {
		return NPMPatch{}, err
	}
	before, after := npmObject(pair.Before), npmObject(pair.After)
	lockChanges := []npmChange{{[]string{"packages", "", section, pair.Package}, pair.Current, pair.Replacement}}
	for _, key := range []string{"version", "resolved", "integrity"} {
		lockChanges = append(lockChanges, npmChange{[]string{"packages", packagePath, key}, before[key].(string), after[key].(string)})
	}
	lockEdits, err := npmEdits(lockPath, lock, lockChanges)
	if err != nil {
		return NPMPatch{}, err
	}
	newManifest, err := Apply(manifest, manifestEdits)
	if err != nil {
		return NPMPatch{}, err
	}
	defer clear(newManifest)
	newLock, err := Apply(lock, lockEdits)
	if err != nil {
		return NPMPatch{}, err
	}
	defer clear(newLock)
	if err := VerifyNPMFiles(change, manifest, newManifest, lock, newLock); err != nil {
		return NPMPatch{}, err
	}
	return NPMPatch{Dependency: change, Edits: append(lockEdits, manifestEdits...)}, nil
}

type npmChange struct {
	keys          []string
	before, after string
}

func npmEdits(file string, raw []byte, changes []npmChange) ([]Edit, error) {
	var edits []Edit
	digest := fmt.Sprintf("sha256:%x", sha256.Sum256(raw))
	for _, change := range changes {
		offset, err := npmValueOffset(raw, change.keys)
		old, _ := json.Marshal(change.before)
		next, _ := json.Marshal(change.after)
		if err != nil || offset < len(old) || !bytes.Equal(raw[offset-len(old):offset], old) {
			return nil, ErrInvalid
		}
		start := bytes.LastIndexByte(raw[:offset-len(old)], '\n') + 1
		prior, tail := raw[start:offset-len(old)], raw[offset:]
		if end := bytes.IndexByte(tail, '\n'); end >= 0 {
			tail = tail[:end]
		}
		key, _ := json.Marshal(change.keys[len(change.keys)-1])
		if strings.TrimSpace(string(prior)) != string(key)+":" || len(tail) != 0 && !bytes.Equal(tail, []byte(",")) {
			return nil, ErrInvalid
		}
		line := bytes.Count(raw[:start], []byte{'\n'}) + 1
		edits = append(edits, Edit{Path: file, StartLine: line, BeforeDigest: digest,
			Before: []string{string(prior) + string(old) + string(tail)}, After: []string{string(prior) + string(next) + string(tail)}})
	}
	slices.SortFunc(edits, func(first, second Edit) int { return first.StartLine - second.StartLine })
	return edits, nil
}

func npmValueOffset(raw []byte, keys []string) (int, error) {
	decoder := json.NewDecoder(bytes.NewReader(raw))
	for _, key := range keys {
		token, err := decoder.Token()
		if err != nil || token != json.Delim('{') {
			return 0, ErrInvalid
		}
		found := false
		for decoder.More() {
			name, err := decoder.Token()
			if err != nil {
				return 0, ErrInvalid
			}
			if name == key {
				found = true
				break
			}
			var discard json.RawMessage
			if err := decoder.Decode(&discard); err != nil {
				return 0, ErrInvalid
			}
		}
		if !found {
			return 0, ErrInvalid
		}
	}
	token, err := decoder.Token()
	if _, ok := token.(string); err != nil || !ok {
		return 0, ErrInvalid
	}
	return int(decoder.InputOffset()), nil
}

func sameNPMEntry(value any, certified json.RawMessage) bool {
	return reflect.DeepEqual(value, npmObject(certified))
}

func strictNPMObject(raw []byte) map[string]any {
	if len(raw) == 0 || len(raw) > maxFileBytes {
		return nil
	}
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.UseNumber()
	if !uniqueNPMKeys(decoder, 0) {
		return nil
	}
	if _, err := decoder.Token(); err != io.EOF {
		return nil
	}
	return npmObject(raw)
}

func uniqueNPMKeys(decoder *json.Decoder, depth int) bool {
	if depth > 32 {
		return false
	}
	token, err := decoder.Token()
	if err != nil {
		return false
	}
	delimiter, nested := token.(json.Delim)
	if !nested {
		return true
	}
	if delimiter != '{' && delimiter != '[' {
		return false
	}
	seen := map[string]bool{}
	for decoder.More() {
		if delimiter == '{' {
			token, err := decoder.Token()
			key, good := token.(string)
			if err != nil || !good || seen[key] {
				return false
			}
			seen[key] = true
		}
		if !uniqueNPMKeys(decoder, depth+1) {
			return false
		}
	}
	_, err = decoder.Token()
	return err == nil
}
