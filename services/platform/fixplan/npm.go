package fixplan

import (
	"bytes"
	"encoding/json"
	"io"
	"path"
	"reflect"
	"regexp"
	"strconv"
	"strings"
)

var (
	packageName    = regexp.MustCompile(`^(?:@[a-z0-9_][a-z0-9._-]*/)?[a-z0-9_][a-z0-9._-]*$`)
	packageVersion = regexp.MustCompile(`^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)$`)
	advisoryName   = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$`)
	npmIntegrity   = regexp.MustCompile(`^sha512-[A-Za-z0-9+/]{86}==$`)
)

func validDependency(value DependencyChange, targets []Target) bool {
	if len(targets) != 1 || len(value.Package) > 214 || !packageName.MatchString(value.Package) ||
		!advisoryName.MatchString(value.Advisory) || !sameMinorPatchUpgrade(value.Current, value.Replacement) ||
		value.Transitive == nil || len(value.Transitive) > 32 {
		return false
	}
	var directory string
	files := map[string]bool{}
	for i, edit := range targets[0].Edits {
		if i == 0 {
			directory = path.Dir(edit.Path)
		}
		name := path.Base(edit.Path)
		if path.Dir(edit.Path) != directory || name != "package-lock.json" && name != "package.json" {
			return false
		}
		files[name] = true
	}
	for _, name := range value.Transitive {
		if !validFilePath(name) || !strings.HasPrefix(name, "node_modules/") || name == "node_modules/"+value.Package {
			return false
		}
	}
	return len(files) == 2
}

func sameMinorPatchUpgrade(old, replacement string) bool {
	before := packageVersion.FindStringSubmatch(old)
	after := packageVersion.FindStringSubmatch(replacement)
	if before == nil || after == nil || len(old) > 32 || len(replacement) > 32 || before[1] != after[1] || before[2] != after[2] {
		return false
	}
	prior, priorErr := strconv.Atoi(before[3])
	next, nextErr := strconv.Atoi(after[3])
	return priorErr == nil && nextErr == nil && next > prior
}

// VerifyNPMFiles ensures a selected dependency change preserves scripts and
// unreviewed packages. The GitHub writer calls it on the original and final
// files immediately before creating a commit.
func VerifyNPMFiles(change DependencyChange, beforeManifest, afterManifest, beforeLock, afterLock []byte) error {
	if !packageName.MatchString(change.Package) || !sameMinorPatchUpgrade(change.Current, change.Replacement) {
		return ErrInvalid
	}
	before := npmObject(beforeManifest)
	after := npmObject(afterManifest)
	section, ok := updatePinnedRequirement(before, change)
	if !ok || after == nil || !reflect.DeepEqual(before, after) {
		return ErrInvalid
	}
	oldLock, newLock := npmObject(beforeLock), npmObject(afterLock)
	if oldLock == nil || newLock == nil {
		return ErrInvalid
	}
	version, ok := oldLock["lockfileVersion"].(json.Number)
	if !ok || version != "3" {
		return ErrInvalid
	}
	// Lockfile v3 has one authoritative package index. V2's parallel legacy
	// dependency tree needs a separate qualification.
	if _, legacy := oldLock["dependencies"]; legacy {
		return ErrInvalid
	}
	oldIndex, oldOK := oldLock["packages"].(map[string]any)
	newIndex, newOK := newLock["packages"].(map[string]any)
	if !oldOK || !newOK || len(oldIndex) != len(newIndex) {
		return ErrInvalid
	}
	root, _ := oldIndex[""].(map[string]any)
	if lockSection, good := updatePinnedRequirement(root, change); !good || lockSection != section {
		return ErrInvalid
	}
	packagePath := "node_modules/" + change.Package
	if !qualifiedLockEntry(oldIndex[packagePath], newIndex[packagePath], change.Package, change.Current, change.Replacement) {
		return ErrInvalid
	}
	oldIndex[packagePath] = newIndex[packagePath]
	seen := map[string]bool{packagePath: true}
	for _, packagePath := range change.Transitive {
		if seen[packagePath] {
			return ErrInvalid
		}
		seen[packagePath] = true
		packageName := strings.TrimPrefix(packagePath, "node_modules/")
		if split := strings.LastIndex(packageName, "/node_modules/"); split >= 0 {
			packageName = packageName[split+len("/node_modules/"):]
		}
		if !qualifiedLockEntry(oldIndex[packagePath], newIndex[packagePath], packageName, "", "") {
			return ErrInvalid
		}
		oldIndex[packagePath] = newIndex[packagePath]
	}
	if !reflect.DeepEqual(oldLock, newLock) {
		return ErrInvalid
	}
	return nil
}

func updatePinnedRequirement(value map[string]any, change DependencyChange) (string, bool) {
	group := ""
	for _, candidate := range []string{"dependencies", "devDependencies", "optionalDependencies", "peerDependencies"} {
		requires, _ := value[candidate].(map[string]any)
		prior, present := requires[change.Package]
		if !present {
			continue
		}
		if group != "" || candidate == "peerDependencies" || prior != change.Current {
			return "", false
		}
		group = candidate
		requires[change.Package] = change.Replacement
	}
	return group, group != ""
}

func qualifiedLockEntry(before, after any, name, expectedBefore, expectedAfter string) bool {
	old, oldOK := before.(map[string]any)
	next, nextOK := after.(map[string]any)
	if !oldOK || !nextOK || !packageName.MatchString(name) {
		return false
	}
	oldVersion, _ := old["version"].(string)
	newVersion, _ := next["version"].(string)
	if expectedBefore != "" && oldVersion != expectedBefore || expectedAfter != "" && newVersion != expectedAfter ||
		!sameMinorPatchUpgrade(oldVersion, newVersion) {
		return false
	}
	for _, entry := range []map[string]any{old, next} {
		url, _ := entry["resolved"].(string)
		integrity, _ := entry["integrity"].(string)
		version, _ := entry["version"].(string)
		if url != "https://registry.npmjs.org/"+name+"/-/"+path.Base(name)+"-"+version+".tgz" ||
			!npmIntegrity.MatchString(integrity) {
			return false
		}
	}
	for _, key := range []string{"version", "resolved", "integrity"} {
		old[key] = next[key]
	}
	return reflect.DeepEqual(old, next)
}

func npmObject(value []byte) map[string]any {
	if len(value) == 0 || len(value) > maxFileBytes {
		return nil
	}
	decoder := json.NewDecoder(bytes.NewReader(value))
	decoder.UseNumber()
	var object map[string]any
	if decoder.Decode(&object) != nil {
		return nil
	}
	if _, err := decoder.Token(); err != io.EOF {
		return nil
	}
	return object
}
