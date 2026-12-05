package fixplan

import (
	"bytes"
	"crypto/sha256"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"strconv"
	"strings"
)

// QualifyGoTLSPeerVerification narrows an already reported native finding to
// one standalone setting in the imported standard-library TLS config. The
// zero value enables peer verification without introducing an identifier whose
// meaning can be shadowed. Unqualified native findings remain reviewable.
func QualifyGoTLSPeerVerification(name string, raw []byte, reportedLine int) (Edit, error) {
	if !validFilePath(name) || !strings.HasSuffix(name, ".go") || len(raw) > maxFileBytes || reportedLine < 1 || bytes.ContainsRune(raw, '\r') {
		return Edit{}, ErrInvalid
	}
	positions := token.NewFileSet()
	file, err := parser.ParseFile(positions, name, raw, parser.ParseComments)
	if err != nil || ast.IsGenerated(file) {
		return Edit{}, ErrInvalid
	}
	var binding string
	for _, imported := range file.Imports {
		value, err := strconv.Unquote(imported.Path.Value)
		if err == nil && value == "crypto/tls" {
			if binding != "" {
				return Edit{}, ErrInvalid
			}
			binding = "tls"
			if imported.Name != nil {
				binding = imported.Name.Name
			}
		}
	}
	if binding == "" || binding == "." || binding == "_" {
		return Edit{}, ErrInvalid
	}
	var property *ast.KeyValueExpr
	var candidates int
	ast.Inspect(file, func(current ast.Node) bool {
		literal, ok := current.(*ast.CompositeLit)
		if !ok || positions.PositionFor(literal.Pos(), false).Line != reportedLine {
			return true
		}
		kind, ok := literal.Type.(*ast.SelectorExpr)
		if !ok || kind.Sel.Name != "Config" {
			return true
		}
		root, ok := kind.X.(*ast.Ident)
		if !ok || root.Name != binding || root.Obj != nil {
			return true
		}
		candidates++
		property = standaloneTLSPeerBypass(literal)
		return true
	})
	if candidates != 1 || property == nil {
		return Edit{}, ErrInvalid
	}
	line := positions.PositionFor(property.Pos(), false).Line
	lines := bytes.Split(raw, []byte{'\n'})
	if line <= reportedLine || line > len(lines) || strings.TrimSpace(string(lines[line-1])) != "InsecureSkipVerify: true," {
		return Edit{}, ErrInvalid
	}
	edit := Edit{Path: name, StartLine: line, BeforeDigest: fmt.Sprintf("sha256:%x", sha256.Sum256(raw)),
		Before: []string{string(lines[line-1])}, After: []string{}}
	if !validEdit(edit) {
		return Edit{}, ErrInvalid
	}
	return edit, nil
}

func standaloneTLSPeerBypass(literal *ast.CompositeLit) *ast.KeyValueExpr {
	var property *ast.KeyValueExpr
	for _, element := range literal.Elts {
		field, ok := element.(*ast.KeyValueExpr)
		if !ok {
			return nil
		}
		key, ok := field.Key.(*ast.Ident)
		if !ok {
			return nil
		}
		switch key.Name {
		case "VerifyConnection", "VerifyPeerCertificate":
			return nil
		case "InsecureSkipVerify":
			value, ok := field.Value.(*ast.Ident)
			if property != nil || !ok || value.Name != "true" || value.Obj != nil {
				return nil
			}
			property = field
		}
	}
	return property
}
