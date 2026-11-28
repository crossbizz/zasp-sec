package apiserver

import (
	"context"
	"net/http"
)

// complianceReadSurface serves evidence reads and database-backed catalog imports
// on deployments without an export repository or artifact reader.
type complianceReadSurface struct{ handler *complianceHTTPHandler }

func complianceDatabaseOperation(method, operation string) bool {
	if method == http.MethodPost {
		return operation == "importComplianceEdition"
	}
	return method == http.MethodGet && stringIn(operation, "listComplianceControls", "listComplianceEvidence", "getComplianceEvidence", "listComplianceEditions", "listComplianceCoverage", "listComplianceCoverageEvidence")
}

func (s *complianceReadSurface) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	route, routed := RoutedOperationFromRequest(r)
	if s == nil || s.handler == nil || s.handler.source == nil || !routed || !complianceDatabaseOperation(r.Method, route.OperationID) {
		writeComplianceError(w, r, ErrRepositoryNotFound)
		return
	}
	s.handler.ServeHTTP(w, r)
}

func (s *complianceReadSurface) Ready(ctx context.Context) error {
	if s == nil || s.handler == nil {
		return ErrRepositoryUnavailable
	}
	return s.handler.source.Ready(ctx)
}

// NewComplianceReadHandler is the storage-free compliance surface for current
// authorization. Legacy deployments keep their existing administration reads.
func NewComplianceReadHandler(ctx context.Context, db JSONDatabase, cursorSigningKey []byte) (ComplianceProductionHandler, error) {
	if ctx == nil || ctx.Err() != nil || nilInterface(db) || !currentAuthorizationRequired(db) || !validAuditExportCursorKey(cursorSigningKey) {
		return nil, ErrRepositoryConfiguration
	}
	source, err := NewComplianceRepository(db)
	if err != nil || ctx.Err() != nil {
		return nil, ErrRepositoryConfiguration
	}
	return &complianceReadSurface{&complianceHTTPHandler{source: source, signingKey: append([]byte(nil), cursorSigningKey...)}}, nil
}
