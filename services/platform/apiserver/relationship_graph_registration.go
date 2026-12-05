//go:build !siteworker

package apiserver

// The graph is a product API query. Site workers collect its inputs.
func init() {
	productStatementRules[relationshipGraphSQL] = productStatementRule{operations: []string{"getRelationshipGraph"}, arguments: 8, scope: 1, collection: true}
	productStatementRules[advisoryInventorySQL] = productStatementRule{operations: []string{"listAdvisoryImpact"}, arguments: 6, scope: 1, collection: true}
}
