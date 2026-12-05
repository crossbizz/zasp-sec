package apiserver

const inventoryKindRepositoryPage InventoryKind = "repository"

const currentRepositoryInventoryPageSQL = `SELECT zasp_authorization80.github_repository_inventory_page($1,$2,$3,NULLIF($4,''),$5)`

func init() {
	productStatementRules[currentRepositoryInventoryPageSQL] = productStatementRule{
		operations: []string{"listTools"}, arguments: 5, scope: 1, collection: true,
	}
}
