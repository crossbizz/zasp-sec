# Managed encryption for the production overlay in
# hybrid-openbao.values.yaml. Supply the installation's existing tfvars first.
evidence_encryption           = "provider-managed"
audit_export_queue_encryption = "provider-managed"

queue_encryption              = "provider-managed"
