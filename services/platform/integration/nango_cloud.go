package integration

import (
	"regexp"

	"github.com/zasp-ai/zasp-sec/services/platform/connectors/saasdiscovery"
)

var awsExternalIDReference = regexp.MustCompile(`^ref:aws/external-id/[A-Za-z0-9][A-Za-z0-9._-]{7,127}$`)
var managedAWSRole = regexp.MustCompile(`^arn:aws:iam::[0-9]{12}:role/[A-Za-z0-9+=,.@_/-]{1,128}$`)
var managedAWSRegion = regexp.MustCompile(`^[a-z]{2}-[a-z]+-[1-9][0-9]?$`)

func NangoCloudManifest(key string) (ConnectorManifest, bool) {
	for _, manifest := range BuiltinManifests() {
		if manifest.Key != key {
			continue
		}
		manifest.AuthMode = SaaSAuthModeConnection
		connection := SetupField{Key: "connection_reference", Label: "Nango connection", Type: "connection_reference", Required: true, Description: "Reference to the connection created in Nango, ref:nango/connection/<connection id>."}
		switch key {
		case "aws":
			manifest.Description = "Inventory AWS accounts, identities, policies, and selected resources using a Nango connection and a customer-owned read role."
			manifest.SetupSchema[0].Description = "Customer role that trusts the IAM principal configured in Nango with the specified external ID."
			manifest.SetupSchema = append(manifest.SetupSchema, connection)
			manifest.AccessGuidance = "Use an AWS Multi-Service connection in Nango for STS and grant the documented read-only permissions to the target role."
			manifest.TestSemantics = "Use Nango to assume the read role and verify the returned AWS account identity."
			manifest.validate = func(config map[string]string) bool {
				return saasdiscovery.ValidConnectionReference(config["connection_reference"]) && awsExternalIDReference.MatchString(config["external_id_reference"]) && managedAWSRole.MatchString(config["role_arn"]) && managedAWSRegion.MatchString(config["region"])
			}
		case "gcp":
			connection.Key = "identity_reference"
			manifest.Description = "Inventory Google Cloud AI resources using a service account connection in Nango."
			manifest.SetupSchema = []SetupField{manifest.SetupSchema[0], connection}
			manifest.AccessGuidance = "Set up a Google Service Account connection in Nango with the cloud-platform scope and grant only the documented read permissions on the target scope."
			manifest.TestSemantics = "Verify the service account can read the configured Google Cloud scope through Nango."
			manifest.validate = func(config map[string]string) bool {
				return saasdiscovery.ValidConnectionReference(config["identity_reference"]) && gcpScopePattern.MatchString(config["scope"])
			}
		default:
			return ConnectorManifest{}, false
		}
		return manifest, true
	}
	return ConnectorManifest{}, false
}
