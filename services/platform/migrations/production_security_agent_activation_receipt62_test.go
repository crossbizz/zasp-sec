package migrations

import "testing"

func TestLegacy62ReaderKeepsPublishedChecksum(t *testing.T) {
	// Release-62 databases with the earlier run reader store this exact pin.
	// The shared catalog template must still render its published SQL verbatim.
	const installed = "c36243b16514870ba518dd37bd699aa4e5f7cbc5107ac03b329a6d9ed86e5643"
	if got := SecurityAgentLegacy62ReaderChecksum(); got != installed {
		t.Fatalf("existing release-62 run reader checksum changed: %s", got)
	}
}
