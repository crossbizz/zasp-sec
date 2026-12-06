# Managed Claude Code MCP hooks on macOS

The Jamf qualification target is macOS Tahoe **26.7.3 (25G342)**, Claude Code **2.1.337** and Zasp package **9.0.0**. Check the installed OS with `sw_vers -productVersion` and `sw_vers -buildVersion`, and the employee's executable with `claude --version`. Follow the [Jamf enrollment instructions](../jamf/README.md) for the assignment, certificate profile and root-owned broker configuration. [Apple release notes](https://support.apple.com/en-us/149719) · [Claude Code managed settings](https://code.claude.com/docs/en/managed-settings)

1. Build, sign and notarize `zasp-endpoint.pkg` on the macOS release workstation using [the endpoint release script](../package-macos.sh). Assign the signed package and enrollment profile to the managed staging cohort.
2. After the broker configuration has `managed_mcp_enabled` with the dedicated issuer public key, run `'/Library/Application Support/Zasp/claude-code/manage-macos.sh' install` as root in the Jamf policy. The command places the one MCP file inside Claude Code's system-managed `managed-settings.d` directory and accepts a byte-identical repair. When Claude Code has a higher-precedence managed settings source, merge [the fragment](managed-mcp.fragment.json) into that authoritative document through its owner.
3. Restart Claude Code in the enrolled employee session. Check the effective managed source in `/status`, then invoke the harmless staging MCP tool from the existing connection. On the Mac run `/usr/local/libexec/zasp-endpoint status` and verify a signed event in **Tools & MCP → Endpoint usage**. Client coverage becomes degraded after more than 24 hours without a valid callback, independently of the broker's latest policy acknowledgment. Use both an existing stdio peer and a Streamable HTTP peer to qualify the direct paths. The adapter takes the exact selector and bounded structured alias from the hook. Transport stays unknown in hook evidence when the client supplies no transport metadata.
4. Exercise monitor, enforce and remove against the independent destination recorder. Review the actual device receipt and compare destination dispatch and readback for each operation. The overlay continues the normal Claude Code permission flow when the broker or signed policy is unavailable. An existing managed hook retains its configured failure behavior.
5. To remove a block, use **Tools & MCP → Endpoint usage → Remove block** and verify acknowledgment of the higher revision. To withdraw this hook assignment, run `'/Library/Application Support/Zasp/claude-code/manage-macos.sh' remove` as root before removing the package. If your authoritative settings store owns the hook, remove the same group of entries there. Reload Claude Code and verify both settings and staged readback again. Retire the device in **Sensors → Devices** only when removing its device assignment.

The workspace test uses the official Linux Claude Code executable with a mocked model endpoint, disposable system-managed settings, and an independent recorder on each direct stdio and HTTPS MCP connection. It checks one dispatch and effect in monitor mode, zero dispatches on a signed denial, restored dispatch and effect after acknowledgment of a higher revision, and a client error after a dispatch that produced no effect. The Linux test requires Bubblewrap and OpenSSL.

The macOS Jamf lane requires authorized signing material, an assigned Jamf test group, and the managed Macs for install, renewal, upgrade and rollback evidence. See [the release evidence procedure](../../../docs/operations/pilot-verification-evidence.md).

```sh
probe=$(mktemp -d)
npm install --prefix "$probe" --no-audit --no-fund @anthropic-ai/claude-code@2.1.337
ZASP_CLAUDE_NATIVE_PATH="$probe/node_modules/.bin/claude" \
  go -C services/endpoint-agent test -v -count=1 -run '^TestClaudeCodeNativeManagedMCP$' .
```
