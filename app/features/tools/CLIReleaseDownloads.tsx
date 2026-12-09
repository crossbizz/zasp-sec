import { CopyableCode } from "../../components/CopyableCode";
import pin from "./cli-release-pin.json";

export type CLIRelease = {
  version: string;
  commit: string;
  manifest_sha256: string;
  assets: Array<{ name: string; bytes: number; sha256: string }>;
};

const platforms = new Map([
  ["zaspctl-linux-amd64", "Linux x64"],
  ["zaspctl-darwin-arm64", "macOS Apple silicon"],
  ["zaspctl-darwin-amd64", "macOS Intel"],
  ["zaspctl-windows-amd64.exe", "Windows x64"],
]);
const sha256 = /^[a-f0-9]{64}$/;

function SourceBuild() {
  return <>
    <p>With Go 1.26 or later, run this from the root of a Zasp source checkout. Add the Go bin directory to your PATH if your terminal can’t find zaspctl.</p>
    <CopyableCode label="Install from source" code="go install -C cmd/zaspctl ." copyLabel="Copy source install command" />
  </>;
}

export function CLIReleaseDownloads({ release = pin }: { release?: CLIRelease }) {
  const valid = /^v(?:0|[1-9]\d{0,7})\.(?:0|[1-9]\d{0,7})\.(?:0|[1-9]\d{0,7})$/.test(release.version)
    && /^(?:[a-f0-9]{40}|[a-f0-9]{64})$/.test(release.commit) && sha256.test(release.manifest_sha256)
    && release.assets.length > 0 && release.assets.length <= platforms.size
    && new Set(release.assets.map((a) => a.name)).size === release.assets.length
    && release.assets.every((a) => platforms.has(a.name) && sha256.test(a.sha256) && Number.isSafeInteger(a.bytes) && a.bytes > 0);
  if (!valid) return <SourceBuild />;
  const root = `/downloads/zaspctl/${release.version}/`;
  return (
    <section className="cli-release-downloads" aria-label="Signed CLI downloads">
      <h3>Download zaspctl {release.version}</h3>
      <ul className="cli-release-downloads__assets">
        {release.assets.map((asset) => (
          <li key={asset.name}>
            <a href={root + asset.name} download={asset.name}>{platforms.get(asset.name)}</a>
            {" · "}{(asset.bytes / (1024 * 1024)).toFixed(1)} MiB
          </li>
        ))}
      </ul>
      <details className="local-scan-help__optional">
        <summary>Verify your download</summary>
        <div className="local-scan-help__content">
          <p>Download the <a href={root + "manifest.json"} download>manifest</a> and <a href={root + "manifest.ed25519"} download>signature</a>. Get the release public key from your administrator through a trusted channel. Use OpenSSL 3 to verify the signature.</p>
          <CopyableCode label="Verify the manifest signature" code="openssl pkeyutl -verify -pubin -inkey release-public.pem -rawin -in manifest.json -sigfile manifest.ed25519" copyLabel="Copy signature command" />
          <p>Match your filename and its SHA-256 in the verified manifest. Replace <code>FILE</code> with your download name.</p>
          <CopyableCode label="Linux checksum" code="sha256sum FILE" copyLabel="Copy Linux checksum command" />
          <CopyableCode label="macOS checksum" code="shasum -a 256 FILE" copyLabel="Copy macOS checksum command" />
          <CopyableCode label="Windows checksum" code="Get-FileHash FILE -Algorithm SHA256" copyLabel="Copy Windows checksum command" />
          <dl className="cli-release-downloads__digests">{release.assets.map((asset) => <div key={asset.name}><dt>{platforms.get(asset.name)}</dt><dd><code>{asset.sha256}</code></dd></div>)}</dl>
          <p>Manifest SHA-256 <code>{release.manifest_sha256}</code>. Source commit <code>{release.commit}</code>.</p>
        </div>
      </details>
      <details className="local-scan-help__optional">
        <summary>Set up the verified download</summary>
        <div className="local-scan-help__content">
          <p>After verification, name the file <code>zaspctl</code> on macOS or Linux and <code>zaspctl.exe</code> on Windows. Put it in a directory on your PATH.</p>
          <p>On macOS or Linux, run this in the directory containing the verified CLI.</p>
          <CopyableCode label="Make the CLI executable" code="chmod +x zaspctl" copyLabel="Copy permissions command" />
        </div>
      </details>
      <details className="local-scan-help__optional">
        <summary>Build from source instead</summary>
        <div className="local-scan-help__content"><SourceBuild /></div>
      </details>
    </section>
  );
}
