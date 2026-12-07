import { signInPath } from "../../../auth/browser-flow";
import type { Metadata } from "next";
import { AuthPage } from "../../../components/AuthPage";
import { readDiscoveryWebFlags } from "../../../auth/discovery-config";
import { disabledDiscoveryCallbackBootstrap, discoveryCallbackBootstrap } from "../../../auth/discovery-flow";
import { DiscoveryCallback } from "../../../auth/DiscoveryFlow";

export const dynamic = "force-dynamic";
export const metadata: Metadata = { title: "Completing sign-in · Zasp", robots: { index: false, follow: false }, referrer: "no-referrer" };

export default function DiscoveryCallbackPage() {
  const flags = readDiscoveryWebFlags();
  return <>
    <script dangerouslySetInnerHTML={{ __html: flags.signIn ? discoveryCallbackBootstrap : disabledDiscoveryCallbackBootstrap }} />
    {flags.signIn ? <DiscoveryCallback signupEnabled={flags.signup} /> : <AuthPage>
      <h1>Sign-in needs attention</h1>
      <p role="alert">Google sign-in is unavailable.</p>
      <a href={signInPath}>Use your organization’s sign-in</a>
    </AuthPage>}
  </>;
}
