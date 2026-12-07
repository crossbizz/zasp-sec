import { DeploymentSignInLink } from "../components/DeploymentSignInLink";
import { AuthPage } from "../components/AuthPage";
import { buildIdentityStartURL, safeReturnPath, signUpPath } from "../auth/browser-flow";
import { readDiscoveryWebFlags } from "../auth/discovery-config";
import { DiscoveryStart } from "../auth/DiscoveryFlow";

export const dynamic = "force-dynamic";

export default async function SignInPage({ searchParams }: { searchParams: Promise<{ return_to?: string | string[] }> }) {
  const query = await searchParams;
  const returnTo = safeReturnPath(typeof query.return_to === "string" ? query.return_to : undefined);
  const flags = readDiscoveryWebFlags();
  return <AuthPage>
    <h1>Sign in to Zasp</h1>
    {flags.signIn ? <DiscoveryStart mode="signin" /> : <p>Continue through the configured identity provider.</p>}
    {flags.signup && <a className="button button--secondary" href={signUpPath}>Create free account</a>}
    <a href={buildIdentityStartURL(returnTo)}>Continue to sign in</a>
    <p><DeploymentSignInLink /></p>
  </AuthPage>;
}
