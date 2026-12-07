import { signInPath } from "../auth/browser-flow";
import { notFound } from "next/navigation";
import { readDiscoveryWebFlags } from "../auth/discovery-config";
import { DiscoveryStart } from "../auth/DiscoveryFlow";
import { AuthPage } from "../components/AuthPage";

export const dynamic = "force-dynamic";

export default function SignUpPage() {
  if (!readDiscoveryWebFlags().signup) notFound();
  return <AuthPage>
    <h1>Create free account</h1>
    <p>Sign in with Google to create a Personal or Team organization.</p>
    <DiscoveryStart mode="signup" />
    <p>Already have an account? <a href={signInPath}>Sign in</a></p>
  </AuthPage>;
}
