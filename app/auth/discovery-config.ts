// These flags are read by server-rendered pages at request time. The API
// remains the admission authority for every Discovery operation.
export function readDiscoveryWebFlags() {
  const signIn = process.env.ZASP_DEPLOYMENT_MODE === "saas" && process.env.ZASP_DISCOVERY_SIGNIN_ENABLED === "true";
  return { signIn, signup: signIn && process.env.ZASP_PUBLIC_SIGNUP_ENABLED === "true" };
}

export function readSalesURL(): string | undefined {
  const configured = process.env.ZASP_SALES_CONTACT_URL;
  if (!configured) return;
  try {
    const url = new URL(configured);
    if (url.protocol === "https:" && !url.username && !url.password) return url.href;
  } catch {
    return undefined;
  }
}
