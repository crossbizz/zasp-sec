import type { ReactNode } from "react";
import { BrandLogo } from "./BrandLogo";
import { ThemeControl } from "./ThemeControl";

export function AuthPage({ children }: { children: ReactNode }) {
  return <main className="page auth-page">
    <BrandLogo stacked />
    <div className="auth-appearance"><ThemeControl /></div>
    {children}
  </main>;
}
