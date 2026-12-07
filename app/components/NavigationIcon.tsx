import { Cpu, LayoutDashboard, Bot, Boxes, Wrench, GitFork, KeyRound, Container, TriangleAlert, Route, FileCheck2, ScanSearch, FlaskConical, FileSliders, ShieldCheck, BadgeCheck, Search, ScrollText, PlugZap, RadioTower, UsersRound, Braces, Database, DatabaseBackup, Network, HeartPulse, Shield, CreditCard } from "lucide-react";

const icons = {
  "/": LayoutDashboard, "/discovery/assets": Bot, "/inventory/tools": Wrench, "/inventory/repositories": GitFork, "/inventory/applications": Boxes,
  "/identities": KeyRound, "/inventory/runtimes": Container, "/violations": TriangleAlert,
  "/risk/fix": Wrench,
  "/exposure/attack-paths": Route, "/compliance/evidence": FileCheck2,
  "/red-team/results": ScanSearch, "/test/attack-lab": FlaskConical,
  "/policies": FileSliders, "/protect/guardrails": Shield,
  "/protect/security-agents": ShieldCheck, "/protect/approvals": BadgeCheck,
  "/investigate/sessions": Search, "/administration/audit-log": ScrollText,
  "/connectors": PlugZap, "/integrations/sensors": RadioTower,
  "/administration/plan": CreditCard, "/sample": Boxes, "/administration/identity-access": UsersRound, "/administration/api-access": Braces,
  "/administration/data-retention": Database, "/administration/ai-controls": Cpu, "/administration/recovery": DatabaseBackup,
  "/administration/external-data-flows": Network, "/administration/system-health": HeartPulse,
};

export function NavigationIcon({ path }: { path: string }) {
  const Icon = icons[path as keyof typeof icons] ?? Shield;
  return <Icon className="navigation-icon" size={18} strokeWidth={1.8} aria-hidden="true" />;
}
