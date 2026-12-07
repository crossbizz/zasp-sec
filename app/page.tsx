import { readDiscoveryWebFlags, readSalesURL } from "./auth/discovery-config";
import { ZaspProductionApp } from "./components/ZaspProductionApp";

export const dynamic = "force-dynamic";

export default function Home() {
  return <ZaspProductionApp discovery={readDiscoveryWebFlags()} salesURL={readSalesURL()} />;
}
