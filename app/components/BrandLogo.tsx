export function BrandLogo({ stacked = false }: { stacked?: boolean }) {
  /* eslint-disable-next-line @next/next/no-img-element */
  return <img
    className={stacked ? "brand-logo brand-logo--stacked" : "brand-logo"}
    src={stacked ? "/brand/zasp-logo.svg" : "/brand/zasp-horizontal.svg"}
    width={stacked ? 240 : 108}
    height={stacked ? 231 : 32}
    alt={stacked ? "ZASP - AI Agent Security" : ""}
  />;
}
