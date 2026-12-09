import { Button, Card } from "../../components/ui";

export function GuardrailSuggestionsPanel({ onOpenPolicies }: { onOpenPolicies(): void }) {
  return <Card title="Review policy suggestions">
    <p>In Policies, open Agent purpose and choose an agent. Compare the tools it actually uses with the tools it’s intended to use. Review a suggestion before turning it into a draft rule.</p>
    <Button variant="primary" onClick={onOpenPolicies}>Open runtime policies</Button>
  </Card>;
}
