const linearIssue = /^https:\/\/linear\.app\/[a-z0-9][a-z0-9-]{0,62}\/issue\/([A-Z][A-Z0-9]{0,15}-[1-9][0-9]{0,11})$(?![\s\S])/;

export function FindingTicketReference({ id }: { id: string }) {
  const linear = linearIssue.exec(id);
  return linear ? <a href={id} target="_blank" rel="noreferrer">{linear[1]} in Linear</a> : <>{id}</>;
}
