"use client";

import { useId, useLayoutEffect, useRef, useState, type ReactNode } from "react";

import { Tabs } from "./ui";

export type PageSection = Readonly<{ id: string; label: string; count?: number; content: ReactNode }>;

export function useDetailTabs(sections: readonly (PageSection | false | null | undefined)[], initial?: string) {
  const shown = sections.filter((section): section is PageSection => Boolean(section));
  const [requested, setRequested] = useState(initial);
  const active = shown.find(section => section.id === requested)?.id ?? shown[0]?.id ?? "";
  const [visited, setVisited] = useState(() => new Set([active]));
  const idPrefix = useId();
  const contentRef = useRef<HTMLDivElement>(null);
  useLayoutEffect(() => {
    const scrollArea = contentRef.current?.closest(".drawer__body");
    if (scrollArea) scrollArea.scrollTop = 0;
  }, [active]);

  function select(id: string) {
    setRequested(id);
    setVisited(previous => previous.has(id) ? previous : new Set([...previous, id]));
  }

  const navigation = shown.length > 1 && <Tabs active={active} onChange={select} tabs={shown} idPrefix={idPrefix} label="Detail sections" />;
  const panels = shown.length === 1 ? shown[0].content : <div className="detail-panels" ref={contentRef}>
    {shown.map(section => <div key={section.id} id={`${idPrefix}-panel-${section.id}`} role="tabpanel" aria-labelledby={`${idPrefix}-tab-${section.id}`}
      tabIndex={0} hidden={section.id !== active}>{(section.id === active || visited.has(section.id)) && section.content}</div>)}
  </div>;
  return { active, select, navigation, panels };
}

// A long page shown one section at a time. Every section stays mounted, so
// what a person typed in one is still there when they come back to it.
// stacked shows every section one after another, for a caller that embeds
// the page whole.
// active and onChange let the page choose the open section itself.
export function SectionTabs({ sections, initial, stacked = false, active: controlled, onChange }: { sections: readonly (PageSection | false | null | undefined)[]; initial?: string; stacked?: boolean; active?: string; onChange?: (id: string) => void }) {
  const shown = sections.filter((section): section is PageSection => Boolean(section));
  const idPrefix = useId();
  const [local, setLocal] = useState(initial ?? shown[0]?.id ?? "");
  const requested = controlled ?? local;
  const setRequested = (id: string) => { setLocal(id); onChange?.(id); };
  if (shown.length === 0) return null;
  if (stacked) return <>{shown.map((section) => <div key={section.id}>{section.content}</div>)}</>;
  if (shown.length === 1) return <>{shown[0].content}</>;
  const active = shown.some((section) => section.id === requested) ? requested : shown[0].id;
  return <>
    <div className="page-tabs"><Tabs active={active} onChange={setRequested} tabs={shown} idPrefix={idPrefix} /></div>
    {shown.map((section) => <div key={section.id} id={`${idPrefix}-panel-${section.id}`} role="tabpanel" aria-labelledby={`${idPrefix}-tab-${section.id}`} hidden={section.id !== active}>{section.content}</div>)}
  </>;
}
