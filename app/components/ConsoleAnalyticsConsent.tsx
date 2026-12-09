"use client";

import { Cookie } from "lucide-react";
import { useCallback, useEffect, useId, useRef, useState, useSyncExternalStore } from "react";
import {
  getConsoleAnalyticsConsent, setConsoleAnalyticsConsent, subscribeToConsoleAnalyticsConsent,
} from "../analytics/browser";
import { Button } from "./ui";
import "./console-analytics-consent.css";

export function ConsoleAnalyticsConsent() {
  const consent = useSyncExternalStore(subscribeToConsoleAnalyticsConsent, getConsoleAnalyticsConsent, () => "unavailable");
  const [editing, setEditing] = useState(false);
  const [saveFailed, setSaveFailed] = useState(false);
  const id = useId();
  const settingsButton = useRef<HTMLButtonElement>(null);
  const panel = useRef<HTMLElement>(null);
  const visible = consent === "undecided" || editing;
  const close = useCallback(() => {
    setEditing(false);
    setSaveFailed(false);
    settingsButton.current?.focus();
  }, []);

  useEffect(() => {
    const currentPanel = panel.current;
    if (!editing || !currentPanel) return;
    currentPanel.focus();
    function closeOnEscape(event: KeyboardEvent) {
      if (event.key !== "Escape" || consent === "undecided") return;
      event.stopPropagation();
      close();
    }
    currentPanel.addEventListener("keydown", closeOnEscape);
    return () => currentPanel.removeEventListener("keydown", closeOnEscape);
  }, [close, consent, editing]);

  if (consent === "unavailable") return null;

  function choose(choice: "accepted" | "declined") {
    if (setConsoleAnalyticsConsent(choice)) {
      close();
    } else {
      setEditing(true);
      setSaveFailed(true);
    }
  }

  return <>
    <button ref={settingsButton} className="icon-button console-analytics-consent__trigger" type="button"
      aria-label="Cookie settings" title="Cookie settings" aria-expanded={visible} aria-controls={visible ? id : undefined}
      onClick={() => {
        if (consent === "undecided") panel.current?.focus();
        else if (editing) close();
        else setEditing(true);
      }}>
      <Cookie aria-hidden="true" />
    </button>
    {visible && <section id={id} ref={panel} tabIndex={-1} className="console-analytics-consent" aria-labelledby={id + "-title"}>
      <h2 id={id + "-title"}>Analytics cookies</h2>
      <p>PostHog measures feature use and estimates your country from your IP address. Analytics can also include error reports and sampled session recordings.</p>
      {saveFailed && <p role="status">Your browser couldn’t save your cookie choice.</p>}
      <div className="console-analytics-consent__actions">
        <Button type="button" aria-pressed={consent === "declined"} onClick={() => choose("declined")}>Decline analytics</Button>
        <Button type="button" aria-pressed={consent === "accepted"} onClick={() => choose("accepted")}>Accept analytics</Button>
      </div>
    </section>}
  </>;
}
