import { useId, useLayoutEffect, useRef } from "react";
import { usePreferences } from "@/components/providers/PreferencesProvider";
import { Action, Icon, Ledger, Paper, type Specimen } from "./shared";
import "./settings.css";

function Choice<T extends string>({ label, value, choices, change, hint }: {
  hint?: string;
  label: string;
  value: T;
  choices: readonly (readonly [T, string])[];
  change: (next: T) => void;
}) {
  const id = useId();
  return (
    <div className="fd-copy">
      <label htmlFor={id} className="studio-type-control">{label}</label>
      <select id={id} aria-describedby={hint ? id + "-hint" : undefined} value={value} onChange={(event) => {
        const next = choices.find(([key]) => key === event.target.value);
        if (next) change(next[0]);
      }}>
        {choices.map(([key, name]) => <option key={key} value={key}>{name}</option>)}
      </select>
      {hint && <span id={id + "-hint"} className="fd-muted studio-type-label">{hint}</span>}
    </div>
  );
}

function Controls() {
  const prefs = usePreferences();
  return (
    <div className="fd-choices">
      <Choice label="Scheme" value={prefs.scheme} choices={[["light", "Light"], ["dark", "Dark"]]} change={prefs.setScheme} />
      <Choice label="Contrast" value={prefs.contrast} choices={[["standard", "Standard"], ["more", "High"]]} change={prefs.setContrast} />
      <Choice label="CVD+" value={prefs.cvd} choices={[["off", "Off"], ["plus", "On"]]} change={prefs.setCvd}
        hint="Larger symbols and distinct gain and loss colors." />
      <Choice label="Locale" value={prefs.locale} choices={[["en-US", "en-US"], ["de-CH", "de-CH"], ["pseudo", "Pseudo"]]} change={prefs.setLocale}
        hint="US 1,234.50 · Swiss 1’234.50" />
      <Choice label="Density" value={prefs.density} choices={[["calm", "Calm"], ["standard", "Standard"], ["dense", "Dense"]]} change={prefs.setDensity} />
    </div>
  );
}

export function Preferences({ option, sample }: Specimen) {
  const id = useId();
  const sheet = useRef<HTMLDialogElement>(null);
  const { scheme, contrast, cvd, density, locale } = usePreferences();
  const trigger = useId();
  function openSheet() {
    sheet.current?.showModal();
    sheet.current?.querySelector("select")?.focus();
  }
  useLayoutEffect(() => {
    if (option === "C") openSheet();
  }, [option]);
  const preview = (
    <div className="fd-stack">
      <Ledger sample={sample} />
      <p className="fd-muted studio-type-label" role="status">
        {scheme === "light" ? "Light" : "Dark"} · {contrast === "more" ? "High" : "Standard"} contrast ·
        CVD+ {cvd === "plus" ? "on" : "off"} · {locale} · {density} rows
      </p>
    </div>
  );
  const toggle = option === "B" ? { popoverTarget: id } : { onClick: openSheet };
  return (
    <Paper context="Display">
      <div className="fd-frame fd-stack fd-settings" data-option={option}>
        <div className="fd-split">
          <h1 className="studio-type-page">Portfolio display</h1>
          {option !== "A" && <Action id={trigger} kind="secondary" aria-haspopup="dialog" {...toggle}><Icon name="settings" />Preferences</Action>}
        </div>
        {option === "A" && <Controls />}
        {option === "B" && (
          <div className="studio-e2 fd-overlay fd-popover" id={id} popover="auto" role="dialog" aria-label="Preferences">
            <div className="fd-stack">
              <div className="fd-split">
                <h2 className="studio-type-section">Preferences</h2>
                <Action kind="quiet" popoverTarget={id} popoverTargetAction="hide">Close <Icon name="close" /></Action>
              </div>
              <Controls />
            </div>
          </div>
        )}
        {option === "C" && (
          <dialog ref={sheet} className="fd-overlay studio-e2 fd-sheet" aria-label="Preferences"
            onClose={() => document.getElementById(trigger)?.focus()}>
            <div className="fd-stack">
              <div className="fd-split">
                <h2 className="studio-type-section">Preferences</h2>
                <Action kind="quiet" onClick={() => sheet.current?.close()}>Close <Icon name="close" /></Action>
              </div>
              <Controls />
              <div className="fd-copy">
                <h3 className="studio-type-title">Row preview</h3>
                {preview}
              </div>
            </div>
          </dialog>
        )}
        {preview}
      </div>
    </Paper>
  );
}
