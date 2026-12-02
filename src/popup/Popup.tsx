import { useEffect, useState } from "react";
import { loadSettings, saveSettings, type Settings } from "../core/settings";

export function Popup() {
  const [settings, setSettings] = useState<Settings | null>(null);

  useEffect(() => {
    loadSettings().then(setSettings);
  }, []);

  const toggle = async () => {
    if (!settings) return;
    const next = { ...settings, monitoring: !settings.monitoring };
    setSettings(next);
    await saveSettings(next);
  };

  return (
    <div className="popup">
      <div className="brand">Apivanta</div>
      {settings && (
        <>
          <button className={settings.monitoring ? "btn danger" : "btn primary"} onClick={toggle}>
            {settings.monitoring ? "Monitoring: ON" : "Monitoring: OFF"}
          </button>
          <p className="hint">Open DevTools → Apivanta panel to inspect traffic.</p>
        </>
      )}
    </div>
  );
}