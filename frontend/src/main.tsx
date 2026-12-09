// Design tokens load first so every later layer resolves the semantic variables.
import "./styles/tokens.css";
// Self-hosted fonts (zero CDN): Space Grotesk for lowercase bezel labels, Hanken Grotesk for
// diagnostic prose, JetBrains Mono for payloads, hashes, and tabular readouts.
import "@fontsource-variable/space-grotesk/wght.css";
import "@fontsource-variable/hanken-grotesk/wght.css";
import "@fontsource-variable/jetbrains-mono/wght.css";
import "./styles/app.css";

import { StrictMode } from "react";
import { createRoot } from "react-dom/client";
import { App } from "./App";
import { applyTheme, readUrlState } from "./lib/urlState";
import { loadState } from "./lib/storage";

// Apply the theme before first paint: URL wins, then the persisted preference, then light.
const url = readUrlState();
applyTheme(url.themeExplicit ? url.theme : (loadState()?.theme ?? "light"));

const container = document.getElementById("root");
if (container) {
  createRoot(container).render(
    <StrictMode>
      <App />
    </StrictMode>,
  );
}
