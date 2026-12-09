// Design tokens load first so every later layer (Tailwind, app styles) resolves semantic variables.
import "./styles/tokens.css";
import "@fontsource/inter/400.css";
import "@fontsource/inter/500.css";
import "@fontsource/inter/600.css";
import "@fontsource/inter/700.css";
import "@fontsource/jetbrains-mono/400.css";
import "@fontsource/jetbrains-mono/500.css";
import "./styles/app.css";

import { StrictMode } from "react";
import { createRoot } from "react-dom/client";
import { App } from "./App";
import { applyTheme, readUrlState } from "./lib/urlState";

// Apply the theme before first paint so QA captures never flash the wrong mode.
applyTheme(readUrlState().theme);

const container = document.getElementById("root");
if (container) {
  createRoot(container).render(
    <StrictMode>
      <App />
    </StrictMode>,
  );
}
