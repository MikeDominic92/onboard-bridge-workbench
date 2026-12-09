// URL <-> UI state sync: ?profile=, ?theme=light|dark, ?mode=day|night, ?view=, and #view hash routes.

import { PROFILE_IDS, VIEW_IDS, type ProfileId, type Theme, type ViewId } from "./types";

export interface UrlState {
  profile: ProfileId;
  theme: Theme;
  view: ViewId;
}

export const DEFAULT_PROFILE: ProfileId = "ethena-compliance-saas";

const isProfile = (v: string | null): v is ProfileId => v !== null && (PROFILE_IDS as readonly string[]).includes(v);
const isView = (v: string | null): v is ViewId => v !== null && (VIEW_IDS as readonly string[]).includes(v);

function themeFrom(params: URLSearchParams): Theme {
  const theme = params.get("theme");
  if (theme === "light" || theme === "dark") return theme;
  const mode = params.get("mode");
  if (mode === "day") return "light";
  if (mode === "night") return "dark";
  return window.matchMedia?.("(prefers-color-scheme: dark)").matches ? "dark" : "light";
}

export function readUrlState(): UrlState {
  const params = new URLSearchParams(window.location.search);
  const hash = window.location.hash.replace(/^#\/?/, "");
  const profile = params.get("profile");
  const view = isView(hash) ? hash : params.get("view");
  return {
    profile: isProfile(profile) ? profile : DEFAULT_PROFILE,
    theme: themeFrom(params),
    view: isView(view) ? view : "queue",
  };
}

export function writeUrlState(state: UrlState): void {
  const params = new URLSearchParams(window.location.search);
  params.set("profile", state.profile);
  params.set("theme", state.theme);
  params.set("mode", state.theme === "dark" ? "night" : "day");
  params.set("view", state.view);
  const next = `${window.location.pathname}?${params.toString()}#${state.view}`;
  if (next !== `${window.location.pathname}${window.location.search}${window.location.hash}`) {
    window.history.replaceState(null, "", next);
  }
}

export function applyTheme(theme: Theme): void {
  const root = document.documentElement;
  root.dataset.theme = theme;
  root.dataset.mode = theme === "dark" ? "night" : "day";
}
