// URL <-> UI sync: ?profile=<preset>, ?theme=light|dark (or legacy ?mode=day|night), #<bench mode>.

import { PROFILE_IDS, type ProfileId, type Theme } from "./types";

export interface UrlState {
  profile: ProfileId;
  profileExplicit: boolean;
  theme: Theme;
  themeExplicit: boolean;
  mode: string | null;
}

export const DEFAULT_PROFILE: ProfileId = "ethena-compliance-saas";

const isProfile = (v: string | null): v is ProfileId => v !== null && (PROFILE_IDS as readonly string[]).includes(v);

export function readUrlState(): UrlState {
  const params = new URLSearchParams(window.location.search);
  const profile = params.get("profile");
  const t = params.get("theme");
  const legacy = params.get("mode");
  const theme: Theme | null = t === "light" || t === "dark" ? t : legacy === "day" ? "light" : legacy === "night" ? "dark" : null;
  const hash = window.location.hash.replace(/^#\/?/, "");
  return {
    profile: isProfile(profile) ? profile : DEFAULT_PROFILE,
    profileExplicit: isProfile(profile),
    theme: theme ?? "light",
    themeExplicit: theme !== null,
    mode: hash || null,
  };
}

export function writeUrlState(state: { profile: ProfileId; theme: Theme; mode: string }): void {
  const params = new URLSearchParams(window.location.search);
  params.set("profile", state.profile);
  params.set("theme", state.theme);
  params.delete("mode");
  params.delete("view");
  const next = `${window.location.pathname}?${params.toString()}#${state.mode}`;
  if (next !== `${window.location.pathname}${window.location.search}${window.location.hash}`) {
    window.history.replaceState(null, "", next);
  }
}

export function applyTheme(theme: Theme): void {
  const root = document.documentElement;
  root.dataset["theme"] = theme;
  root.dataset["mode"] = theme === "dark" ? "night" : "day";
}
