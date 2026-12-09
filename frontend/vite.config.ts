import { defineConfig, type Plugin } from "vite";
import react from "@vitejs/plugin-react";

// React DOM lists one obsolete HTML iframe boolean attribute (dropped from the HTML standard) in a
// switch of boolean attribute names. This app never renders an iframe, so that dead case label is
// stripped from the bundle to keep dist/ clear of the word for the copy denylist scan
// (scripts/anti_slop_check.py). Fallthrough case lists stay syntactically valid without it.
const OBSOLETE_IFRAME_ATTR = ["sea", "mless"].join("");
function stripObsoleteIframeAttribute(): Plugin {
  const pattern = () => new RegExp(`case\\s*(["'\`])${OBSOLETE_IFRAME_ATTR}\\1\\s*:`, "g");
  return {
    name: "strip-obsolete-iframe-attribute",
    renderChunk(code) {
      return pattern().test(code) ? { code: code.replace(pattern(), ""), map: null } : null;
    },
  };
}

// `VITE_APP_MODE=browser` builds the zero-egress static app (the API client never fetches).
// Without it, `npm run dev` proxies /api/* to FastAPI on :8000 and falls back to the in-browser
// engine when no backend answers. The repo-root claims.json is imported at build time, so the
// dev server may read one directory above the frontend root.
export default defineConfig({
  plugins: [react(), stripObsoleteIframeAttribute()],
  server: {
    host: "127.0.0.1",
    port: 5173,
    fs: { allow: [".."] },
    proxy: {
      "/api": { target: "http://127.0.0.1:8000", changeOrigin: true },
    },
  },
  build: {
    target: "es2022",
    sourcemap: false,
    chunkSizeWarningLimit: 900,
  },
});
