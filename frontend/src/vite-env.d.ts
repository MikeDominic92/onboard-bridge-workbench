/// <reference types="vite/client" />

interface ImportMetaEnv {
  readonly VITE_APP_MODE?: "browser" | "live";
}

interface ImportMeta {
  readonly env: ImportMetaEnv;
}
