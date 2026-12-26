/// <reference types="vite/client" />

interface ImportMetaEnv {
  readonly VITE_APP_BASE?: string;
  readonly VITE_API_BASE_URL?: string;
  readonly VITE_SUPPORTING_API_URL?: string;
  readonly VITE_SUPABASE_URL?: string;
  readonly VITE_SUPABASE_PUBLISHABLE_KEY?: string;
  readonly VITE_SUPABASE_ANON_KEY?: string;
  /** Optional Google account picker hint; not an authorization restriction. */
  readonly VITE_GOOGLE_LOGIN_HINT?: string;
  /** Optional explicit HTTPS server URL for OAuth callbacks (never localhost). */
  readonly VITE_AUTH_REDIRECT_URL?: string;
}

interface ImportMeta {
  readonly env: ImportMetaEnv;
}
