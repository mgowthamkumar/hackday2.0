import React, { createContext, useCallback, useContext, useEffect, useMemo, useState } from 'react';
import {
  ApiClientError,
  getIntegrationConfig,
} from '../integrations/apiClient';
import {
  AUTH_CHANGED_EVENT,
  clearLocalAuthSession,
  consumeOAuthReturnRoute,
  getActiveAccessToken,
  getSupabaseUser,
  hasGoogleOAuthCallback,
  completeGoogleOAuthCallback,
  isSessionExpired,
  logoutSession,
  readAuthSessionMeta,
  refreshSupabaseSession,
  requestEmailOtp,
  startGoogleOAuth,
  setManualSessionToken,
  verifyCoreSession,
  verifyEmailOtp,
} from '../integrations/authIntegration';

export interface AuthenticatedSessionUser {
  id: string;
  email: string | null;
  phone: string | null;
}

interface SafeConfigState {
  coreApiUrl: string;
  supabaseUrl: string;
  supabaseAnonKey: string;
  supabaseConfigured: boolean;
  backendConfigured: boolean;
  configError: string | null;
}

function readSafeConfig(): SafeConfigState {
  try {
    const cfg = getIntegrationConfig();
    return {
      coreApiUrl: cfg.coreApiUrl,
      supabaseUrl: cfg.supabaseUrl,
      supabaseAnonKey: cfg.supabaseAnonKey,
      supabaseConfigured: Boolean(cfg.supabaseUrl && cfg.supabaseAnonKey),
      backendConfigured: Boolean(cfg.coreApiUrl),
      configError: null,
    };
  } catch (err) {
    return {
      coreApiUrl: '',
      supabaseUrl: '',
      supabaseAnonKey: '',
      supabaseConfigured: false,
      backendConfigured: false,
      configError:
        err instanceof ApiClientError
          ? err.message
          : 'Invalid authentication client configuration.',
    };
  }
}

export interface AuthContextValue {
  user: AuthenticatedSessionUser | null;
  accessToken: string | null;
  isAuthenticated: boolean;
  isRestoring: boolean;
  isOAuthCallbackPending: boolean;
  supabaseConfigured: boolean;
  backendConfigured: boolean;
  configError: string | null;
  oauthError: string | null;
  clearOAuthError: () => void;
  sendOtp: (email: string) => Promise<{ otp_requested: true; email: string }>;
  verifyOtp: (email: string, otp: string) => Promise<void>;
  signInWithGoogle: (redirectTo: string) => Promise<void>;
  completeGoogleSignIn: () => Promise<void>;
  connectWithToken: (token: string) => Promise<void>;
  signOut: () => Promise<void>;
  handleAuthExpired: () => void;
  refreshAuthState: () => void;
}

const AuthContext = createContext<AuthContextValue | null>(null);

export const AuthProvider: React.FC<{ children: React.ReactNode }> = ({ children }) => {
  const safeConfig = useMemo(() => readSafeConfig(), []);

  const [accessToken, setAccessToken] = useState<string | null>(() => getActiveAccessToken());
  const [user, setUser] = useState<AuthenticatedSessionUser | null>(
    () => readAuthSessionMeta()?.user ?? null
  );
  const [oauthError, setOAuthError] = useState<string | null>(null);
  // Capture incoming Google OAuth hash/query parameters synchronously BEFORE child <HashRouter> mounts.
  const [isOAuthCallbackPending, setIsOAuthCallbackPending] = useState<boolean>(() =>
    hasGoogleOAuthCallback()
  );
  const [isRestoring, setIsRestoring] = useState<boolean>(() => {
    const tok = getActiveAccessToken();
    const meta = readAuthSessionMeta();
    return Boolean(tok || meta?.refresh_token || hasGoogleOAuthCallback());
  });

  const syncFromStorage = useCallback(() => {
    const tok = getActiveAccessToken();
    const meta = readAuthSessionMeta();
    setAccessToken(tok);
    setUser(tok ? (meta?.user ?? null) : null);
  }, []);

  useEffect(() => {
    const onAuthChanged = () => syncFromStorage();
    window.addEventListener(AUTH_CHANGED_EVENT, onAuthChanged);
    return () => window.removeEventListener(AUTH_CHANGED_EVENT, onAuthChanged);
  }, [syncFromStorage]);

  useEffect(() => {
    let cancelled = false;

    const restoreSession = async () => {
      // Exchange Google OAuth callback codes globally so clean server redirect URLs
      // (without `#/login` fragments) work regardless of which route mounts first.
      if (hasGoogleOAuthCallback()) {
        try {
          const session = await completeGoogleOAuthCallback();
          if (!cancelled) {
            const returnRoute = consumeOAuthReturnRoute();
            if (typeof window !== 'undefined') {
              // Set destination hash BEFORE HashRouter mounts (replaceState avoids Back-button bounce).
              window.history.replaceState(null, '', `${window.location.pathname}#${returnRoute}`);
            }
            setOAuthError(null);
            setAccessToken(session.access_token);
            setUser({
              id: session.user.id,
              email: typeof session.user.email === 'string' ? session.user.email : null,
              phone: typeof session.user.phone === 'string' ? session.user.phone : null,
            });
            // If Supabase public keys aren't bundled, verify asynchronously in the background
            // WITHOUT blocking dashboard navigation. Only genuine 401 clears the session.
            if (!safeConfig.supabaseConfigured && safeConfig.backendConfigured) {
              void verifyCoreSession({ authToken: session.access_token })
                .then((verified) => {
                  if (cancelled) return;
                  if (!verified.authenticated) {
                    clearLocalAuthSession();
                    setAccessToken(null);
                    setUser(null);
                    return;
                  }
                  setUser((prev) => ({
                    id: verified.user_id,
                    email: prev?.email ?? null,
                    phone: verified.phone_number ?? prev?.phone ?? null,
                  }));
                })
                .catch((err) => {
                  if (cancelled) return;
                  if (err instanceof ApiClientError && err.code === 'auth_expired') {
                    clearLocalAuthSession();
                    setAccessToken(null);
                    setUser(null);
                  }
                  // Keep session intact on temporary cold-start timeouts / 502 / 503 / network errors.
                });
            }
          }
          return;
        } catch (err) {
          if (!cancelled) {
            setOAuthError(err instanceof Error ? err.message : 'Google sign-in could not be completed.');
            if (typeof window !== 'undefined') {
              window.history.replaceState(null, '', `${window.location.pathname}#/login`);
            }
          }
          return;
        } finally {
          if (!cancelled) {
            setIsOAuthCallbackPending(false);
            setIsRestoring(false);
          }
        }
      }

      const storedToken = getActiveAccessToken();
      const meta = readAuthSessionMeta();

      if (!storedToken && !meta?.refresh_token) {
        if (!cancelled) setIsRestoring(false);
        return;
      }

      const isOffline = typeof navigator !== 'undefined' && navigator.onLine === false;

      try {
        let activeToken = storedToken;
        let resolvedUser: AuthenticatedSessionUser | null = meta?.user ?? null;

        // Refresh expired or missing access token if a Supabase refresh token exists in sessionStorage
        if (
          safeConfig.supabaseConfigured &&
          !isOffline &&
          meta?.refresh_token &&
          (!activeToken || isSessionExpired(meta.expires_at))
        ) {
          const refreshed = await refreshSupabaseSession(meta.refresh_token);
          activeToken = refreshed.access_token;
          resolvedUser = refreshed.user?.id
              ? {
                  id: refreshed.user.id,
                  email: typeof refreshed.user.email === 'string' ? refreshed.user.email : null,
                  phone: typeof refreshed.user.phone === 'string' ? refreshed.user.phone : null,
              }
            : resolvedUser;
        }

        if (!activeToken) {
          clearLocalAuthSession();
          if (!cancelled) {
            setAccessToken(null);
            setUser(null);
            setIsRestoring(false);
          }
          return;
        }

        // Validate against Supabase Auth or Core FastAPI when online and configured
        if (safeConfig.supabaseConfigured && !isOffline) {
          try {
            const supaUser = await getSupabaseUser({ accessToken: activeToken });
            resolvedUser = {
              id: supaUser.id,
              email: typeof supaUser.email === 'string' ? supaUser.email : null,
              phone: typeof supaUser.phone === 'string' ? supaUser.phone : null,
            };
          } catch (err) {
            if (err instanceof ApiClientError && err.code === 'auth_expired') {
              clearLocalAuthSession();
              if (!cancelled) {
                setAccessToken(null);
                setUser(null);
                setIsRestoring(false);
              }
              return;
            }
            // Network/temporary failure: preserve existing unexpired token until next online call
          }
        } else if (safeConfig.backendConfigured && !isOffline) {
          if (meta?.expires_at && isSessionExpired(meta.expires_at, 0)) {
            clearLocalAuthSession();
            if (!cancelled) {
              setAccessToken(null);
              setUser(null);
              setIsRestoring(false);
            }
            return;
          }
          // Do NOT block dashboard/page navigation waiting for a cold-starting Render backend.
          // Preserve the unexpired session immediately and verify asynchronously in the background.
          if (!cancelled) {
            setAccessToken(activeToken);
            setUser(resolvedUser);
            setIsRestoring(false);
          }
          void verifyCoreSession({ authToken: activeToken })
            .then((verified) => {
              if (cancelled) return;
              if (!verified.authenticated) {
                clearLocalAuthSession();
                setAccessToken(null);
                setUser(null);
                return;
              }
              setUser((prev) => ({
                id: verified.user_id,
                email: prev?.email ?? null,
                phone: verified.phone_number ?? prev?.phone ?? null,
              }));
            })
            .catch((err) => {
              if (cancelled) return;
              if (err instanceof ApiClientError && err.code === 'auth_expired') {
                clearLocalAuthSession();
                setAccessToken(null);
                setUser(null);
              }
              // Temporary backend unavailability/timeout MUST NOT log the user out.
            });
          return;
        } else if (meta?.expires_at && isSessionExpired(meta.expires_at, 0)) {
          clearLocalAuthSession();
          if (!cancelled) {
            setAccessToken(null);
            setUser(null);
            setIsRestoring(false);
          }
          return;
        }

        if (!cancelled) {
          setAccessToken(activeToken);
          setUser(resolvedUser);
        }
      } catch (err) {
        if (
          err instanceof ApiClientError &&
          (err.code === 'auth_expired' || err.code === 'auth_required' || err.code === 'invalid_input')
        ) {
          clearLocalAuthSession();
          if (!cancelled) {
            setAccessToken(null);
            setUser(null);
          }
        }
      } finally {
        if (!cancelled) {
          setIsRestoring(false);
        }
      }
    };

    restoreSession();
    return () => {
      cancelled = true;
    };
  }, [safeConfig.backendConfigured, safeConfig.supabaseConfigured]);

  const sendOtp = useCallback(async (email: string) => {
    return requestEmailOtp(email, { createUser: true });
  }, []);

  const verifyOtp = useCallback(async (email: string, otp: string) => {
    const session = await verifyEmailOtp(email, otp);
    setAccessToken(session.access_token);
    setUser(
      session.user?.id
        ? {
            id: session.user.id,
            email: typeof session.user.email === 'string' ? session.user.email : email,
            phone: typeof session.user.phone === 'string' ? session.user.phone : null,
          }
        : { id: 'authenticated', email, phone: null }
    );
  }, []);

  const signInWithGoogle = useCallback(async (redirectTo: string) => {
    await startGoogleOAuth(redirectTo);
  }, []);

  const completeGoogleSignIn = useCallback(async () => {
    const session = await completeGoogleOAuthCallback();
    setAccessToken(session.access_token);
    setUser({
      id: session.user.id,
      email: typeof session.user.email === 'string' ? session.user.email : null,
      phone: typeof session.user.phone === 'string' ? session.user.phone : null,
    });
  }, []);

  const connectWithToken = useCallback(async (rawToken: string) => {
    const clean = rawToken.trim();
    if (!clean) {
      throw new ApiClientError({
        code: 'invalid_input',
        message: 'A valid session Bearer token is required.',
      });
    }

    const cfg = readSafeConfig();
    if (cfg.coreApiUrl) {
      const verified = await verifyCoreSession({ authToken: clean });
      if (!verified.authenticated) {
        clearLocalAuthSession();
        throw new ApiClientError({
          code: 'auth_expired',
          status: 401,
          message: 'Session token could not be verified.',
        });
      }
      setManualSessionToken(clean);
      setAccessToken(clean);
      setUser({
        id: verified.user_id,
        email: null,
        phone: verified.phone_number ?? null,
      });
      return;
    }

    setManualSessionToken(clean);
    setAccessToken(clean);
    setUser(null);
  }, []);

  const signOut = useCallback(async () => {
    try {
      if (getActiveAccessToken() && readSafeConfig().coreApiUrl) {
        await logoutSession('local');
      } else {
        clearLocalAuthSession();
      }
    } catch {
      clearLocalAuthSession();
    }
    setAccessToken(null);
    setUser(null);
  }, []);

  const clearOAuthError = useCallback(() => {
    setOAuthError(null);
  }, []);

  const handleAuthExpired = useCallback(() => {
    clearLocalAuthSession();
    setAccessToken(null);
    setUser(null);
  }, []);

  const value = useMemo<AuthContextValue>(
    () => ({
      user,
      accessToken,
      isAuthenticated: Boolean(accessToken),
      isRestoring,
      isOAuthCallbackPending,
      supabaseConfigured: safeConfig.supabaseConfigured,
      backendConfigured: safeConfig.backendConfigured,
      configError: safeConfig.configError,
      oauthError,
      clearOAuthError,
      sendOtp,
      verifyOtp,
      signInWithGoogle,
      completeGoogleSignIn,
      connectWithToken,
      signOut,
      handleAuthExpired,
      refreshAuthState: syncFromStorage,
    }),
    [
      user,
      accessToken,
      isRestoring,
      isOAuthCallbackPending,
      safeConfig.supabaseConfigured,
      safeConfig.backendConfigured,
      safeConfig.configError,
      oauthError,
      clearOAuthError,
      sendOtp,
      verifyOtp,
      signInWithGoogle,
      completeGoogleSignIn,
      connectWithToken,
      signOut,
      handleAuthExpired,
      syncFromStorage,
    ]
  );

  return <AuthContext.Provider value={value}>{children}</AuthContext.Provider>;
};

export function useAuth(): AuthContextValue {
  const ctx = useContext(AuthContext);
  if (!ctx) {
    throw new Error('useAuth must be used inside <AuthProvider>.');
  }
  return ctx;
}
