import { ArrowLeft, ArrowRight, Check, Copy, KeyRound, Settings2, X } from 'lucide-react';
import { useEffect, useRef, useState, type FormEvent } from 'react';
import { COPY, type Locale } from './i18n.ts';
import type { AuthUser, PlatformAnnouncement } from './havenLogic.ts';
import { HavenEmblem } from './Navbar.tsx';

export interface PublicConfig {
  discordConfigured: boolean;
  ownerKeyConfigured?: boolean;
  discordRedirectUri: string;
  appUrl: string;
  announcement?: PlatformAnnouncement;
}

interface PendingDiscordOAuth {
  state: string;
  codeVerifier: string;
  clientId: string;
  redirectUri: string;
}

interface DiscordLoginViewProps {
  locale: Locale;
  config: PublicConfig;
  onBack: () => void;
  onAuthenticated: (token: string, user: AuthUser) => void;
}

function DiscordGlyph({ className = 'h-5 w-5' }: { className?: string }) {
  return (
    <svg viewBox="0 0 24 24" fill="currentColor" aria-hidden="true" className={className}>
      <path d="M20.317 4.37a19.791 19.791 0 0 0-4.885-1.515.074.074 0 0 0-.079.037c-.21.375-.444.864-.608 1.25a18.27 18.27 0 0 0-5.487 0 12.64 12.64 0 0 0-.617-1.25.077.077 0 0 0-.079-.037A19.736 19.736 0 0 0 3.677 4.37a.07.07 0 0 0-.032.027C.533 9.046-.32 13.58.099 18.057a.082.082 0 0 0 .031.057 19.9 19.9 0 0 0 5.993 3.03.078.078 0 0 0 .084-.028c.462-.63.874-1.295 1.226-1.994.021-.041.001-.09-.041-.106a13.107 13.107 0 0 1-1.872-.892.077.077 0 0 1-.008-.128 10.2 10.2 0 0 0 .372-.292.074.074 0 0 1 .077-.01c3.928 1.793 8.18 1.793 12.062 0a.074.074 0 0 1 .078.01c.12.098.246.198.373.292a.077.077 0 0 1-.006.127 12.299 12.299 0 0 1-1.873.892.077.077 0 0 0-.041.107c.36.698.772 1.362 1.225 1.993a.076.076 0 0 0 .084.028 19.839 19.839 0 0 0 6.002-3.03.077.077 0 0 0 .032-.054c.5-5.177-.838-9.674-3.549-13.66a.061.061 0 0 0-.031-.028zM8.02 15.33c-1.183 0-2.157-1.085-2.157-2.419 0-1.333.956-2.419 2.157-2.419 1.21 0 2.176 1.096 2.157 2.42 0 1.333-.956 2.418-2.157 2.418zm7.975 0c-1.183 0-2.157-1.085-2.157-2.419 0-1.333.955-2.419 2.157-2.419 1.21 0 2.176 1.096 2.157 2.42 0 1.333-.946 2.418-2.157 2.418z" />
    </svg>
  );
}

export function DiscordLoginView({
  locale,
  config,
  onBack,
  onAuthenticated,
}: DiscordLoginViewProps) {
  const t = COPY[locale];
  const isRtl = locale === 'ar';

  const [discordLoading, setDiscordLoading] = useState(false);
  const [errorMessage, setErrorMessage] = useState<string | null>(null);
  const [setupOpen, setSetupOpen] = useState(false);
  const [copiedUri, setCopiedUri] = useState(false);
  const [showOwnerKeyForm, setShowOwnerKeyForm] = useState(false);
  const [ownerKeyInput, setOwnerKeyInput] = useState('');
  const [ownerKeyLoading, setOwnerKeyLoading] = useState(false);

  const pendingOAuthRef = useRef<PendingDiscordOAuth | null>(null);
  const completingOAuthRef = useRef(false);

  useEffect(() => {
    const completeWithCode = async (code: string, state: string) => {
      const pending = pendingOAuthRef.current;
      pendingOAuthRef.current = null;
      completingOAuthRef.current = true;
      setDiscordLoading(true);
      setErrorMessage(null);

      try {
        let idToken = '';
        let profileHint:
          | { username?: string; global_name?: string | null; avatar?: string | null }
          | undefined;

        if (pending && pending.state === state && pending.codeVerifier) {
          try {
            const tokenParams = new URLSearchParams({
              client_id: pending.clientId,
              grant_type: 'authorization_code',
              code,
              redirect_uri: pending.redirectUri,
              code_verifier: pending.codeVerifier,
            });
            const tokenRes = await fetch('https://discord.com/api/oauth2/token', {
              method: 'POST',
              headers: {
                'Content-Type': 'application/x-www-form-urlencoded',
                Accept: 'application/json',
              },
              body: tokenParams.toString(),
            });

            let browserPkceRejectedClient = false;
            if (tokenRes.ok) {
              const tokenData = (await tokenRes.json()) as {
                id_token?: string;
                access_token?: string;
              };
              if (tokenData.id_token) {
                idToken = tokenData.id_token;
              }
              if (tokenData.access_token) {
                try {
                  const meRes = await fetch('https://discord.com/api/v10/users/@me', {
                    headers: {
                      Authorization: `Bearer ${tokenData.access_token}`,
                      Accept: 'application/json',
                    },
                  });
                  if (meRes.ok) {
                    const me = (await meRes.json()) as {
                      username?: string;
                      global_name?: string | null;
                      avatar?: string | null;
                    };
                    profileHint = {
                      username: me.username,
                      global_name: me.global_name ?? null,
                      avatar: me.avatar ?? null,
                    };
                  }
                } catch {
                  // Optional profile display hint
                }
              }
            } else if (tokenRes.status === 400 || tokenRes.status === 401) {
              browserPkceRejectedClient = true;
            }

            if (!idToken && browserPkceRejectedClient) {
              profileHint = { username: '__pkce_public_client_hint__' };
            }
          } catch {
            // Fall back to server exchange
          }
        }

        const needsPublicClientHint = profileHint?.username === '__pkce_public_client_hint__';
        const cleanProfileHint = needsPublicClientHint ? undefined : profileHint;

        const completeRes = await fetch('/api/auth/discord/complete', {
          method: 'POST',
          credentials: 'include',
          headers: {
            'Content-Type': 'application/json',
            'X-Requested-With': 'HavenHub',
          },
          body: JSON.stringify(
            idToken
              ? { state, idToken, profileHint: cleanProfileHint }
              : { state, code, codeVerifier: pending?.codeVerifier || '' }
          ),
        });
        const completeData = (await completeRes.json()) as {
          token?: string;
          user?: AuthUser;
          error?: string;
        };

        if (!completeRes.ok || !completeData.token || !completeData.user) {
          if (completeRes.status === 429 && needsPublicClientHint) {
            setErrorMessage(
              locale === 'ar'
                ? 'فعّل خيار Public Client داخل Discord Developer Portal ← OAuth2 ← General ليتم تسجيل الدخول مباشرة من متصفحك بدون حد 429 من Render.'
                : 'Enable "Public Client" in Discord Developer Portal -> OAuth2 -> General so login completes directly from your browser without Render 429 rate limits.'
            );
            return;
          }
          setErrorMessage(completeData.error || 'Discord authentication failed');
          return;
        }

        onAuthenticated(completeData.token, completeData.user);
      } catch {
        setErrorMessage('Discord authentication failed');
      } finally {
        completingOAuthRef.current = false;
        setDiscordLoading(false);
      }
    };

    const handleMessage = (event: MessageEvent) => {
      if (event.origin !== window.location.origin) return;
      const payload = event.data as
        | {
            type?: string;
            code?: string;
            state?: string;
            token?: string;
            user?: AuthUser;
            error?: string;
          }
        | undefined;
      if (!payload || typeof payload !== 'object') return;

      if (payload.type === 'HAVEN_DISCORD_CODE' && payload.code && payload.state) {
        void completeWithCode(payload.code, payload.state);
      } else if (
        payload.type === 'HAVEN_DISCORD_AUTH_SUCCESS' &&
        payload.token &&
        payload.user
      ) {
        setDiscordLoading(false);
        setErrorMessage(null);
        onAuthenticated(payload.token, payload.user);
      } else if (payload.type === 'HAVEN_DISCORD_AUTH_ERROR') {
        pendingOAuthRef.current = null;
        setDiscordLoading(false);
        setErrorMessage(payload.error || 'Discord authentication failed');
      }
    };

    window.addEventListener('message', handleMessage);
    return () => window.removeEventListener('message', handleMessage);
  }, [locale, onAuthenticated]);

  const handleDiscordOAuth = async () => {
    setErrorMessage(null);

    if (!config.discordConfigured) {
      setErrorMessage(t.login.notConfiguredError);
      setSetupOpen(true);
      return;
    }

    setDiscordLoading(true);
    try {
      const res = await fetch('/api/auth/discord/url');
      const data = (await res.json()) as {
        url?: string;
        state?: string;
        codeVerifier?: string;
        clientId?: string;
        redirectUri?: string;
        error?: string;
      };
      if (!res.ok || !data.url) {
        setErrorMessage(data.error || t.login.notConfiguredError);
        setDiscordLoading(false);
        return;
      }

      if (data.state && data.codeVerifier && data.clientId && data.redirectUri) {
        pendingOAuthRef.current = {
          state: data.state,
          codeVerifier: data.codeVerifier,
          clientId: data.clientId,
          redirectUri: data.redirectUri,
        };
      }

      const width = 520;
      const height = 700;
      const left = window.screenX + Math.max(0, (window.outerWidth - width) / 2);
      const top = window.screenY + Math.max(0, (window.outerHeight - height) / 2);
      const popup = window.open(
        data.url,
        'haven_discord_oauth',
        `width=${width},height=${height},left=${left},top=${top},noopener=no`
      );

      if (!popup) {
        pendingOAuthRef.current = null;
        setErrorMessage(t.login.popupBlockedError);
        setDiscordLoading(false);
        return;
      }

      const timer = window.setInterval(() => {
        if (popup.closed) {
          window.clearInterval(timer);
          if (!completingOAuthRef.current) {
            setDiscordLoading(false);
          }
        }
      }, 600);
    } catch {
      pendingOAuthRef.current = null;
      setErrorMessage(t.login.notConfiguredError);
      setDiscordLoading(false);
    }
  };

  const handleCopyRedirectUri = async () => {
    try {
      await navigator.clipboard.writeText(config.discordRedirectUri);
    } catch {
      const ta = document.createElement('textarea');
      ta.value = config.discordRedirectUri;
      document.body.appendChild(ta);
      ta.select();
      document.execCommand('copy');
      document.body.removeChild(ta);
    }
    setCopiedUri(true);
    window.setTimeout(() => setCopiedUri(false), 1800);
  };

  const handleOwnerKeySubmit = async (e: FormEvent) => {
    e.preventDefault();
    const key = ownerKeyInput.trim();
    if (!key) return;
    setErrorMessage(null);
    setOwnerKeyLoading(true);
    try {
      const res = await fetch('/api/auth/owner-key', {
        method: 'POST',
        credentials: 'include',
        headers: {
          'Content-Type': 'application/json',
          'X-Requested-With': 'HavenHub',
        },
        body: JSON.stringify({ accessKey: key }),
      });
      const data = (await res.json()) as {
        token?: string;
        user?: AuthUser;
        error?: string;
      };
      if (!res.ok || !data.token || !data.user) {
        setErrorMessage(data.error || t.login.ownerKeyInvalid);
        return;
      }
      setOwnerKeyInput('');
      onAuthenticated(data.token, data.user);
    } catch {
      setErrorMessage(t.login.ownerKeyInvalid);
    } finally {
      setOwnerKeyLoading(false);
    }
  };

  return (
    <div className="flex min-h-screen flex-col justify-between bg-[#0B0E14] text-slate-100">
      {/* Top Utility Row */}
      <header className="flex h-16 items-center justify-between border-b border-slate-200/[0.08] px-6 sm:px-10">
        <button
          type="button"
          onClick={onBack}
          className="inline-flex items-center gap-2 rounded-lg border border-slate-200/[0.1] bg-[#111622] px-3.5 py-2 text-xs font-semibold text-slate-300 transition-colors hover:border-red-400/45 hover:text-white cursor-pointer"
        >
          {isRtl ? (
            <ArrowRight className="h-3.5 w-3.5" aria-hidden="true" />
          ) : (
            <ArrowLeft className="h-3.5 w-3.5" aria-hidden="true" />
          )}
          <span>{t.login.backHome}</span>
        </button>

        <div className="flex items-center gap-2.5">
          <HavenEmblem className="h-7 w-7" />
          <span dir="ltr" className="font-display text-sm font-bold text-white">
            {t.brand}
          </span>
        </div>
      </header>

      {/* Focused Sign-In Card */}
      <main className="mx-auto flex w-full max-w-[440px] flex-1 flex-col justify-center px-6 py-12">
        <div className="haven-surface-elevated rounded-2xl p-8 text-center sm:p-10">
          <div className="flex justify-center">
            <HavenEmblem className="h-12 w-12" />
          </div>

          <h1 className="mt-6 text-2xl font-extrabold tracking-tight text-white">
            {t.login.title}
          </h1>

          <div className="mt-8">
              <button
                type="button"
                onClick={handleDiscordOAuth}
                disabled={discordLoading}
                className="flex w-full items-center justify-center gap-3 rounded-xl bg-red-600 px-6 py-3.5 text-sm font-bold text-white transition-colors hover:bg-red-500 disabled:cursor-not-allowed disabled:opacity-65 cursor-pointer"
              >
                <DiscordGlyph className="h-5 w-5 shrink-0" />
                <span>
                  {discordLoading ? t.login.connecting : t.login.discordButton}
                </span>
              </button>
            </div>

            {errorMessage && (
              <div
                role="alert"
                className="mt-5 rounded-xl border border-rose-500/30 bg-rose-500/10 px-4 py-3 text-start text-xs leading-relaxed text-rose-200"
              >
                {errorMessage}
              </div>
            )}

            {config.ownerKeyConfigured && (
              <div className="mt-6 border-t border-slate-200/[0.08] pt-5">
                {!showOwnerKeyForm ? (
                  <button
                    type="button"
                    onClick={() => {
                      setShowOwnerKeyForm(true);
                      setErrorMessage(null);
                    }}
                    className="inline-flex items-center gap-2 text-xs font-semibold text-slate-400 transition-colors hover:text-white cursor-pointer"
                  >
                    <KeyRound className="h-3.5 w-3.5 text-red-400" aria-hidden="true" />
                    <span>{t.login.ownerKeyToggle}</span>
                  </button>
                ) : (
                  <form onSubmit={handleOwnerKeySubmit} className="space-y-3 text-start">
                    <input
                      type="password"
                      autoComplete="current-password"
                      value={ownerKeyInput}
                      onChange={(e) => setOwnerKeyInput(e.target.value)}
                      placeholder={t.login.ownerKeyPlaceholder}
                      aria-label={t.login.ownerKeyPlaceholder}
                      className="w-full rounded-xl border border-slate-200/[0.12] bg-[#0B0E14] px-3.5 py-3 text-xs text-white placeholder:text-slate-500 focus:border-red-400 focus:outline-none"
                    />
                    <button
                      type="submit"
                      disabled={ownerKeyLoading || !ownerKeyInput.trim()}
                      className="flex w-full items-center justify-center gap-2 rounded-xl border border-red-500/35 bg-red-500/15 px-4 py-3 text-xs font-bold text-red-200 transition-colors hover:bg-red-500/25 disabled:cursor-not-allowed disabled:opacity-50 cursor-pointer"
                    >
                      <KeyRound className="h-3.5 w-3.5 shrink-0" aria-hidden="true" />
                      <span>{t.login.ownerKeySubmit}</span>
                    </button>
                  </form>
                )}
              </div>
            )}

          </div>
        </main>

      {/* Quiet Footer */}
      <footer className="flex items-center justify-between border-t border-slate-200/[0.08] px-6 py-4 text-xs text-slate-500 sm:px-10">
          <span>{t.footer.rights}</span>
          {!config.discordConfigured && (
            <button
              type="button"
              onClick={() => setSetupOpen(true)}
              className="inline-flex items-center gap-1.5 text-xs font-medium text-slate-400 transition-colors hover:text-white cursor-pointer"
            >
              <Settings2 className="h-3.5 w-3.5" aria-hidden="true" />
              <span>{t.login.ownerSetupLink}</span>
            </button>
          )}
        </footer>

      {setupOpen && (
        <div
          role="dialog"
          aria-modal="true"
          aria-labelledby="oauth-setup-title"
          className="fixed inset-0 z-50 flex items-center justify-center bg-slate-950/80 p-4 backdrop-blur-md"
          onClick={(e) => {
            if (e.target === e.currentTarget) setSetupOpen(false);
          }}
        >
          <div className="haven-surface-elevated w-full max-w-lg rounded-2xl p-6 space-y-5">
            <div className="flex items-start justify-between gap-4">
              <div>
                <h2 id="oauth-setup-title" className="text-base font-bold text-white">
                  {t.login.setupModalTitle}
                </h2>
                <p className="mt-1 text-xs leading-relaxed text-slate-400">
                  {t.login.setupModalSubtitle}
                </p>
              </div>
              <button
                type="button"
                onClick={() => setSetupOpen(false)}
                aria-label={t.login.close}
                className="flex h-8 w-8 shrink-0 items-center justify-center rounded-lg border border-slate-200/10 bg-[#0B0E14] text-slate-400 hover:text-white cursor-pointer"
              >
                <X className="h-4 w-4" aria-hidden="true" />
              </button>
            </div>

            <div className="space-y-2">
              <div className="flex items-center justify-between text-xs text-slate-300">
                <span className="font-semibold">{t.login.redirectLabel}</span>
                <button
                  type="button"
                  onClick={handleCopyRedirectUri}
                  className="inline-flex items-center gap-1 text-red-400 hover:text-red-300 cursor-pointer"
                >
                  {copiedUri ? (
                    <Check className="h-3.5 w-3.5 text-red-400" aria-hidden="true" />
                  ) : (
                    <Copy className="h-3.5 w-3.5" aria-hidden="true" />
                  )}
                  <span>{copiedUri ? t.library.copied : t.library.copyRawUrl}</span>
                </button>
              </div>
              <div
                dir="ltr"
                className="overflow-x-auto rounded-lg border border-slate-200/[0.08] bg-[#0B0E14] px-3.5 py-2.5 font-mono text-xs text-red-300"
              >
                {config.discordRedirectUri}
              </div>
            </div>

            <div className="space-y-2">
              <span className="block text-xs font-semibold text-slate-300">
                {t.login.envVarsLabel}
              </span>
              <div
                dir="ltr"
                className="rounded-lg border border-slate-200/[0.08] bg-[#0B0E14] px-3.5 py-3 font-mono text-xs leading-6 text-slate-300"
              >
                <div>DISCORD_CLIENT_ID</div>
                <div>DISCORD_CLIENT_SECRET</div>
                <div>ADMIN_DISCORD_IDS</div>
              </div>
            </div>
          </div>
        </div>
      )}
    </div>
  );
}
