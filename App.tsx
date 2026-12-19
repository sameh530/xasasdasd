import {
  AlertTriangle,
  Gamepad2,
  Globe,
  LayoutGrid,
  List,
  Plus,
  Search,
  ShieldCheck,
  X,
} from 'lucide-react';
import {
  useCallback,
  useEffect,
  useMemo,
  useRef,
  useState,
  type FormEvent,
} from 'react';
import { AdminPanel } from './AdminPanel.tsx';
import { AnnouncementBanner } from './AnnouncementBanner.tsx';
import { DiscordLoginView, type PublicConfig } from './DiscordLoginView.tsx';
import { HavenEmblem, Navbar } from './Navbar.tsx';
import { RawInspectorModal } from './RawInspectorModal.tsx';
import { ScriptCard } from './ScriptCard.tsx';
import { COPY, type Locale } from './i18n.ts';
import {
  computeScriptStats,
  DEFAULT_ANNOUNCEMENT,
  extractUniqueGames,
  filterScripts,
  formatCompactNumber,
  shouldShowAnnouncement,
  sortScripts,
  type AuthUser,
  type ScriptItem,
  type ScriptSortMode,
} from './havenLogic.ts';

const DISMISSED_ANNOUNCEMENT_KEY = 'haven_dismissed_announcement_id';

function readDismissedAnnouncementId(): string | null {
  try {
    return window.localStorage.getItem(DISMISSED_ANNOUNCEMENT_KEY);
  } catch {
    return null;
  }
}

function writeDismissedAnnouncementId(id: string): void {
  try {
    window.localStorage.setItem(DISMISSED_ANNOUNCEMENT_KEY, id);
  } catch {
    // Ignore storage restriction errors in sandboxed iframes
  }
}

type ViewMode = 'home' | 'login' | 'admin';

export default function App() {
  const [locale, setLocale] = useState<Locale>('ar');
  const [view, setView] = useState<ViewMode>('home');
  const [scripts, setScripts] = useState<ScriptItem[]>([]);
  const [loadingScripts, setLoadingScripts] = useState(true);
  const [config, setConfig] = useState<PublicConfig>({
    discordConfigured: false,
    discordRedirectUri: `${window.location.origin}/auth/discord/callback`,
    appUrl: window.location.origin,
    announcement: DEFAULT_ANNOUNCEMENT,
  });
  const [dismissedAnnouncementId, setDismissedAnnouncementId] = useState<string | null>(() =>
    readDismissedAnnouncementId()
  );

  const [authToken, setAuthToken] = useState<string | null>(null);
  const [authUser, setAuthUser] = useState<AuthUser | null>(null);
  const [restoringSession, setRestoringSession] = useState<boolean>(
    () => window.location.hash === '#admin'
  );
  const [verifyingAdminOpen, setVerifyingAdminOpen] = useState(false);
  const [revocationNotice, setRevocationNotice] = useState<string | null>(null);
  const [promotionNotice, setPromotionNotice] = useState<string | null>(null);
  const authTokenRef = useRef<string | null>(null);
  const authUserRef = useRef<AuthUser | null>(null);

  useEffect(() => {
    authTokenRef.current = authToken;
  }, [authToken]);

  useEffect(() => {
    authUserRef.current = authUser;
  }, [authUser]);

  // Member Catalog Controls
  const [searchQuery, setSearchQuery] = useState('');
  const [gameFilter, setGameFilter] = useState<string>('all');
  const [sortMode, setSortMode] = useState<ScriptSortMode>('newest');
  const [layoutMode, setLayoutMode] = useState<'grid' | 'list'>('grid');
  const [inspectedScript, setInspectedScript] = useState<ScriptItem | null>(null);
  const searchInputRef = useRef<HTMLInputElement | null>(null);

  const t = COPY[locale];
  const origin = config.appUrl || window.location.origin;

  useEffect(() => {
    document.documentElement.lang = locale;
    document.documentElement.dir = locale === 'ar' ? 'rtl' : 'ltr';
  }, [locale]);

  useEffect(() => {
    if (view !== 'home') return;
    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key !== '/' || e.metaKey || e.ctrlKey || e.altKey) return;
      const target = e.target as HTMLElement | null;
      if (
        target &&
        (target.tagName === 'INPUT' ||
          target.tagName === 'TEXTAREA' ||
          target.tagName === 'SELECT' ||
          target.isContentEditable)
      ) {
        return;
      }
      e.preventDefault();
      searchInputRef.current?.focus();
    };
    window.addEventListener('keydown', onKeyDown);
    return () => window.removeEventListener('keydown', onKeyDown);
  }, [view]);

  const loadPublicData = useCallback(async () => {
    setLoadingScripts(true);
    try {
      const [configRes, scriptsRes] = await Promise.all([
        fetch('/api/config'),
        fetch('/api/scripts'),
      ]);
      if (configRes.ok) {
        const cfg = (await configRes.json()) as PublicConfig;
        setConfig(cfg);
      }
      if (scriptsRes.ok) {
        const data = (await scriptsRes.json()) as { scripts?: ScriptItem[] };
        setScripts(Array.isArray(data.scripts) ? data.scripts : []);
      }
    } catch {
      // Keep safe empty fallback
    } finally {
      setLoadingScripts(false);
    }
  }, []);

  useEffect(() => {
    loadPublicData();
  }, [loadPublicData]);

  const syncAdminHash = useCallback((isAdminView: boolean) => {
    try {
      if (isAdminView) {
        if (window.location.hash !== '#admin') {
          window.history.replaceState(null, '', '#admin');
        }
      } else if (window.location.hash === '#admin') {
        window.history.replaceState(
          null,
          '',
          window.location.pathname + window.location.search
        );
      }
    } catch {
      // Ignore history API restrictions
    }
  }, []);

  const syncSessionFromServer = useCallback(
    async (options?: { openAdminIfHash?: boolean; initialRestore?: boolean }) => {
      const wantsAdmin = Boolean(options?.openAdminIfHash) && window.location.hash === '#admin';
      const headers: Record<string, string> = {};
      if (authTokenRef.current) {
        headers.Authorization = `Bearer ${authTokenRef.current}`;
      }
      try {
        const res = await fetch('/api/auth/session', {
          method: 'GET',
          credentials: 'include',
          headers,
          cache: 'no-store',
        });
        if (!res.ok) {
          if (wantsAdmin) syncAdminHash(false);
          return null;
        }
        const data = (await res.json()) as {
          authenticated?: boolean;
          token?: string;
          user?: AuthUser;
        };
        if (data.authenticated && data.token && data.user) {
          const prevUser = authUserRef.current;
          const justPromoted = Boolean(prevUser && !prevUser.isAdmin && data.user.isAdmin);
          setAuthToken(data.token);
          setAuthUser(data.user);
          if (justPromoted) {
            setRevocationNotice(null);
            setPromotionNotice(
              locale === 'ar'
                ? data.user.role === 'owner'
                  ? 'تمت ترقية حسابك إلى مالك — يمكنك الآن فتح لوحة الإدارة.'
                  : 'تمت إضافة حسابك إلى قائمة المشرفين — يمكنك الآن فتح لوحة الإدارة.'
                : data.user.role === 'owner'
                ? 'Your account now has Owner privileges — you can open the Admin Console.'
                : 'Your account now has Admin privileges — you can open the Admin Console.'
            );
          }
          if (wantsAdmin && data.user.isAdmin) {
            setPromotionNotice(null);
            setView('admin');
          } else if (wantsAdmin && !data.user.isAdmin) {
            syncAdminHash(false);
          }
          return data.user;
        } else {
          if (authUserRef.current) {
            setAuthToken(null);
            setAuthUser(null);
          }
          if (wantsAdmin) {
            syncAdminHash(false);
          }
          return null;
        }
      } catch {
        return null;
      } finally {
        if (options?.initialRestore) {
          setRestoringSession(false);
        }
      }
    },
    [locale, syncAdminHash]
  );

  useEffect(() => {
    void syncSessionFromServer({ openAdminIfHash: true, initialRestore: true });
  }, [syncSessionFromServer]);

  // Live privilege sync while signed in on home view: detects newly granted admin/owner access immediately
  useEffect(() => {
    if (!authUser || view !== 'home') return;

    const triggerSync = () => {
      if (document.visibilityState === 'hidden') return;
      void syncSessionFromServer({ openAdminIfHash: true });
    };

    const intervalId = window.setInterval(triggerSync, 6000);
    window.addEventListener('focus', triggerSync);
    document.addEventListener('visibilitychange', triggerSync);
    return () => {
      window.clearInterval(intervalId);
      window.removeEventListener('focus', triggerSync);
      document.removeEventListener('visibilitychange', triggerSync);
    };
  }, [authUser, view, syncSessionFromServer]);

  // React to manual #admin hash navigation
  useEffect(() => {
    const handleHashChange = () => {
      if (window.location.hash !== '#admin') return;
      if (authUserRef.current) {
        void syncSessionFromServer({ openAdminIfHash: true });
      } else {
        setView('login');
      }
    };
    window.addEventListener('hashchange', handleHashChange);
    return () => window.removeEventListener('hashchange', handleHashChange);
  }, [syncSessionFromServer]);

  const stats = useMemo(() => computeScriptStats(scripts), [scripts]);
  const uniqueGames = useMemo(() => extractUniqueGames(scripts), [scripts]);

  useEffect(() => {
    if (
      gameFilter !== 'all' &&
      !uniqueGames.some(
        (g) => g.gameName.toLowerCase() === gameFilter.toLowerCase()
      )
    ) {
      setGameFilter('all');
    }
  }, [uniqueGames, gameFilter]);

  const visibleScripts = useMemo(() => {
    const filtered = filterScripts(scripts, {
      query: searchQuery,
      gameName: gameFilter,
      status: sortMode === 'active' ? 'active' : 'all',
    });
    return sortScripts(filtered, sortMode);
  }, [scripts, searchQuery, gameFilter, sortMode]);

  const handleAuthenticated = useCallback(
    (token: string, user: AuthUser) => {
      setRevocationNotice(null);
      setPromotionNotice(null);
      setAuthToken(token);
      setAuthUser(user);
      if (user.isAdmin) {
        syncAdminHash(true);
        setView('admin');
      } else {
        syncAdminHash(false);
        setView('home');
      }
    },
    [syncAdminHash]
  );

  const handleSignOut = useCallback(() => {
    const tokenToRevoke = authToken;
    setAuthToken(null);
    setAuthUser(null);
    syncAdminHash(false);
    setView('home');
    void fetch('/api/auth/logout', {
      method: 'POST',
      credentials: 'include',
      headers: {
        'X-Requested-With': 'HavenHub',
        ...(tokenToRevoke ? { Authorization: `Bearer ${tokenToRevoke}` } : {}),
      },
    }).catch(() => {});
  }, [authToken, syncAdminHash]);

  const handleAdminAccessRevoked = useCallback(
    (reason?: string) => {
      const tokenToRevoke = authToken;
      setAuthToken(null);
      setAuthUser(null);
      syncAdminHash(false);
      setView('home');
      setRevocationNotice(
        reason ||
          (locale === 'ar'
            ? 'تم إنهاء جلسة الإدارة لعدم توفر صلاحية المشرف أو انتهاء الجلسة.'
            : 'Admin session ended because administrator privileges were revoked or expired.')
      );
      void fetch('/api/auth/logout', {
        method: 'POST',
        credentials: 'include',
        headers: {
          'X-Requested-With': 'HavenHub',
          ...(tokenToRevoke ? { Authorization: `Bearer ${tokenToRevoke}` } : {}),
        },
      }).catch(() => {});
    },
    [authToken, locale, syncAdminHash]
  );

  const handleOpenAdminVerified = useCallback(async () => {
    if (!authToken || !authUser?.isAdmin) {
      setView('login');
      return;
    }
    setVerifyingAdminOpen(true);
    try {
      const res = await fetch('/api/admin/verify', {
        credentials: 'include',
        headers: { Authorization: `Bearer ${authToken}` },
        cache: 'no-store',
      });
      if (res.status === 401 || res.status === 403) {
        handleAdminAccessRevoked();
        return;
      }
      if (res.ok) {
        const data = (await res.json()) as { user?: AuthUser };
        if (data.user) {
          setAuthUser(data.user);
          if (!data.user.isAdmin) {
            handleAdminAccessRevoked();
            return;
          }
        }
        setRevocationNotice(null);
        syncAdminHash(true);
        setView('admin');
      }
    } catch {
      // Keep current screen if network temporarily failed
    } finally {
      setVerifyingAdminOpen(false);
    }
  }, [authToken, authUser, handleAdminAccessRevoked, syncAdminHash]);

  const handleHeroSearchSubmit = (e: FormEvent) => {
    e.preventDefault();
    document.getElementById('catalog')?.scrollIntoView({ behavior: 'smooth' });
  };

  const handleQuickGameJump = (gameName: string) => {
    setGameFilter(gameName);
    document.getElementById('catalog')?.scrollIntoView({ behavior: 'smooth' });
  };

  if (restoringSession) {
    return (
      <div className="flex min-h-screen items-center justify-center bg-[#0B0E14] text-slate-100">
        <div className="flex flex-col items-center gap-3 text-center">
          <HavenEmblem className="h-10 w-10" />
          <p className="text-xs font-medium text-slate-400">
            {locale === 'ar' ? 'جارٍ استعادة جلسة لوحة الإدارة...' : 'Restoring admin session...'}
          </p>
        </div>
      </div>
    );
  }

  if (view === 'login') {
    return (
      <DiscordLoginView
        locale={locale}
        config={config}
        onBack={() => {
          syncAdminHash(false);
          setView('home');
        }}
        onAuthenticated={handleAuthenticated}
      />
    );
  }

  if (view === 'admin' && authToken && authUser?.isAdmin) {
    return (
      <>
        <AdminPanel
          locale={locale}
          origin={origin}
          token={authToken}
          user={authUser}
          onBackHome={() => {
            syncAdminHash(false);
            setView('home');
            loadPublicData();
          }}
          onSignOut={handleSignOut}
          onAccessRevoked={handleAdminAccessRevoked}
          onUserUpdated={(nextUser) => setAuthUser(nextUser)}
          onInspectRaw={(script) => setInspectedScript(script)}
          onScriptsChanged={loadPublicData}
        />
        <RawInspectorModal
          script={inspectedScript}
          locale={locale}
          origin={origin}
          onClose={() => setInspectedScript(null)}
        />
      </>
    );
  }

  const hasActiveFilters =
    searchQuery.trim().length > 0 ||
    gameFilter !== 'all' ||
    sortMode === 'active';

  const activeAnnouncement = config.announcement ?? null;
  const showAnnouncement = shouldShowAnnouncement(
    activeAnnouncement,
    dismissedAnnouncementId,
    locale
  );

  const handleDismissAnnouncement = (id: string) => {
    setDismissedAnnouncementId(id);
    writeDismissedAnnouncementId(id);
  };

  const sortOptions: { key: ScriptSortMode; label: string }[] = [
    { key: 'newest', label: t.library.sort.newest },
    { key: 'popular', label: t.library.sort.popular },
    { key: 'active', label: t.library.sort.active },
  ];

  return (
    <div className="flex min-h-screen flex-col bg-[#0B0E14] text-slate-100">
      {showAnnouncement && activeAnnouncement && (
        <AnnouncementBanner
          announcement={activeAnnouncement}
          locale={locale}
          onDismiss={handleDismissAnnouncement}
        />
      )}

      <Navbar
        locale={locale}
        user={authUser}
        verifyingAdmin={verifyingAdminOpen}
        onNavigateHome={() => setView('home')}
        onOpenLogin={() => {
          setRevocationNotice(null);
          setView('login');
        }}
        onOpenAdmin={() => {
          void handleOpenAdminVerified();
        }}
        onSignOut={handleSignOut}
      />

      {promotionNotice && authUser?.isAdmin && (
        <div
          role="status"
          className="border-b border-red-500/25 bg-red-500/10 px-5 py-3"
        >
          <div className="mx-auto flex max-w-7xl flex-wrap items-center justify-between gap-3 text-xs text-red-100">
            <span className="inline-flex items-center gap-2 font-medium">
              <ShieldCheck className="h-4 w-4 shrink-0 text-red-400" aria-hidden="true" />
              <span>{promotionNotice}</span>
            </span>
            <div className="flex items-center gap-2">
              <button
                type="button"
                onClick={() => {
                  setPromotionNotice(null);
                  void handleOpenAdminVerified();
                }}
                className="rounded-lg bg-red-600 px-3 py-1.5 text-xs font-bold text-white transition-colors hover:bg-red-500 cursor-pointer"
              >
                {t.nav.admin}
              </button>
              <button
                type="button"
                onClick={() => setPromotionNotice(null)}
                aria-label={locale === 'ar' ? 'إغلاق الإشعار' : 'Dismiss notice'}
                className="rounded p-1 text-red-300 hover:bg-red-500/15 hover:text-white cursor-pointer"
              >
                <X className="h-3.5 w-3.5" aria-hidden="true" />
              </button>
            </div>
          </div>
        </div>
      )}

      {revocationNotice && (
        <div
          role="alert"
          className="border-b border-rose-500/25 bg-rose-500/10 px-5 py-3"
        >
          <div className="mx-auto flex max-w-7xl items-center justify-between gap-3 text-xs text-rose-200">
            <span className="inline-flex items-center gap-2 font-medium">
              <AlertTriangle className="h-4 w-4 shrink-0 text-rose-400" aria-hidden="true" />
              <span>{revocationNotice}</span>
            </span>
            <button
              type="button"
              onClick={() => setRevocationNotice(null)}
              aria-label={locale === 'ar' ? 'إغلاق الإشعار' : 'Dismiss notice'}
              className="rounded p-1 text-rose-300 hover:bg-rose-500/15 hover:text-white cursor-pointer"
            >
              <X className="h-3.5 w-3.5" aria-hidden="true" />
            </button>
          </div>
        </div>
      )}

      <main className="flex-1">
        {/* MINIMAL ARCHITECTURAL COMMAND HERO */}
        <section className="relative overflow-hidden border-b border-slate-200/[0.08]">
          <div className="haven-blueprint-grid pointer-events-none absolute inset-0" />
          <div className="pointer-events-none absolute inset-0 bg-[radial-gradient(ellipse_55%_45%_at_50%_0%,rgba(225,29,53,0.12)_0%,transparent_65%)]" />

          <div className="relative mx-auto flex max-w-4xl flex-col items-center px-5 py-16 text-center sm:px-8 lg:py-24">
            <span className="mb-5 inline-flex items-center gap-2 rounded-full border border-red-500/25 bg-red-500/[0.08] px-3.5 py-1.5 text-[11px] font-bold tracking-wide text-red-200">
              <span className="h-1.5 w-1.5 rounded-full bg-red-400 shadow-[0_0_12px_rgba(251,82,101,.9)]" />
              {t.hero.kicker}
            </span>
            <HavenEmblem className="h-28 w-28 drop-shadow-[0_12px_32px_rgba(225,29,53,.18)] sm:h-36 sm:w-36" />

            <h1
              dir="ltr"
              className="mt-5 font-display font-extrabold leading-[1.08] tracking-tight text-white"
              style={{ fontSize: 'clamp(2.5rem, 5vw, 4rem)' }}
            >
              {t.hero.headlineBrand}
            </h1>
            <p className="mt-4 max-w-2xl text-sm leading-8 text-slate-400 sm:text-base">
              {t.hero.subheadline}
            </p>
            <div className="mt-5 flex flex-wrap justify-center gap-2">
              {t.hero.trustItems.map((item) => (
                <span key={item} className="rounded-full border border-white/[0.08] bg-white/[0.025] px-3 py-1.5 text-[11px] font-medium text-slate-300">
                  {item}
                </span>
              ))}
            </div>

            {/* Integrated Command Search Dock */}
            <form
              onSubmit={handleHeroSearchSubmit}
              className="haven-command-bar mt-8 flex w-full max-w-xl items-center gap-2 rounded-xl border border-slate-200/[0.12] bg-[#111622] p-1.5"
            >
              <div className="relative min-w-0 flex-1">
                <Search
                  className="pointer-events-none absolute top-1/2 start-3.5 h-4 w-4 -translate-y-1/2 text-slate-400"
                  aria-hidden="true"
                />
                <input
                  ref={searchInputRef}
                  type="text"
                  value={searchQuery}
                  onChange={(e) => setSearchQuery(e.target.value)}
                  placeholder={t.hero.searchPlaceholder}
                  aria-label={t.hero.searchPlaceholder}
                  className="w-full bg-transparent py-2.5 ps-10 pe-11 text-sm text-white placeholder:text-slate-500 focus:outline-none"
                />
                {searchQuery ? (
                  <button
                    type="button"
                    onClick={() => setSearchQuery('')}
                    aria-label={t.hero.clearSearch}
                    className="absolute top-1/2 end-2 flex h-7 w-7 -translate-y-1/2 items-center justify-center rounded-md text-slate-400 transition-colors hover:bg-slate-200/10 hover:text-white cursor-pointer"
                  >
                    <X className="h-3.5 w-3.5" aria-hidden="true" />
                  </button>
                ) : (
                  <kbd
                    aria-hidden="true"
                    title={t.hero.shortcutHint}
                    className="pointer-events-none absolute top-1/2 end-2.5 hidden -translate-y-1/2 rounded border border-slate-200/10 bg-[#0B0E14] px-2 py-0.5 font-mono text-[10px] text-slate-500 sm:inline-block"
                  >
                    /
                  </kbd>
                )}
              </div>
              <button
                type="submit"
                className="rounded-lg bg-red-600 px-5 py-2.5 text-xs font-bold text-white transition-colors hover:bg-red-500 whitespace-nowrap shrink-0 cursor-pointer"
              >
                {t.hero.searchAction}
              </button>
            </form>

            {/* Quick Game Jumps */}
            {uniqueGames.length > 0 && (
              <div className="mt-5 flex flex-wrap items-center justify-center gap-2">
                {uniqueGames.slice(0, 6).map((game) => (
                  <button
                    key={game.gameName}
                    type="button"
                    onClick={() => handleQuickGameJump(game.gameName)}
                    className="inline-flex items-center gap-1.5 rounded-lg border border-slate-200/[0.09] bg-[#111622] px-3 py-1.5 text-xs font-medium text-slate-300 transition-colors hover:border-red-400/45 hover:text-white whitespace-nowrap cursor-pointer"
                  >
                    <Gamepad2 className="h-3.5 w-3.5 text-red-400 shrink-0" aria-hidden="true" />
                    <span className="max-w-[160px] truncate">{game.gameName}</span>
                  </button>
                ))}
              </div>
            )}
          </div>
        </section>

        {/* FULL-WIDTH 4-COLUMN ARCHITECTURAL METRICS BAR (Below Hero Split) */}
        <section
          aria-label="Platform metrics"
          className="border-b border-slate-200/[0.08] bg-[#0F131D]"
        >
          <div className="mx-auto grid max-w-7xl grid-cols-2 divide-x divide-y divide-slate-200/[0.07] rtl:divide-x-reverse lg:grid-cols-4 lg:divide-y-0">
            <div className="px-6 py-6 sm:px-8">
              <p className="text-xs font-medium text-slate-400">
                {t.stats.hostedScripts}
              </p>
              <p className="mt-1.5 font-mono text-2xl font-bold tabular-nums text-white sm:text-3xl">
                {stats.publicScripts}
              </p>
            </div>
            <div className="px-6 py-6 sm:px-8">
              <p className="text-xs font-medium text-slate-400">
                {t.stats.supportedGames}
              </p>
              <p className="mt-1.5 font-mono text-2xl font-bold tabular-nums text-red-400 sm:text-3xl">
                {uniqueGames.length}
              </p>
            </div>
            <div className="px-6 py-6 sm:px-8">
              <p className="text-xs font-medium text-slate-400">
                {t.stats.rawDeliveries}
              </p>
              <p className="mt-1.5 font-mono text-2xl font-bold tabular-nums text-white sm:text-3xl">
                {formatCompactNumber(stats.totalHits)}
              </p>
            </div>
            <div className="px-6 py-6 sm:px-8">
              <p className="text-xs font-medium text-slate-400">
                {t.stats.activeEngines}
              </p>
              <p className="mt-1.5 font-mono text-2xl font-bold tabular-nums text-emerald-400 sm:text-3xl">
                {stats.activeScripts}
              </p>
            </div>
          </div>
        </section>

        {/* PUBLISHED SCRIPTS CATALOG SHOWCASE */}
        <section
          id="catalog"
          className="mx-auto max-w-7xl px-5 py-14 sm:px-8 sm:py-20"
        >
          {/* Catalog Toolbar */}
          <div className="flex flex-col gap-4 border-b border-slate-200/[0.08] pb-5 sm:flex-row sm:items-center sm:justify-between">
            <div className="flex items-baseline gap-3">
              <h2 className="text-2xl font-bold tracking-tight text-white sm:text-[28px]">
                {t.library.heading}
              </h2>
              {scripts.length > 0 && (
                <span className="font-mono text-xs tabular-nums text-slate-500">
                  {visibleScripts.length}
                </span>
              )}
            </div>

            <div className="flex flex-wrap items-center gap-2.5 self-start sm:self-auto">
              {scripts.length > 0 && (
                <>
                  {/* Segmented Sort Control */}
                  <div
                    role="group"
                    aria-label="Sort scripts"
                    className="flex items-center rounded-lg border border-slate-200/[0.08] bg-[#111622] p-0.5"
                  >
                    {sortOptions.map((option) => (
                      <button
                        key={option.key}
                        type="button"
                        onClick={() => setSortMode(option.key)}
                        className={`rounded-md px-3 py-1.5 text-xs font-semibold transition-colors whitespace-nowrap shrink-0 cursor-pointer ${
                          sortMode === option.key
                            ? 'bg-red-600 text-white'
                            : 'text-slate-400 hover:text-white'
                        }`}
                      >
                        {option.label}
                      </button>
                    ))}
                  </div>

                  {/* Layout Switcher */}
                  <div className="flex items-center rounded-lg border border-slate-200/[0.08] bg-[#111622] p-0.5">
                    <button
                      type="button"
                      onClick={() => setLayoutMode('grid')}
                      aria-label="Grid view"
                      className={`rounded-md p-1.5 transition-colors cursor-pointer ${
                        layoutMode === 'grid'
                          ? 'bg-red-600 text-white'
                          : 'text-slate-400 hover:text-white'
                      }`}
                    >
                      <LayoutGrid className="h-4 w-4" aria-hidden="true" />
                    </button>
                    <button
                      type="button"
                      onClick={() => setLayoutMode('list')}
                      aria-label="List view"
                      className={`rounded-md p-1.5 transition-colors cursor-pointer ${
                        layoutMode === 'list'
                          ? 'bg-red-600 text-white'
                          : 'text-slate-400 hover:text-white'
                      }`}
                    >
                      <List className="h-4 w-4" aria-hidden="true" />
                    </button>
                  </div>
                </>
              )}

              {authUser?.isAdmin && (
                <button
                  type="button"
                  onClick={() => {
                    void handleOpenAdminVerified();
                  }}
                  className="inline-flex items-center gap-1.5 rounded-lg bg-red-600 px-4 py-2 text-xs font-bold text-white transition-colors hover:bg-red-500 whitespace-nowrap cursor-pointer"
                >
                  <Plus className="h-3.5 w-3.5 shrink-0" aria-hidden="true" />
                  <span>{t.library.adminPublishCta}</span>
                </button>
              )}
            </div>
          </div>

          {/* Game Name Filter Bar */}
          {uniqueGames.length > 0 && (
            <div
              role="group"
              aria-label={t.library.allGames}
              className="mt-5 flex items-center gap-2 overflow-x-auto pb-1"
            >
              <button
                type="button"
                onClick={() => setGameFilter('all')}
                className={`inline-flex items-center gap-2 rounded-lg px-3.5 py-2 text-xs font-semibold transition-colors whitespace-nowrap shrink-0 cursor-pointer ${
                  gameFilter === 'all'
                    ? 'bg-white text-[#0B0E14]'
                    : 'border border-slate-200/[0.08] bg-[#111622] text-slate-400 hover:border-slate-200/20 hover:text-white'
                }`}
              >
                <span>{t.library.allGames}</span>
                <span
                  className={`font-mono text-[11px] tabular-nums ${
                    gameFilter === 'all' ? 'text-slate-600' : 'text-slate-500'
                  }`}
                >
                  {scripts.length}
                </span>
              </button>

              {uniqueGames.map((game) => {
                const isSelected =
                  gameFilter.toLowerCase() === game.gameName.toLowerCase();
                return (
                  <button
                    key={game.gameName}
                    type="button"
                    onClick={() => setGameFilter(game.gameName)}
                    className={`inline-flex items-center gap-2 rounded-lg px-3.5 py-2 text-xs font-semibold transition-colors whitespace-nowrap shrink-0 cursor-pointer ${
                      isSelected
                        ? 'border border-red-500/45 bg-red-600/20 text-red-200'
                        : 'border border-slate-200/[0.08] bg-[#111622] text-slate-300 hover:border-slate-200/20 hover:text-white'
                    }`}
                  >
                    <Gamepad2
                      className={`h-3.5 w-3.5 shrink-0 ${
                        isSelected ? 'text-red-400' : 'text-slate-500'
                      }`}
                      aria-hidden="true"
                    />
                    <span className="max-w-[180px] truncate">{game.gameName}</span>
                    <span
                      className={`font-mono text-[11px] tabular-nums ${
                        isSelected ? 'text-red-300' : 'text-slate-500'
                      }`}
                    >
                      {game.count}
                    </span>
                  </button>
                );
              })}
            </div>
          )}

          {/* Published Scripts Grid / List / Empty State */}
          {loadingScripts ? (
            <div className="mt-7 grid gap-6 sm:grid-cols-2 lg:grid-cols-3">
              {[0, 1, 2].map((i) => (
                <div
                  key={i}
                  className="h-72 animate-pulse rounded-xl border border-slate-200/[0.06] bg-[#111622]"
                />
              ))}
            </div>
          ) : scripts.length === 0 ? (
            <div className="haven-surface mt-7 flex flex-col items-start justify-between gap-4 rounded-xl px-6 py-8 sm:flex-row sm:items-center">
              <div className="space-y-1.5">
                <h3 className="text-base font-bold tracking-tight text-white">
                  {t.library.comingSoonTitle}
                </h3>
                <p className="max-w-lg text-sm leading-relaxed text-slate-400">
                  {t.library.comingSoonLine}
                </p>
              </div>
              {authUser?.isAdmin && (
                <button
                  type="button"
                  onClick={() => {
                    void handleOpenAdminVerified();
                  }}
                  className="inline-flex items-center gap-1.5 rounded-lg bg-red-600 px-4 py-2.5 text-xs font-bold text-white transition-colors hover:bg-red-500 whitespace-nowrap shrink-0 cursor-pointer"
                >
                  <Plus className="h-3.5 w-3.5 shrink-0" aria-hidden="true" />
                  <span>{t.library.adminPublishCta}</span>
                </button>
              )}
            </div>
          ) : visibleScripts.length === 0 ? (
            <div className="haven-surface mt-8 flex flex-col items-start justify-between gap-4 rounded-xl p-6 sm:flex-row sm:items-center">
              <div>
                <h3 className="text-base font-bold text-white">
                  {t.library.emptyFilterTitle}
                </h3>
                <p className="mt-1 text-sm text-slate-400">
                  {t.library.emptyFilterSubtitle}
                </p>
              </div>
              {hasActiveFilters && (
                <button
                  type="button"
                  onClick={() => {
                    setSearchQuery('');
                    setGameFilter('all');
                    setSortMode('newest');
                  }}
                  className="rounded-lg bg-red-600 px-4 py-2 text-xs font-bold text-white transition-colors hover:bg-red-500 whitespace-nowrap cursor-pointer"
                >
                  {t.library.clearFilters}
                </button>
              )}
            </div>
          ) : layoutMode === 'list' ? (
            <div className="mt-7 space-y-3">
              {visibleScripts.map((script) => (
                <ScriptCard
                  key={script.id}
                  script={script}
                  locale={locale}
                  origin={origin}
                  viewMode="list"
                  onInspectRaw={(item) => setInspectedScript(item)}
                />
              ))}
            </div>
          ) : (
            <div className="mt-7 grid gap-6 sm:grid-cols-2 lg:grid-cols-3">
              {visibleScripts.map((script) => (
                <ScriptCard
                  key={script.id}
                  script={script}
                  locale={locale}
                  origin={origin}
                  viewMode="grid"
                  onInspectRaw={(item) => setInspectedScript(item)}
                />
              ))}
            </div>
          )}
        </section>
      </main>

      {/* QUIET ARCHITECTURAL FOOTER */}
      <footer className="border-t border-slate-200/[0.08] bg-[#0B0E14] py-8">
        <div className="mx-auto flex max-w-7xl flex-col items-center justify-between gap-4 px-5 sm:flex-row sm:px-8">
          <div className="flex flex-wrap items-center justify-center gap-2.5 sm:justify-start">
            <HavenEmblem className="h-6 w-6" />
            <span dir="ltr" className="font-display text-sm font-bold text-white">
              {t.brand}
            </span>
            <span aria-hidden="true" className="text-slate-600">
              ·
            </span>
            <span className="text-xs text-slate-500">{t.footer.rights}</span>
          </div>

          <div className="flex items-center gap-5">
            <a
              href="#catalog"
              className="text-xs font-medium text-slate-400 transition-colors hover:text-white whitespace-nowrap"
            >
              {t.nav.catalog}
            </a>
            <button
              type="button"
              onClick={() => setLocale((prev) => (prev === 'ar' ? 'en' : 'ar'))}
              className="inline-flex items-center gap-1.5 rounded-lg border border-slate-200/[0.1] bg-[#111622] px-3 py-1.5 text-xs font-medium text-slate-300 transition-colors hover:border-red-400/45 hover:text-white whitespace-nowrap cursor-pointer"
            >
              <Globe className="h-3.5 w-3.5 text-red-400" aria-hidden="true" />
              <span>{locale === 'ar' ? 'English' : 'العربية'}</span>
            </button>
          </div>
        </div>
      </footer>

      <RawInspectorModal
        script={inspectedScript}
        locale={locale}
        origin={origin}
        onClose={() => setInspectedScript(null)}
      />
    </div>
  );
}
