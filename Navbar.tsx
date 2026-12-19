import { Check, LogOut, ShieldCheck } from 'lucide-react';
import { useState } from 'react';
import { COPY, type Locale } from './i18n.ts';
import type { AuthUser } from './havenLogic.ts';

/** Official Haven Hub logo supplied by the project owner. */
export function HavenEmblem({ className = 'h-8 w-8' }: { className?: string }) {
  return (
    <img
      src="/haven-logo.webp"
      alt="Haven Hub"
      draggable={false}
      className={`${className} object-contain`}
    />
  );
}

interface NavbarProps {
  locale: Locale;
  user: AuthUser | null;
  verifyingAdmin?: boolean;
  onNavigateHome: () => void;
  onOpenLogin: () => void;
  onOpenAdmin: () => void;
  onSignOut: () => void;
}

export function Navbar({
  locale,
  user,
  verifyingAdmin = false,
  onNavigateHome,
  onOpenLogin,
  onOpenAdmin,
  onSignOut,
}: NavbarProps) {
  const t = COPY[locale];
  const [copiedId, setCopiedId] = useState(false);

  const handleCopyOwnDiscordId = async () => {
    if (!user?.discordId) return;
    try {
      await navigator.clipboard.writeText(user.discordId);
    } catch {
      const ta = document.createElement('textarea');
      ta.value = user.discordId;
      document.body.appendChild(ta);
      ta.select();
      document.execCommand('copy');
      document.body.removeChild(ta);
    }
    setCopiedId(true);
    window.setTimeout(() => setCopiedId(false), 1800);
  };

  const scrollToTop = () => {
    onNavigateHome();
    window.scrollTo({ top: 0, behavior: 'smooth' });
  };

  const scrollToSection = (sectionId: string) => {
    onNavigateHome();
    window.setTimeout(() => {
      document.getElementById(sectionId)?.scrollIntoView({ behavior: 'smooth' });
    }, 40);
  };

  return (
    <header className="sticky top-0 z-40 h-16 border-b border-slate-200/[0.08] bg-[#0B0E14]/90 backdrop-blur-xl">
      <div className="mx-auto flex h-full max-w-7xl items-center justify-between gap-8 px-5 sm:px-8">
        {/* Zone 1: Single-line Brand Wordmark + New Hex Crest */}
        <button
          type="button"
          onClick={scrollToTop}
          className="group flex items-center gap-3 shrink-0 cursor-pointer"
        >
          <HavenEmblem className="h-8 w-8 transition-transform duration-200 group-hover:scale-105" />
          <span
            dir="ltr"
            className="font-display text-[17px] font-bold tracking-tight text-white whitespace-nowrap"
          >
            {t.brand}
          </span>
        </button>

        {/* Zone 2: Clean Single-Line Text Navigation */}
        <nav
          aria-label={locale === 'ar' ? 'التنقل الرئيسي' : 'Primary navigation'}
          className="hidden items-center gap-8 md:flex"
        >
          <button
            type="button"
            onClick={scrollToTop}
            className="relative py-1 text-sm font-medium text-slate-400 transition-colors hover:text-white after:absolute after:inset-x-0 after:bottom-0 after:h-px after:scale-x-0 after:bg-red-400 after:transition-transform hover:after:scale-x-100 whitespace-nowrap shrink-0 cursor-pointer"
          >
            {t.nav.home}
          </button>

          <button
            type="button"
            onClick={() => scrollToSection('catalog')}
            className="relative py-1 text-sm font-medium text-slate-400 transition-colors hover:text-white after:absolute after:inset-x-0 after:bottom-0 after:h-px after:scale-x-0 after:bg-red-400 after:transition-transform hover:after:scale-x-100 whitespace-nowrap shrink-0 cursor-pointer"
          >
            {t.nav.catalog}
          </button>

          {user?.isAdmin && (
            <button
              type="button"
              disabled={verifyingAdmin}
              onClick={onOpenAdmin}
              className="relative py-1 text-sm font-semibold text-red-400 transition-colors hover:text-red-300 disabled:opacity-60 whitespace-nowrap shrink-0 cursor-pointer"
            >
              {t.nav.admin}
            </button>
          )}
        </nav>

        {/* Zone 3: Single High-Intent Primary Action */}
        <div className="flex items-center gap-3 shrink-0">
          {user ? (
            <>
              {user.isAdmin && (
                <button
                  type="button"
                  disabled={verifyingAdmin}
                  onClick={onOpenAdmin}
                  className="inline-flex items-center gap-2 rounded-lg bg-red-600 px-4 py-2 text-xs font-bold text-white transition-colors hover:bg-red-500 disabled:opacity-60 whitespace-nowrap shrink-0 cursor-pointer"
                >
                  <ShieldCheck className="h-3.5 w-3.5 shrink-0" aria-hidden="true" />
                  <span>{t.nav.admin}</span>
                </button>
              )}

              <button
                type="button"
                onClick={handleCopyOwnDiscordId}
                title={
                  locale === 'ar'
                    ? `معرّف ديسكورد: ${user.discordId} (انقر للنسخ)`
                    : `Discord ID: ${user.discordId} (click to copy)`
                }
                aria-label={
                  locale === 'ar'
                    ? `نسخ معرّف ديسكورد ${user.discordId}`
                    : `Copy Discord ID ${user.discordId}`
                }
                className="hidden items-center gap-2 rounded-lg px-2 py-1 text-start transition-colors hover:bg-slate-200/[0.06] sm:flex cursor-pointer"
              >
                {user.avatarUrl ? (
                  <img
                    src={user.avatarUrl}
                    alt={user.displayName}
                    referrerPolicy="no-referrer"
                    className="h-7 w-7 rounded-full border border-slate-200/15 object-cover shrink-0"
                  />
                ) : (
                  <div className="flex h-7 w-7 items-center justify-center rounded-full border border-slate-200/15 bg-[#161C2C] font-display text-[11px] font-bold text-white shrink-0">
                    {user.displayName.slice(0, 2).toUpperCase()}
                  </div>
                )}
                <span className="max-w-[120px] truncate text-xs font-medium text-slate-300">
                  {copiedId
                    ? locale === 'ar'
                      ? 'تم نسخ ID'
                      : 'ID Copied'
                    : user.displayName}
                </span>
                {copiedId && (
                  <Check className="h-3.5 w-3.5 text-emerald-400 shrink-0" aria-hidden="true" />
                )}
              </button>

              <button
                type="button"
                onClick={onSignOut}
                aria-label={t.nav.signOut}
                title={t.nav.signOut}
                className="flex h-9 w-9 items-center justify-center rounded-lg border border-slate-200/[0.09] bg-[#111622] text-slate-400 transition-colors hover:border-rose-500/40 hover:text-rose-300 shrink-0 cursor-pointer"
              >
                <LogOut className="h-4 w-4" aria-hidden="true" />
              </button>
            </>
          ) : (
            <button
              type="button"
              onClick={onOpenLogin}
              className="inline-flex items-center justify-center rounded-lg bg-red-600 px-4 py-2 text-xs font-bold text-white transition-colors duration-150 hover:bg-red-500 whitespace-nowrap shrink-0 cursor-pointer"
            >
              {t.nav.signIn}
            </button>
          )}
        </div>
      </div>
    </header>
  );
}
