import { ArrowUpLeft, ArrowUpRight, X } from 'lucide-react';
import { COPY, type Locale } from './i18n.ts';
import {
  isSafeAnnouncementUrl,
  type PlatformAnnouncement,
} from './havenLogic.ts';

interface AnnouncementBannerProps {
  announcement: PlatformAnnouncement;
  locale: Locale;
  onDismiss: (announcementId: string) => void;
}

export function AnnouncementBanner({
  announcement,
  locale,
  onDismiss,
}: AnnouncementBannerProps) {
  const t = COPY[locale].announcement;
  const isMaintenance = announcement.tone === 'maintenance';
  const message =
    locale === 'ar'
      ? announcement.messageAr || announcement.messageEn
      : announcement.messageEn || announcement.messageAr;
  const linkLabel =
    locale === 'ar'
      ? announcement.linkLabelAr || announcement.linkLabelEn
      : announcement.linkLabelEn || announcement.linkLabelAr;
  const safeUrl =
    announcement.linkUrl && isSafeAnnouncementUrl(announcement.linkUrl)
      ? announcement.linkUrl
      : '';
  const isAnchorLink = safeUrl.startsWith('#');

  const handleAnchorClick = (e: React.MouseEvent<HTMLAnchorElement>) => {
    if (!isAnchorLink) return;
    const targetId = safeUrl.slice(1);
    const el = document.getElementById(targetId);
    if (el) {
      e.preventDefault();
      el.scrollIntoView({ behavior: 'smooth' });
    }
  };

  return (
    <div
      role="region"
      aria-label={t.regionLabel}
      className={`border-b border-slate-200/[0.08] ${
        isMaintenance ? 'bg-[#171410]' : 'bg-[#0F1524]'
      }`}
    >
      <div className="mx-auto flex max-w-7xl items-center justify-between gap-2.5 px-4 py-2 sm:gap-3 sm:px-8">
        <div className="hidden w-7 shrink-0 sm:block" aria-hidden="true" />

        <p className="min-w-0 flex-1 text-start text-[11px] leading-relaxed text-slate-300 sm:text-center sm:text-xs">
          <span
            className={`font-bold tracking-tight ${
              isMaintenance ? 'text-amber-400' : 'text-red-400'
            }`}
          >
            {t.tones[announcement.tone]}
          </span>

          <span aria-hidden="true" className="mx-2 text-slate-600">
            ·
          </span>

          <span>{message}</span>

          {safeUrl && linkLabel && (
            <a
              href={safeUrl}
              onClick={handleAnchorClick}
              target={isAnchorLink ? undefined : '_blank'}
              rel={isAnchorLink ? undefined : 'noopener noreferrer'}
              className="ms-2 inline-flex items-center gap-0.5 font-semibold text-white underline decoration-red-400/40 underline-offset-4 transition-colors hover:text-red-300 hover:decoration-red-300"
            >
              <span>{linkLabel}</span>
              {!isAnchorLink &&
                (locale === 'ar' ? (
                  <ArrowUpLeft className="h-3 w-3 shrink-0" aria-hidden="true" />
                ) : (
                  <ArrowUpRight className="h-3 w-3 shrink-0" aria-hidden="true" />
                ))}
            </a>
          )}
        </p>

        <button
          type="button"
          onClick={() => onDismiss(announcement.id)}
          aria-label={t.dismiss}
          title={t.dismiss}
          className="flex h-7 w-7 shrink-0 items-center justify-center rounded-md text-slate-400 transition-colors hover:bg-slate-200/10 hover:text-white cursor-pointer"
        >
          <X className="h-3.5 w-3.5" aria-hidden="true" />
        </button>
      </div>
    </div>
  );
}
