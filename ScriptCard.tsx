import { ArrowUpLeft, ArrowUpRight, Check, Copy, KeyRound, ShieldCheck } from 'lucide-react';
import { useState } from 'react';
import { COPY, COVER_IMAGES, type Locale } from './i18n.ts';
import {
  buildLoadstring,
  formatCompactNumber,
  type ScriptItem,
} from './havenLogic.ts';

interface ScriptCardProps {
  script: ScriptItem;
  locale: Locale;
  origin: string;
  viewMode: 'grid' | 'list';
  onInspectRaw: (script: ScriptItem) => void;
}

export function ScriptCard({
  script,
  locale,
  origin,
  viewMode,
  onInspectRaw,
}: ScriptCardProps) {
  const t = COPY[locale];
  const isRtl = locale === 'ar';
  const [copied, setCopied] = useState(false);
  const [imgError, setImgError] = useState(false);

  const title = isRtl ? script.title : script.titleEn || script.title;
  const description = isRtl
    ? script.description
    : script.descriptionEn || script.description;
  const protectionMode = script.protectionMode === 'keyed' ? 'keyed' : 'shield';
  const coverSrc =
    (!imgError && script.customCoverUrl?.trim()) ||
    COVER_IMAGES[script.coverKey] ||
    COVER_IMAGES.universal;

  const loadstring = buildLoadstring(
    origin,
    script.slug,
    script.rawId,
    protectionMode
  );

  const statusColor =
    script.status === 'active'
      ? 'text-emerald-400'
      : script.status === 'updating'
      ? 'text-amber-400'
      : 'text-rose-400';

  const handleCopyLoadstring = async () => {
    try {
      await navigator.clipboard.writeText(loadstring);
    } catch {
      const ta = document.createElement('textarea');
      ta.value = loadstring;
      document.body.appendChild(ta);
      ta.select();
      document.execCommand('copy');
      document.body.removeChild(ta);
    }
    setCopied(true);
    window.setTimeout(() => setCopied(false), 1800);
  };

  if (viewMode === 'list') {
    return (
      <article className="haven-card haven-surface group flex flex-col gap-4 rounded-xl p-4 sm:flex-row sm:items-center sm:justify-between">
        <div className="flex min-w-0 flex-1 items-center gap-4">
          <div className="relative h-16 w-28 shrink-0 overflow-hidden rounded-lg border border-slate-200/[0.08] bg-[#0B0E14]">
            <img
              src={coverSrc}
              alt={title}
              referrerPolicy="no-referrer"
              onError={() => setImgError(true)}
              className="h-full w-full object-cover transition-transform duration-300 group-hover:scale-105"
            />
          </div>

          <div className="min-w-0 flex-1 space-y-1">
            <div className="flex flex-wrap items-center gap-x-2 gap-y-0.5 text-xs">
              <span className="max-w-[200px] truncate font-semibold text-red-400">
                {script.gameName}
              </span>
              <span aria-hidden="true" className="text-slate-600">
                ·
              </span>
              <span className={`font-semibold ${statusColor}`}>
                {t.library.status[script.status]}
              </span>
              <span aria-hidden="true" className="text-slate-600">
                ·
              </span>
              <span className="font-mono text-slate-400">
                v{script.version.replace(/^v/i, '')}
              </span>
              <span aria-hidden="true" className="text-slate-600">
                ·
              </span>
              <span className="font-mono tabular-nums text-slate-400">
                {formatCompactNumber(script.hits ?? 0)} {t.library.executions}
              </span>
            </div>

            <h3 className="truncate text-base font-bold text-white">{title}</h3>

            {description && (
              <p className="line-clamp-1 text-xs text-slate-400">{description}</p>
            )}
          </div>
        </div>

        <div className="flex shrink-0 items-center gap-2 sm:ps-4">
          <button
            type="button"
            onClick={handleCopyLoadstring}
            className="inline-flex flex-1 items-center justify-center gap-1.5 rounded-lg bg-red-600 px-4 py-2 text-xs font-bold text-white transition-colors hover:bg-red-500 whitespace-nowrap shrink-0 sm:flex-none cursor-pointer"
          >
            {copied ? (
              <Check className="h-3.5 w-3.5 shrink-0 text-white" aria-hidden="true" />
            ) : (
              <Copy className="h-3.5 w-3.5 shrink-0" aria-hidden="true" />
            )}
            <span>{copied ? t.library.copied : t.library.copyLoader}</span>
          </button>

          <button
            type="button"
            onClick={() => onInspectRaw(script)}
            className="inline-flex items-center justify-center gap-1 rounded-lg border border-slate-200/[0.1] bg-[#0B0E14] px-3.5 py-2 text-xs font-semibold text-slate-300 transition-colors hover:border-red-400/40 hover:text-white whitespace-nowrap shrink-0 cursor-pointer"
          >
            <span>{t.library.inspectRaw}</span>
          </button>
        </div>
      </article>
    );
  }

  return (
    <article className="haven-card haven-surface group flex flex-col overflow-hidden rounded-xl">
      {/* Precision 16:9 Studio Artwork Frame */}
      <div className="relative aspect-[16/9] w-full overflow-hidden bg-[#0B0E14]">
        <img
          src={coverSrc}
          alt={title}
          referrerPolicy="no-referrer"
          onError={() => setImgError(true)}
          className="h-full w-full object-cover transition-transform duration-500 ease-out group-hover:scale-[1.03]"
        />
        <div className="pointer-events-none absolute inset-0 bg-gradient-to-t from-[#111622] via-[#111622]/25 to-transparent" />
      </div>

      {/* Editorial Card Body */}
      <div className="flex flex-1 flex-col p-5 pt-3">
        {/* Clean Unboxed Metadata Line */}
        <div className="flex flex-wrap items-center gap-x-2 gap-y-0.5 text-xs">
          <span className="max-w-[180px] truncate font-semibold text-red-400">
            {script.gameName}
          </span>
          <span aria-hidden="true" className="text-slate-600">
            ·
          </span>
          <span className={`font-semibold ${statusColor}`}>
            {t.library.status[script.status]}
          </span>
          <span aria-hidden="true" className="text-slate-600">
            ·
          </span>
          <span className="font-mono text-slate-400">
            v{script.version.replace(/^v/i, '')}
          </span>
        </div>

        <h3 className="mt-2 line-clamp-1 text-lg font-bold tracking-tight text-white">
          {title}
        </h3>

        <p className="mt-1.5 line-clamp-2 min-h-[2.5rem] text-xs leading-relaxed text-slate-400">
          {description ||
            (isRtl
              ? `سكربت روبلوكس مخصص للعبة ${script.gameName} جاهز للتشغيل المباشر.`
              : `Curated Lua script for ${script.gameName}, ready to execute.`)}
        </p>

        {/* Monospace Loadstring Bar */}
        <div
          dir="ltr"
          className="mt-4 flex items-center justify-between gap-2 rounded-lg border border-slate-200/[0.08] bg-[#0B0E14] py-2 ps-3 pe-2"
        >
          <span
            className="min-w-0 flex-1 truncate font-mono text-[11px] text-slate-300"
            title={loadstring}
          >
            {loadstring.replace(/\n/g, ' ; ')}
          </span>
          <button
            type="button"
            onClick={handleCopyLoadstring}
            aria-label={`${t.library.copyLoader} — ${title}`}
            className="flex h-7 w-7 shrink-0 items-center justify-center rounded-md border border-slate-200/[0.08] bg-[#161C2C] text-slate-300 transition-colors hover:border-red-400/45 hover:text-white cursor-pointer"
          >
            {copied ? (
              <Check className="h-3.5 w-3.5 text-red-400" aria-hidden="true" />
            ) : (
              <Copy className="h-3.5 w-3.5" aria-hidden="true" />
            )}
          </button>
        </div>

        {/* Access & Runs Metadata */}
        <div className="mt-3.5 flex items-center justify-between gap-2 text-[11px] text-slate-400">
          <span className="inline-flex items-center gap-1.5 truncate">
            {protectionMode === 'keyed' ? (
              <KeyRound className="h-3.5 w-3.5 shrink-0 text-amber-400" aria-hidden="true" />
            ) : (
              <ShieldCheck className="h-3.5 w-3.5 shrink-0 text-red-400" aria-hidden="true" />
            )}
            <span className="truncate">{t.library.protection[protectionMode]}</span>
          </span>
          <span className="font-mono tabular-nums shrink-0 text-slate-400">
            {formatCompactNumber(script.hits ?? 0)} {t.library.executions}
          </span>
        </div>

        {/* Action Row */}
        <div className="mt-4 flex items-center gap-2 border-t border-slate-200/[0.07] pt-4">
          <button
            type="button"
            onClick={handleCopyLoadstring}
            className="inline-flex flex-1 items-center justify-center gap-1.5 rounded-lg bg-red-600 px-4 py-2 text-xs font-bold text-white transition-colors hover:bg-red-500 whitespace-nowrap cursor-pointer"
          >
            {copied ? (
              <Check className="h-3.5 w-3.5 shrink-0" aria-hidden="true" />
            ) : (
              <Copy className="h-3.5 w-3.5 shrink-0" aria-hidden="true" />
            )}
            <span>{copied ? t.library.copied : t.library.copyLoader}</span>
          </button>

          <button
            type="button"
            onClick={() => onInspectRaw(script)}
            className="inline-flex items-center justify-center gap-1 rounded-lg border border-slate-200/[0.1] bg-[#0B0E14] px-3.5 py-2 text-xs font-semibold text-slate-300 transition-colors hover:border-red-400/40 hover:text-white whitespace-nowrap shrink-0 cursor-pointer"
          >
            <span>{t.library.inspectRaw}</span>
            {isRtl ? (
              <ArrowUpLeft className="h-3.5 w-3.5" aria-hidden="true" />
            ) : (
              <ArrowUpRight className="h-3.5 w-3.5" aria-hidden="true" />
            )}
          </button>
        </div>
      </div>
    </article>
  );
}
