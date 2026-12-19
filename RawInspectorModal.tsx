import { Check, Copy, KeyRound, Link2, Lock, X } from 'lucide-react';
import { useEffect, useState } from 'react';
import { COPY, COVER_IMAGES, type Locale } from './i18n.ts';
import {
  buildLoadstring,
  buildRawUrl,
  formatCompactNumber,
  type ScriptItem,
} from './havenLogic.ts';

interface RawInspectorModalProps {
  script: ScriptItem | null;
  locale: Locale;
  origin: string;
  onClose: () => void;
}

export function RawInspectorModal({
  script,
  locale,
  origin,
  onClose,
}: RawInspectorModalProps) {
  const t = COPY[locale];
  const [copiedTarget, setCopiedTarget] = useState<'loadstring' | 'url' | null>(null);

  useEffect(() => {
    if (!script) return;
    const handleKey = (e: KeyboardEvent) => {
      if (e.key === 'Escape') onClose();
    };
    window.addEventListener('keydown', handleKey);
    return () => window.removeEventListener('keydown', handleKey);
  }, [script, onClose]);

  if (!script) return null;

  const title = locale === 'ar' ? script.title : script.titleEn || script.title;
  const description =
    locale === 'ar' ? script.description : script.descriptionEn || script.description;
  const protectionMode = script.protectionMode === 'keyed' ? 'keyed' : 'shield';
  const coverSrc =
    script.customCoverUrl?.trim() ||
    COVER_IMAGES[script.coverKey] ||
    COVER_IMAGES.universal;
  const loaderUrl = buildRawUrl(origin, script.slug, script.rawId);
  const loadstring = buildLoadstring(
    origin,
    script.slug,
    script.rawId,
    protectionMode
  );
  const placeIds = Array.isArray(script.allowedPlaceIds)
    ? script.allowedPlaceIds
    : [];

  const copyText = async (target: 'loadstring' | 'url', value: string) => {
    try {
      await navigator.clipboard.writeText(value);
    } catch {
      const ta = document.createElement('textarea');
      ta.value = value;
      document.body.appendChild(ta);
      ta.select();
      document.execCommand('copy');
      document.body.removeChild(ta);
    }
    setCopiedTarget(target);
    window.setTimeout(() => setCopiedTarget(null), 1800);
  };

  return (
    <div
      role="dialog"
      aria-modal="true"
      aria-labelledby="inspector-modal-title"
      className="fixed inset-0 z-50 flex items-center justify-center bg-slate-950/80 p-4 backdrop-blur-md"
      onClick={(e) => {
        if (e.target === e.currentTarget) onClose();
      }}
    >
      <div className="haven-surface-elevated w-full max-w-2xl overflow-hidden rounded-2xl">
        {/* Studio Cover Banner */}
        <div className="relative h-40 w-full overflow-hidden border-b border-slate-200/[0.08] bg-[#0B0E14] sm:h-48">
          <img
            src={coverSrc}
            alt=""
            referrerPolicy="no-referrer"
            className="h-full w-full object-cover object-center opacity-85"
          />
          <div className="absolute inset-0 bg-gradient-to-t from-[#141A28] via-[#141A28]/60 to-[#0B0E14]/35" />

          <button
            type="button"
            onClick={onClose}
            aria-label={t.modal.close}
            className="absolute top-4 end-4 flex h-8 w-8 items-center justify-center rounded-lg border border-slate-200/15 bg-[#0B0E14]/80 text-slate-300 backdrop-blur-md transition-colors hover:border-red-400/45 hover:text-white cursor-pointer"
          >
            <X className="h-4 w-4" aria-hidden="true" />
          </button>

          <div className="absolute inset-x-0 bottom-0 px-6 pb-5">
            <div className="flex flex-wrap items-center gap-x-2 text-xs">
              <span className="font-semibold text-red-400">{script.gameName}</span>
              <span aria-hidden="true" className="text-slate-500">
                ·
              </span>
              <span className="font-mono text-slate-200">
                v{script.version.replace(/^v/i, '')}
              </span>
              <span aria-hidden="true" className="text-slate-500">
                ·
              </span>
              <span className="font-mono tabular-nums text-slate-300">
                {formatCompactNumber(script.hits ?? 0)} {t.library.executions}
              </span>
            </div>
            <h2
              id="inspector-modal-title"
              className="mt-1 truncate text-xl font-bold tracking-tight text-white"
            >
              {title}
            </h2>
          </div>
        </div>

        <div className="max-h-[68vh] overflow-y-auto p-6 space-y-5">
          {description && (
            <p className="text-sm leading-relaxed text-slate-300">
              {description}
            </p>
          )}

          <div className="space-y-2.5">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <span className="text-xs font-semibold text-slate-200">
                {t.modal.loadstringLabel}
              </span>
              <div className="flex items-center gap-2">
                <button
                  type="button"
                  onClick={() => copyText('url', loaderUrl)}
                  className="inline-flex items-center gap-1.5 rounded-lg border border-slate-200/[0.1] bg-[#0B0E14] px-3 py-1.5 text-xs font-medium text-slate-300 transition-colors hover:border-red-400/45 hover:text-white whitespace-nowrap cursor-pointer"
                >
                  {copiedTarget === 'url' ? (
                    <Check className="h-3.5 w-3.5 text-red-400" aria-hidden="true" />
                  ) : (
                    <Link2 className="h-3.5 w-3.5 text-red-400" aria-hidden="true" />
                  )}
                  <span>
                    {copiedTarget === 'url' ? t.library.copied : t.library.copyRawUrl}
                  </span>
                </button>
                <button
                  type="button"
                  onClick={() => copyText('loadstring', loadstring)}
                  className="inline-flex items-center gap-1.5 rounded-lg bg-red-600 px-3.5 py-1.5 text-xs font-bold text-white transition-colors hover:bg-red-500 whitespace-nowrap cursor-pointer"
                >
                  {copiedTarget === 'loadstring' ? (
                    <Check className="h-3.5 w-3.5" aria-hidden="true" />
                  ) : (
                    <Copy className="h-3.5 w-3.5" aria-hidden="true" />
                  )}
                  <span>
                    {copiedTarget === 'loadstring'
                      ? t.library.copied
                      : t.library.copyLoader}
                  </span>
                </button>
              </div>
            </div>

            <pre
              dir="ltr"
              className="overflow-x-auto rounded-xl border border-slate-200/[0.08] bg-[#0B0E14] p-4 font-mono text-xs leading-relaxed text-red-300"
            >
              {loadstring}
            </pre>
          </div>

          {protectionMode === 'keyed' && (
            <div className="flex items-start gap-3 rounded-xl border border-amber-500/25 bg-amber-500/[0.06] p-4">
              <KeyRound
                className="mt-0.5 h-4 w-4 shrink-0 text-amber-400"
                aria-hidden="true"
              />
              <p className="text-xs leading-relaxed text-slate-200">
                {t.modal.keyRequiredNotice}
              </p>
            </div>
          )}

          {placeIds.length > 0 && (
            <div className="flex flex-wrap items-center gap-2 rounded-xl border border-slate-200/[0.08] bg-[#0B0E14] px-4 py-3 text-xs text-slate-400">
              <Lock className="h-3.5 w-3.5 shrink-0 text-red-400" aria-hidden="true" />
              <span>{t.modal.placeLockNotice}</span>
              <span dir="ltr" className="font-mono text-white">
                {placeIds.join(', ')}
              </span>
            </div>
          )}
        </div>
      </div>
    </div>
  );
}
