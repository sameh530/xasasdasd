import {
  AlertTriangle,
  Ban,
  Bell,
  Check,
  Copy,
  ExternalLink,
  Gamepad2,
  LogIn,
  MapPin,
  Megaphone,
  Power,
  Radio,
  Search,
  Send,
  ShieldBan,
  ShieldCheck,
  Terminal,
  Trash2,
  UserCheck,
  UserX,
  Users,
  X,
} from 'lucide-react';
import { Fragment, useEffect, useMemo, useRef, useState, type FormEvent } from 'react';
import type { Locale } from './i18n.ts';
import {
  buildRobloxJoinProtocolUrl,
  buildRobloxProfileUrl,
  buildRobloxTeleportLua,
  isPlayerSessionOnline,
  validateRobloxUserId,
  type BannedPlayerEntry,
  type PlayerSessionEntry,
  type ScriptItem,
  type SuspiciousPlayerEntry,
} from './havenLogic.ts';

interface PlayersControlPanelProps {
  locale: Locale;
  adminFetch: (input: string, init?: RequestInit) => Promise<Response>;
  scripts: ScriptItem[];
  sessions: PlayerSessionEntry[];
  bans: BannedPlayerEntry[];
  suspicious: SuspiciousPlayerEntry[];
  recentSessionIds: Set<string>;
  recentSuspiciousIds: Set<string>;
  streamConnected: boolean;
  copiedKey: string | null;
  onCopy: (text: string, id: string) => void;
  onRefreshSilent: () => Promise<void>;
}

type SessionFilter = 'all' | 'online' | 'suspicious' | 'offline' | 'banned';

function formatSuspiciousReason(reason: string, isAr: boolean): string {
  const r = (reason || '').toLowerCase();
  if (r.includes('loadstring')) {
    return isAr
      ? 'محاولة التلاعب بدالة loadstring لاستخراج السكربت'
      : 'loadstring tampering / extraction attempt';
  }
  if (r.includes('spy') || r.includes('dump') || r.includes('gui')) {
    return isAr
      ? 'تشغيل أداة استخراج أو تجسس أثناء استخدام السكربت'
      : 'Extraction / spy tool detected during runtime';
  }
  if (r.includes('hook') || r.includes('tamper') || r.includes('integrity')) {
    return isAr
      ? 'محاولة تعديل بيئة التشغيل أو اعتراض الكود'
      : 'Runtime hook or integrity tampering detected';
  }
  return (
    reason ||
    (isAr ? 'محاولة مشبوهة لاستخراج السكربت' : 'Suspicious script extraction attempt')
  );
}

function formatShortTime(iso: string, locale: Locale): string {
  try {
    return new Date(iso).toLocaleString(locale === 'ar' ? 'ar-SA' : 'en-US', {
      month: 'short',
      day: 'numeric',
      hour: '2-digit',
      minute: '2-digit',
      second: '2-digit',
    });
  } catch {
    return iso;
  }
}

export function PlayersControlPanel({
  locale,
  adminFetch,
  scripts,
  sessions,
  bans,
  suspicious,
  recentSessionIds,
  recentSuspiciousIds,
  streamConnected,
  copiedKey,
  onCopy,
  onRefreshSilent,
}: PlayersControlPanelProps) {
  const isAr = locale === 'ar';

  const [sessionFilter, setSessionFilter] = useState<SessionFilter>('all');
  const [search, setSearch] = useState('');
  const [nowTick, setNowTick] = useState(() => Date.now());
  const [busyId, setBusyId] = useState<string | null>(null);
  const [feedback, setFeedback] = useState<{
    type: 'success' | 'error';
    text: string;
  } | null>(null);

  // Inline Notify panel per session row
  const [notifyingSessionId, setNotifyingSessionId] = useState<string | null>(null);
  const [notifyTitleInput, setNotifyTitleInput] = useState('Haven hub');
  const [notifyMessageInput, setNotifyMessageInput] = useState('');

  // Inline Kick panel per session row
  const [kickingSessionId, setKickingSessionId] = useState<string | null>(null);
  const [kickReasonInput, setKickReasonInput] = useState('');

  // Inline Ban panel per session row
  const [banningSessionId, setBanningSessionId] = useState<string | null>(null);
  const [banScopeInput, setBanScopeInput] = useState<string>('all');
  const [banReasonInput, setBanReasonInput] = useState('');

  // In-Game Broadcast Form Drawer
  const [broadcastOpen, setBroadcastOpen] = useState(false);
  const [broadcastScope, setBroadcastScope] = useState<string>('all');
  const [broadcastTitle, setBroadcastTitle] = useState('Haven hub');
  const [broadcastMessage, setBroadcastMessage] = useState('');
  const [submittingBroadcast, setSubmittingBroadcast] = useState(false);

  // Manual Ban Form Drawer
  const [manualBanOpen, setManualBanOpen] = useState(false);
  const [manualUserId, setManualUserId] = useState('');
  const [manualUsername, setManualUsername] = useState('');
  const [manualScriptId, setManualScriptId] = useState('all');
  const [manualReason, setManualReason] = useState('');
  const [submittingManualBan, setSubmittingManualBan] = useState(false);

  // Cached Roblox Avatars
  const [avatarMap, setAvatarMap] = useState<Record<string, string | null>>({});
  const requestedAvatarIdsRef = useRef<Set<string>>(new Set());

  useEffect(() => {
    const id = window.setInterval(() => setNowTick(Date.now()), 10_000);
    return () => window.clearInterval(id);
  }, []);

  useEffect(() => {
    const missing: string[] = [];
    const collect = (uid: string | undefined) => {
      const clean = String(uid || '').trim();
      if (
        validateRobloxUserId(clean) &&
        clean !== '0' &&
        !requestedAvatarIdsRef.current.has(clean)
      ) {
        requestedAvatarIdsRef.current.add(clean);
        missing.push(clean);
      }
    };
    for (const s of sessions) collect(s.robloxUserId);
    for (const sus of suspicious) collect(sus.robloxUserId);
    for (const b of bans) collect(b.robloxUserId);

    if (missing.length === 0) return;

    let cancelled = false;
    void (async () => {
      for (let i = 0; i < missing.length; i += 50) {
        const chunk = missing.slice(i, i + 50);
        try {
          const res = await adminFetch(
            `/api/admin/roblox-avatars?ids=${encodeURIComponent(chunk.join(','))}`
          );
          if (!res.ok || cancelled) continue;
          const data = (await res.json().catch(() => ({}))) as {
            avatars?: Record<string, string | null>;
          };
          if (data.avatars && !cancelled) {
            setAvatarMap((prev) => ({ ...prev, ...data.avatars }));
          }
        } catch {
          // Non-fatal: initials fallback remains rendered
        }
      }
    })();

    return () => {
      cancelled = true;
    };
  }, [sessions, suspicious, bans, adminFetch]);

  const scriptTitleMap = useMemo(() => {
    const map = new Map<string, string>();
    for (const s of scripts) {
      map.set(s.id, isAr ? s.title : s.titleEn || s.title);
    }
    return map;
  }, [scripts, isAr]);

  const findMatchingBan = (session: PlayerSessionEntry): BannedPlayerEntry | undefined => {
    return bans.find(
      (b) =>
        (b.scriptId === 'all' || b.scriptId === session.scriptId) &&
        session.robloxUserId !== '0' &&
        b.robloxUserId === session.robloxUserId
    );
  };

  const onlineCount = useMemo(
    () =>
      sessions.filter(
        (s) => !findMatchingBan(s) && isPlayerSessionOnline(s, nowTick)
      ).length,
    // eslint-disable-next-line react-hooks/exhaustive-deps
    [sessions, bans, nowTick]
  );

  const filteredSessions = useMemo(() => {
    const q = search.trim().toLowerCase();
    return sessions.filter((s) => {
      const banMatch = findMatchingBan(s);
      const isBanned = Boolean(banMatch) || s.status === 'banned';
      const isSuspicious = s.status === 'suspicious';
      const isOnline = !isBanned && !isSuspicious && isPlayerSessionOnline(s, nowTick);

      if (sessionFilter === 'online' && !isOnline) return false;
      if (sessionFilter === 'suspicious' && !isSuspicious) return false;
      if (sessionFilter === 'offline' && (isOnline || isBanned || isSuspicious)) return false;
      if (sessionFilter === 'banned' && !isBanned) return false;

      if (!q) return true;
      return (
        s.username.toLowerCase().includes(q) ||
        s.displayName.toLowerCase().includes(q) ||
        s.robloxUserId.toLowerCase().includes(q) ||
        s.scriptTitle.toLowerCase().includes(q) ||
        s.gameName.toLowerCase().includes(q) ||
        s.placeId.toLowerCase().includes(q) ||
        s.jobId.toLowerCase().includes(q) ||
        s.executor.toLowerCase().includes(q) ||
        (s.keyPreview || '').toLowerCase().includes(q)
      );
    });
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [sessions, bans, sessionFilter, search, nowTick]);

  const showToast = (type: 'success' | 'error', text: string) => {
    setFeedback({ type, text });
    window.setTimeout(() => {
      setFeedback((prev) => (prev?.text === text ? null : prev));
    }, 4500);
  };

  const openNotifyBar = (session: PlayerSessionEntry) => {
    setKickingSessionId(null);
    setBanningSessionId(null);
    if (notifyingSessionId === session.id) {
      setNotifyingSessionId(null);
      return;
    }
    setNotifyingSessionId(session.id);
    setNotifyTitleInput('Haven hub');
    setNotifyMessageInput('');
  };

  const openKickBar = (session: PlayerSessionEntry) => {
    setNotifyingSessionId(null);
    setBanningSessionId(null);
    if (kickingSessionId === session.id) {
      setKickingSessionId(null);
      return;
    }
    setKickingSessionId(session.id);
    setKickReasonInput(
      isAr ? 'تم إيقاف الجلسة من قبل الإدارة' : 'Session stopped by administrator'
    );
  };

  const openBanBar = (session: PlayerSessionEntry) => {
    setNotifyingSessionId(null);
    setKickingSessionId(null);
    if (banningSessionId === session.id) {
      setBanningSessionId(null);
      return;
    }
    setBanningSessionId(session.id);
    setBanScopeInput('all');
    setBanReasonInput(
      isAr ? 'تم حظر الحساب من استخدام السكربتات' : 'Banned from scripts by administrator'
    );
  };

  const handleSendPlayerNotify = async (session: PlayerSessionEntry) => {
    const cleanMsg = notifyMessageInput.trim();
    if (!cleanMsg) {
      showToast(
        'error',
        isAr ? 'يرجى كتابة نص الرسالة أولاً.' : 'Please enter a notification message.'
      );
      return;
    }
    setBusyId(session.id);
    try {
      const res = await adminFetch(`/api/admin/sessions/${session.id}/notify`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          title: notifyTitleInput.trim() || 'Haven hub',
          message: cleanMsg,
        }),
      });
      const data = await res.json().catch(() => ({}));
      if (!res.ok) {
        showToast(
          'error',
          data.error || (isAr ? 'فشل إرسال الإشعار.' : 'Failed to send notification.')
        );
        return;
      }
      setNotifyingSessionId(null);
      setNotifyMessageInput('');
      showToast(
        'success',
        data.deliveredLive
          ? isAr
            ? `تم إظهار الإشعار فوراً على شاشة ${session.username || session.robloxUserId} داخل اللعبة.`
            : `In-game notification delivered live to ${session.username || session.robloxUserId}.`
          : isAr
          ? `تم وضع الإشعار في قائمة الانتظار وسيظهر لـ ${session.username || session.robloxUserId} فور نبضة الاتصال القادمة.`
          : `Notification queued for ${session.username || session.robloxUserId} on next heartbeat.`
      );
    } catch {
      showToast('error', isAr ? 'خطأ في الاتصال بالخادم.' : 'Network error.');
    } finally {
      setBusyId(null);
    }
  };

  const handleBroadcastSubmit = async (e: FormEvent) => {
    e.preventDefault();
    const cleanMsg = broadcastMessage.trim();
    if (!cleanMsg) {
      showToast(
        'error',
        isAr ? 'يرجى كتابة نص رسالة التنبيه.' : 'Please enter a broadcast message.'
      );
      return;
    }
    setSubmittingBroadcast(true);
    try {
      const res = await adminFetch('/api/admin/broadcast', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          scriptId: broadcastScope,
          title: broadcastTitle.trim() || 'Haven hub',
          message: cleanMsg,
        }),
      });
      const data = await res.json().catch(() => ({}));
      if (!res.ok) {
        showToast(
          'error',
          data.error || (isAr ? 'تعذّر إرسال البث المباشر.' : 'Failed to send broadcast.')
        );
        return;
      }
      const total = Number(data.totalTargeted ?? 0);
      setBroadcastMessage('');
      setBroadcastOpen(false);
      showToast(
        'success',
        isAr
          ? total > 0
            ? `تم إرسال الإشعار داخل اللعبة إلى ${total} لاعب متصل حالياً دون طردهم.`
            : 'تم تسجيل الإشعار، لا يوجد لاعبون متصلون في النطاق المحدد حالياً.'
          : total > 0
          ? `Broadcast sent in-game to ${total} connected player(s) without kicking.`
          : 'Broadcast sent — no online players matched the selected scope right now.'
      );
    } catch {
      showToast('error', isAr ? 'خطأ في الاتصال بالخادم.' : 'Network error.');
    } finally {
      setSubmittingBroadcast(false);
    }
  };

  const renderRobloxAvatar = (
    robloxUserId: string,
    label: string,
    sizeClass = 'h-9 w-9'
  ) => {
    const avatarUrl = avatarMap[robloxUserId];
    const profileUrl = buildRobloxProfileUrl(robloxUserId);
    const initials = (label || 'R').trim().slice(0, 2).toUpperCase();
    const content = avatarUrl ? (
      <img
        src={avatarUrl}
        alt={label}
        loading="lazy"
        referrerPolicy="no-referrer"
        onError={() =>
          setAvatarMap((prev) => ({
            ...prev,
            [robloxUserId]: null,
          }))
        }
        className={`${sizeClass} shrink-0 rounded-lg border border-slate-200/15 bg-[#0B0E14] object-cover`}
      />
    ) : (
      <div
        aria-hidden="true"
        className={`${sizeClass} flex shrink-0 items-center justify-center rounded-lg border border-slate-200/10 bg-[#161C2C] font-mono text-[11px] font-bold text-slate-300`}
      >
        {initials}
      </div>
    );

    if (profileUrl) {
      return (
        <a
          href={profileUrl}
          target="_blank"
          rel="noopener noreferrer"
          title={isAr ? 'فتح ملف روبلوكس' : 'Open Roblox Profile'}
          className="shrink-0 transition-opacity hover:opacity-85"
        >
          {content}
        </a>
      );
    }
    return content;
  };

  const handleConfirmKick = async (session: PlayerSessionEntry) => {
    setBusyId(session.id);
    try {
      const res = await adminFetch(`/api/admin/sessions/${session.id}/kick`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          reason:
            kickReasonInput.trim() ||
            (isAr ? 'تم إيقاف الجلسة من قبل الإدارة' : 'Session stopped by administrator'),
        }),
      });
      if (!res.ok) {
        const data = await res.json().catch(() => ({}));
        showToast(
          'error',
          data.error || (isAr ? 'فشل إرسال أمر الإيقاف.' : 'Failed to stop session.')
        );
        return;
      }
      setKickingSessionId(null);
      await onRefreshSilent();
      showToast(
        'success',
        isAr
          ? `تم إرسال أمر طرد وإيقاف الجلسة للحساب ${session.username || session.robloxUserId}.`
          : `Stop/kick command issued for ${session.username || session.robloxUserId}.`
      );
    } catch {
      showToast('error', isAr ? 'خطأ في الاتصال بالخادم.' : 'Network error.');
    } finally {
      setBusyId(null);
    }
  };

  const handleConfirmBanSession = async (session: PlayerSessionEntry) => {
    setBusyId(session.id);
    try {
      const res = await adminFetch('/api/admin/bans', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          sessionId: session.id,
          scriptId: banScopeInput,
          reason:
            banReasonInput.trim() ||
            (isAr ? 'تم حظر الحساب من السكربتات' : 'Banned from scripts'),
        }),
      });
      if (!res.ok) {
        const data = await res.json().catch(() => ({}));
        showToast(
          'error',
          data.error || (isAr ? 'فشل حظر الحساب.' : 'Failed to ban player.')
        );
        return;
      }
      setBanningSessionId(null);
      await onRefreshSilent();
      showToast(
        'success',
        isAr
          ? `تم حظر الحساب ${session.username || session.robloxUserId} وإيقاف جلسته فوراً.`
          : `Banned ${session.username || session.robloxUserId} and terminated session.`
      );
    } catch {
      showToast('error', isAr ? 'خطأ في الاتصال بالخادم.' : 'Network error.');
    } finally {
      setBusyId(null);
    }
  };

  const handleDeleteSession = async (session: PlayerSessionEntry) => {
    setBusyId(session.id);
    try {
      const res = await adminFetch(`/api/admin/sessions/${session.id}`, {
        method: 'DELETE',
      });
      if (res.ok) {
        await onRefreshSilent();
      }
    } finally {
      setBusyId(null);
    }
  };

  const handleManualBanSubmit = async (e: FormEvent) => {
    e.preventDefault();
    const cleanedId = manualUserId.trim();
    if (!validateRobloxUserId(cleanedId) || cleanedId === '0') {
      showToast(
        'error',
        isAr
          ? 'يرجى إدخال معرّف حساب روبلوكس صحيح (أرقام فقط).'
          : 'Please enter a valid numeric Roblox User ID.'
      );
      return;
    }

    setSubmittingManualBan(true);
    try {
      const res = await adminFetch('/api/admin/bans', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          robloxUserId: cleanedId,
          username: manualUsername.trim(),
          displayName: manualUsername.trim(),
          scriptId: manualScriptId,
          reason:
            manualReason.trim() ||
            (isAr ? 'تم الحظر بواسطة الإدارة' : 'Banned by administrator'),
        }),
      });
      const data = await res.json().catch(() => ({}));
      if (!res.ok) {
        showToast(
          'error',
          data.error || (isAr ? 'تعذّر تنفيذ الحظر.' : 'Could not ban player.')
        );
        return;
      }
      setManualUserId('');
      setManualUsername('');
      setManualReason('');
      setManualScriptId('all');
      setManualBanOpen(false);
      await onRefreshSilent();
      showToast(
        'success',
        isAr
          ? `تم حظر حساب روبلوكس (${cleanedId}) بنجاح.`
          : `Roblox User ID ${cleanedId} has been banned.`
      );
    } catch {
      showToast('error', isAr ? 'خطأ في الاتصال بالخادم.' : 'Network error.');
    } finally {
      setSubmittingManualBan(false);
    }
  };

  const handleUnban = async (ban: BannedPlayerEntry) => {
    setBusyId(ban.id);
    try {
      const res = await adminFetch(`/api/admin/bans/${ban.id}`, {
        method: 'DELETE',
      });
      if (res.ok) {
        await onRefreshSilent();
        showToast(
          'success',
          isAr
            ? `تم رفع الحظر عن الحساب ${ban.username || ban.robloxUserId}.`
            : `Unbanned ${ban.username || ban.robloxUserId}.`
        );
      }
    } finally {
      setBusyId(null);
    }
  };

  const handleBanSuspicious = async (entry: SuspiciousPlayerEntry) => {
    setBusyId(entry.id);
    try {
      const res = await adminFetch('/api/admin/bans', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          robloxUserId: entry.robloxUserId,
          username: entry.username,
          displayName: entry.displayName || entry.username,
          scriptId: 'all',
          reason: isAr
            ? 'محاولة استخراج السكربت (حساب مشبوه)'
            : 'Script extraction attempt (suspicious account)',
        }),
      });
      if (!res.ok) {
        const data = await res.json().catch(() => ({}));
        showToast(
          'error',
          data.error || (isAr ? 'تعذّر حظر الحساب.' : 'Failed to ban suspicious account.')
        );
        return;
      }
      await onRefreshSilent();
      showToast(
        'success',
        isAr
          ? `تم حظر الحساب المشبوه ${entry.username || entry.robloxUserId} من جميع السكربتات فوراً.`
          : `Suspicious account ${entry.username || entry.robloxUserId} banned immediately.`
      );
    } catch {
      showToast('error', isAr ? 'خطأ في الاتصال بالخادم.' : 'Network error.');
    } finally {
      setBusyId(null);
    }
  };

  const handleDismissSuspicious = async (id: string) => {
    setBusyId(id);
    try {
      const res = await adminFetch(`/api/admin/suspicious/${id}`, {
        method: 'DELETE',
      });
      if (res.ok) {
        await onRefreshSilent();
      }
    } finally {
      setBusyId(null);
    }
  };

  const handleClearAllSuspicious = async () => {
    setBusyId('clear-all-suspicious');
    try {
      const res = await adminFetch('/api/admin/suspicious', {
        method: 'DELETE',
      });
      if (res.ok) {
        await onRefreshSilent();
        showToast(
          'success',
          isAr ? 'تم مسح قائمة الحسابات المشبوهة.' : 'Cleared suspicious accounts list.'
        );
      }
    } finally {
      setBusyId(null);
    }
  };

  const filterLabels: Record<SessionFilter, string> = isAr
    ? {
        all: 'الكل',
        online: 'متصل الآن',
        suspicious: 'مشبوه',
        offline: 'غير متصل',
        banned: 'محظور',
      }
    : {
        all: 'All',
        online: 'Online Now',
        suspicious: 'Suspicious',
        offline: 'Offline',
        banned: 'Banned',
      };

  return (
    <div className="space-y-6">
      {/* Live Players & Sessions Command Surface */}
      <section className="haven-surface overflow-hidden rounded-xl">
        {/* Header */}
        <div className="flex flex-col gap-4 border-b border-slate-200/[0.08] px-6 py-5 lg:flex-row lg:items-center lg:justify-between">
          <div>
            <div className="flex flex-wrap items-center gap-3">
              <h2 className="flex items-center gap-2 text-base font-bold text-white">
                <Users className="h-4 w-4 text-red-400" aria-hidden="true" />
                <span>
                  {isAr ? 'مستخدمو السكربتات والجلسات المباشرة' : 'Live Players & Sessions Control'}
                </span>
              </h2>
              <span className="inline-flex items-center gap-1.5 text-xs font-semibold text-emerald-400 tabular-nums">
                {streamConnected ? (
                  <span className="h-2 w-2 rounded-full bg-emerald-400 animate-pulse" />
                ) : (
                  <Radio className="h-3.5 w-3.5 text-amber-400" aria-hidden="true" />
                )}
                <span>
                  {isAr ? `${onlineCount} متصل الآن` : `${onlineCount} online now`}
                </span>
              </span>
            </div>
            <p className="mt-1 text-xs leading-relaxed text-slate-400">
              {isAr
                ? 'تحكم لحظي بكل لاعب متصل: إرسال إشعار داخل اللعبة، الانضمام للسيرفر، الطرد الفوري، أو الحظر الشامل.'
                : 'Real-time control over connected players: send in-game notices, join their server, kick, or ban immediately.'}
            </p>
          </div>

          <div className="flex flex-wrap items-center gap-2 shrink-0">
            <button
              type="button"
              onClick={() => {
                setManualBanOpen(false);
                setBroadcastOpen((v) => !v);
              }}
              className={`inline-flex items-center gap-1.5 rounded-lg border px-3.5 py-2 text-xs font-semibold transition-colors whitespace-nowrap cursor-pointer ${
                broadcastOpen
                  ? 'border-red-400/60 bg-red-600/20 text-red-200'
                  : 'border-red-500/35 bg-red-600/15 text-red-300 hover:border-red-400/60 hover:bg-red-600/25'
              }`}
            >
              <Megaphone className="h-3.5 w-3.5 shrink-0" aria-hidden="true" />
              <span>{isAr ? 'إشعار للجميع داخل اللعبة' : 'In-Game Broadcast'}</span>
            </button>
            <button
              type="button"
              onClick={() => {
                setBroadcastOpen(false);
                setManualBanOpen((v) => !v);
              }}
              className={`inline-flex items-center gap-1.5 rounded-lg border px-3.5 py-2 text-xs font-semibold transition-colors whitespace-nowrap cursor-pointer ${
                manualBanOpen
                  ? 'border-rose-500/55 bg-rose-500/15 text-rose-200'
                  : 'border-slate-200/[0.1] bg-[#0B0E14] text-slate-200 hover:border-rose-500/45 hover:text-rose-300'
              }`}
            >
              <Ban className="h-3.5 w-3.5 shrink-0" aria-hidden="true" />
              <span>{isAr ? 'حظر حساب يدوياً' : 'Manual Ban'}</span>
            </button>
          </div>
        </div>

        {/* Summary Metrics Strip */}
        <div className="grid grid-cols-2 divide-x divide-slate-200/[0.07] rtl:divide-x-reverse border-b border-slate-200/[0.08] bg-[#0E131E] sm:grid-cols-4">
          <div className="px-6 py-3.5">
            <p className="text-[11px] font-medium text-slate-400">
              {isAr ? 'يستعمل السكربت الآن' : 'Active Right Now'}
            </p>
            <p className="mt-1 font-mono text-xl font-bold tabular-nums text-emerald-400">
              {onlineCount}
            </p>
          </div>
          <div className="px-6 py-3.5">
            <p className="text-[11px] font-medium text-slate-400">
              {isAr ? 'إجمالي الجلسات المسجلة' : 'Tracked Sessions'}
            </p>
            <p className="mt-1 font-mono text-xl font-bold tabular-nums text-white">
              {sessions.length}
            </p>
          </div>
          <div className="px-6 py-3.5">
            <p className="text-[11px] font-medium text-slate-400">
              {isAr ? 'الحسابات المشبوهة' : 'Suspicious Accounts'}
            </p>
            <p
              className={`mt-1 font-mono text-xl font-bold tabular-nums ${
                suspicious.length > 0 ? 'text-amber-400' : 'text-slate-500'
              }`}
            >
              {suspicious.length}
            </p>
          </div>
          <div className="px-6 py-3.5">
            <p className="text-[11px] font-medium text-slate-400">
              {isAr ? 'الحسابات المحظورة' : 'Banned Accounts'}
            </p>
            <p className="mt-1 font-mono text-xl font-bold tabular-nums text-rose-400">
              {bans.length}
            </p>
          </div>
        </div>

        {/* Inline Feedback Banner */}
        {feedback && (
          <div
            role="status"
            className={`mx-6 mt-4 flex items-center justify-between rounded-lg border px-4 py-2.5 text-xs ${
              feedback.type === 'success'
                ? 'border-red-500/35 bg-red-500/10 text-red-200'
                : 'border-rose-500/35 bg-rose-500/10 text-rose-200'
            }`}
          >
            <span>{feedback.text}</span>
            <button
              type="button"
              onClick={() => setFeedback(null)}
              className="text-current opacity-70 hover:opacity-100 cursor-pointer"
              aria-label="Dismiss"
            >
              <X className="h-3.5 w-3.5" />
            </button>
          </div>
        )}

        {/* In-Game Broadcast Form Drawer */}
        {broadcastOpen && (
          <form
            onSubmit={handleBroadcastSubmit}
            className="mx-6 mt-4 rounded-xl border border-red-500/30 bg-[#0E131E] p-4 space-y-3"
          >
            <div className="flex items-center justify-between">
              <p className="flex items-center gap-1.5 text-xs font-bold text-red-300">
                <Megaphone className="h-3.5 w-3.5" aria-hidden="true" />
                <span>
                  {isAr
                    ? 'إرسال إشعار مباشر على شاشة اللاعبين داخل اللعبة (دون طردهم)'
                    : 'Broadcast In-Game Notification to Connected Players (No Kick)'}
                </span>
              </p>
              <button
                type="button"
                onClick={() => setBroadcastOpen(false)}
                className="text-slate-400 hover:text-white cursor-pointer"
                aria-label="Close"
              >
                <X className="h-3.5 w-3.5" />
              </button>
            </div>

            <div className="grid gap-3 sm:grid-cols-2 lg:grid-cols-4">
              <select
                value={broadcastScope}
                onChange={(e) => setBroadcastScope(e.target.value)}
                aria-label={isAr ? 'نطاق الإشعار' : 'Broadcast Scope'}
                className="rounded-lg border border-slate-200/[0.1] bg-[#0B0E14] px-3 py-2 text-xs text-white focus:border-red-400 focus:outline-none"
              >
                <option value="all">
                  {isAr
                    ? `جميع المتصلين الآن (${onlineCount})`
                    : `All Connected Players (${onlineCount})`}
                </option>
                {scripts.map((s) => (
                  <option key={s.id} value={s.id}>
                    {isAr ? s.title : s.titleEn || s.title}
                  </option>
                ))}
              </select>
              <input
                type="text"
                maxLength={60}
                value={broadcastTitle}
                onChange={(e) => setBroadcastTitle(e.target.value)}
                placeholder={isAr ? 'عنوان الإشعار (مثلاً: Haven hub)' : 'Notification Title'}
                className="rounded-lg border border-slate-200/[0.1] bg-[#0B0E14] px-3 py-2 text-xs text-white placeholder:text-slate-500 focus:border-red-400 focus:outline-none"
              />
              <input
                type="text"
                required
                maxLength={240}
                value={broadcastMessage}
                onChange={(e) => setBroadcastMessage(e.target.value)}
                placeholder={
                  isAr
                    ? 'نص الرسالة (مثلاً: يوجد تحديث جديد خلال 5 دقائق...)'
                    : 'Message (e.g. New update deploying in 5 minutes...)'
                }
                className="sm:col-span-2 rounded-lg border border-slate-200/[0.1] bg-[#0B0E14] px-3 py-2 text-xs text-white placeholder:text-slate-500 focus:border-red-400 focus:outline-none"
              />
            </div>

            <div className="flex items-center justify-between gap-3">
              <p className="text-[11px] text-slate-400">
                {isAr
                  ? 'تظهر الرسالة فوراً كإشعار أنيق على شاشة اللعبة دون إيقاف السكربت.'
                  : 'Displays instantly as a floating in-game toast without interrupting the script.'}
              </p>
              <button
                type="submit"
                disabled={submittingBroadcast}
                className="inline-flex items-center gap-1.5 rounded-lg bg-red-600 px-4 py-1.5 text-xs font-bold text-white transition-colors hover:bg-red-500 disabled:opacity-50 whitespace-nowrap cursor-pointer"
              >
                <Send className="h-3.5 w-3.5" aria-hidden="true" />
                <span>
                  {submittingBroadcast
                    ? isAr
                      ? 'جارٍ الإرسال...'
                      : 'Sending...'
                    : isAr
                    ? 'إرسال الإشعار الآن'
                    : 'Send Broadcast Now'}
                </span>
              </button>
            </div>
          </form>
        )}

        {/* Manual Ban Form Drawer */}
        {manualBanOpen && (
          <form
            onSubmit={handleManualBanSubmit}
            className="mx-6 mt-4 rounded-xl border border-rose-500/30 bg-[#0E131E] p-4 space-y-3"
          >
            <div className="flex items-center justify-between">
              <p className="flex items-center gap-1.5 text-xs font-bold text-rose-300">
                <ShieldBan className="h-3.5 w-3.5" aria-hidden="true" />
                <span>
                  {isAr
                    ? 'حظر حساب روبلوكس يدوياً عبر الآيدي (User ID)'
                    : 'Manually Ban Roblox Account by User ID'}
                </span>
              </p>
              <button
                type="button"
                onClick={() => setManualBanOpen(false)}
                className="text-slate-400 hover:text-white cursor-pointer"
                aria-label="Close"
              >
                <X className="h-3.5 w-3.5" />
              </button>
            </div>

            <div className="grid gap-3 sm:grid-cols-2 lg:grid-cols-4">
              <input
                type="text"
                dir="ltr"
                required
                value={manualUserId}
                onChange={(e) => setManualUserId(e.target.value)}
                placeholder={isAr ? 'Roblox User ID (مثال: 12345678)' : 'Roblox User ID'}
                className="rounded-lg border border-slate-200/[0.1] bg-[#0B0E14] px-3 py-2 font-mono text-xs text-white placeholder:text-slate-500 focus:border-rose-400 focus:outline-none"
              />
              <input
                type="text"
                value={manualUsername}
                onChange={(e) => setManualUsername(e.target.value)}
                placeholder={isAr ? 'اسم الحساب (اختياري)' : 'Username (optional)'}
                className="rounded-lg border border-slate-200/[0.1] bg-[#0B0E14] px-3 py-2 text-xs text-white placeholder:text-slate-500 focus:border-rose-400 focus:outline-none"
              />
              <select
                value={manualScriptId}
                onChange={(e) => setManualScriptId(e.target.value)}
                className="rounded-lg border border-slate-200/[0.1] bg-[#0B0E14] px-3 py-2 text-xs text-white focus:border-rose-400 focus:outline-none"
              >
                <option value="all">
                  {isAr ? 'جميع السكربتات (حظر شامل)' : 'All Scripts (Global Ban)'}
                </option>
                {scripts.map((s) => (
                  <option key={s.id} value={s.id}>
                    {isAr ? s.title : s.titleEn || s.title}
                  </option>
                ))}
              </select>
              <input
                type="text"
                value={manualReason}
                onChange={(e) => setManualReason(e.target.value)}
                placeholder={isAr ? 'سبب الحظر...' : 'Ban reason...'}
                className="rounded-lg border border-slate-200/[0.1] bg-[#0B0E14] px-3 py-2 text-xs text-white placeholder:text-slate-500 focus:border-rose-400 focus:outline-none"
              />
            </div>

            <div className="flex justify-end">
              <button
                type="submit"
                disabled={submittingManualBan}
                className="inline-flex items-center gap-1.5 rounded-lg bg-rose-600 px-4 py-1.5 text-xs font-bold text-white transition-colors hover:bg-rose-500 disabled:opacity-50 whitespace-nowrap cursor-pointer"
              >
                <Ban className="h-3.5 w-3.5" aria-hidden="true" />
                <span>
                  {submittingManualBan
                    ? isAr
                      ? 'جارٍ الحظر...'
                      : 'Banning...'
                    : isAr
                    ? 'تنفيذ الحظر فوراً'
                    : 'Apply Ban Now'}
                </span>
              </button>
            </div>
          </form>
        )}

        {/* Filter & Search Bar */}
        <div className="flex flex-col gap-3 border-b border-slate-200/[0.08] px-6 py-3.5 sm:flex-row sm:items-center sm:justify-between">
          <div className="flex flex-wrap items-center rounded-lg border border-slate-200/[0.08] bg-[#0B0E14] p-0.5">
            {(['all', 'online', 'suspicious', 'offline', 'banned'] as SessionFilter[]).map((mode) => (
              <button
                key={mode}
                type="button"
                onClick={() => setSessionFilter(mode)}
                className={`rounded-md px-3 py-1.5 text-xs font-semibold transition-colors whitespace-nowrap cursor-pointer ${
                  sessionFilter === mode
                    ? 'bg-red-600 text-white'
                    : 'text-slate-400 hover:text-white'
                }`}
              >
                {filterLabels[mode]}
              </button>
            ))}
          </div>

          <div className="relative w-full sm:w-72">
            <Search
              className="pointer-events-none absolute top-1/2 start-3 h-3.5 w-3.5 -translate-y-1/2 text-slate-500"
              aria-hidden="true"
            />
            <input
              type="text"
              value={search}
              onChange={(e) => setSearch(e.target.value)}
              placeholder={
                isAr
                  ? 'ابحث بالاسم، الآيدي، الماب، المشغّل...'
                  : 'Search username, ID, map, executor...'
              }
              aria-label={isAr ? 'بحث في الجلسات' : 'Search player sessions'}
              className="w-full rounded-lg border border-slate-200/[0.09] bg-[#0B0E14] py-1.5 ps-8 pe-3 text-xs text-white placeholder:text-slate-500 focus:border-red-400 focus:outline-none"
            />
          </div>
        </div>

        {/* Sessions Table */}
        <div className="overflow-x-auto">
          <table className="w-full border-collapse text-sm">
            <thead>
              <tr className="border-b border-slate-200/[0.08] bg-[#0E131E]/60 text-xs font-semibold text-slate-400">
                <th className="px-6 py-3 text-start">
                  {isAr ? 'حساب روبلوكس والآيدي' : 'Roblox Account & ID'}
                </th>
                <th className="px-6 py-3 text-start">
                  {isAr ? 'الحالة المباشرة' : 'Live Status'}
                </th>
                <th className="px-6 py-3 text-start">
                  {isAr ? 'السكربت والماب' : 'Script & Server'}
                </th>
                <th className="px-6 py-3 text-start">
                  {isAr ? 'المشغّل وآخر نشاط' : 'Executor & Activity'}
                </th>
                <th className="px-6 py-3 text-end">
                  {isAr ? 'التحكم' : 'Controls'}
                </th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-200/[0.06]">
              {filteredSessions.length === 0 ? (
                <tr>
                  <td
                    colSpan={5}
                    className="px-6 py-12 text-center text-xs text-slate-400"
                  >
                    {isAr
                      ? 'لا توجد جلسات لاعبين مطابقة حالياً. ستظهر الحسابات في نفس اللحظة فور تشغيل أي سكربت.'
                      : 'No matching player sessions yet. Accounts will appear instantly the moment a script runs.'}
                  </td>
                </tr>
              ) : (
                filteredSessions.map((session) => {
                  const activeBan = findMatchingBan(session);
                  const isBanned = Boolean(activeBan) || session.status === 'banned';
                  const isOnline = !isBanned && isPlayerSessionOnline(session, nowTick);
                  const isBusy = busyId === session.id;
                  const isFresh = recentSessionIds.has(session.id);
                  const shortJobId =
                    session.jobId && session.jobId.length > 14
                      ? `${session.jobId.slice(0, 8)}...${session.jobId.slice(-4)}`
                      : session.jobId;

                  const profileUrl = buildRobloxProfileUrl(session.robloxUserId);
                  const joinProtocolUrl = buildRobloxJoinProtocolUrl(
                    session.placeId,
                    session.jobId
                  );
                  const teleportLua = buildRobloxTeleportLua(
                    session.placeId,
                    session.jobId
                  );

                  return (
                    <Fragment key={session.id}>
                      <tr
                        className={`transition-colors hover:bg-slate-200/[0.025] ${
                          isFresh ? 'haven-live-flash' : ''
                        }`}
                      >
                        {/* Account, Avatar & Profile Link */}
                        <td className="px-6 py-4 align-top">
                          <div className="flex items-start gap-3">
                            {renderRobloxAvatar(
                              session.robloxUserId,
                              session.displayName || session.username || 'R',
                              'h-9 w-9'
                            )}
                            <div className="flex min-w-0 flex-col gap-0.5">
                              <div className="flex items-center gap-1.5">
                                {profileUrl ? (
                                  <a
                                    href={profileUrl}
                                    target="_blank"
                                    rel="noopener noreferrer"
                                    className="inline-flex items-center gap-1 text-xs font-bold text-white transition-colors hover:text-red-300"
                                  >
                                    <span>
                                      {session.displayName || session.username || 'Roblox Player'}
                                    </span>
                                    <ExternalLink
                                      className="h-3 w-3 text-slate-500"
                                      aria-hidden="true"
                                    />
                                  </a>
                                ) : (
                                  <span className="text-xs font-bold text-white">
                                    {session.displayName || session.username || 'Roblox Player'}
                                  </span>
                                )}
                              </div>
                              <span dir="ltr" className="text-[11px] text-slate-400">
                                @{session.username || 'unknown'}
                              </span>
                              <div className="mt-0.5 flex items-center gap-1.5">
                                <span
                                  dir="ltr"
                                  className="font-mono text-[11px] font-semibold text-red-300 tabular-nums"
                                >
                                  ID: {session.robloxUserId}
                                </span>
                                {session.robloxUserId !== '0' && (
                                  <button
                                    type="button"
                                    onClick={() =>
                                      onCopy(session.robloxUserId, `uid-${session.id}`)
                                    }
                                    aria-label={isAr ? `نسخ الآيدي ${session.robloxUserId}` : `Copy User ID ${session.robloxUserId}`}
                                    title={isAr ? 'نسخ الآيدي' : 'Copy User ID'}
                                    className="rounded p-0.5 text-slate-500 hover:bg-slate-200/10 hover:text-white cursor-pointer"
                                  >
                                    {copiedKey === `uid-${session.id}` ? (
                                      <Check className="h-3 w-3 text-red-400" />
                                    ) : (
                                      <Copy className="h-3 w-3" />
                                    )}
                                  </button>
                                )}
                              </div>
                            </div>
                          </div>
                        </td>

                        {/* Live Status */}
                        <td className="px-6 py-4 align-top whitespace-nowrap">
                          {isBanned ? (
                            <span className="inline-flex items-center gap-1.5 text-xs font-bold text-rose-400">
                              <Ban className="h-3.5 w-3.5" aria-hidden="true" />
                              {isAr ? 'محظور' : 'Banned'}
                            </span>
                          ) : session.status === 'suspicious' ? (
                            <span className="inline-flex items-center gap-1.5 text-xs font-bold text-rose-300">
                              <AlertTriangle className="h-3.5 w-3.5 text-rose-400" aria-hidden="true" />
                              {isAr ? 'مشبوه — تم الطرد' : 'Suspicious — Kicked'}
                            </span>
                          ) : session.forceKick ? (
                            <span className="inline-flex items-center gap-1.5 text-xs font-bold text-amber-300">
                              <Power className="h-3.5 w-3.5" aria-hidden="true" />
                              {isAr ? 'جارٍ إيقاف الجلسة...' : 'Stopping...'}
                            </span>
                          ) : isOnline ? (
                            <span className="inline-flex items-center gap-2 text-xs font-bold text-emerald-400">
                              <span className="h-2 w-2 rounded-full bg-emerald-400 animate-pulse" />
                              {isAr ? 'يستعمل السكربت الآن' : 'Using Script Now'}
                            </span>
                          ) : session.status === 'kicked' ? (
                            <span className="inline-flex items-center gap-1.5 text-xs font-semibold text-amber-300">
                              <UserX className="h-3.5 w-3.5" aria-hidden="true" />
                              {isAr ? 'تم إيقاف الجلسة' : 'Session Stopped'}
                            </span>
                          ) : (
                            <span className="text-xs font-medium text-slate-500">
                              {isAr ? 'غير متصل' : 'Offline'}
                            </span>
                          )}
                          {session.kickReason &&
                            (session.forceKick ||
                              session.status === 'kicked' ||
                              session.status === 'suspicious') && (
                              <p className="mt-1 max-w-[190px] truncate text-[11px] text-amber-300/80">
                                {session.kickReason}
                              </p>
                            )}
                        </td>

                        {/* Script, Map, PlaceId & Join Server Controls */}
                        <td className="px-6 py-4 align-top">
                          <div className="space-y-1">
                            <p className="text-xs font-semibold text-white">
                              {session.scriptTitle}
                            </p>
                            <div className="flex flex-wrap items-center gap-x-2 gap-y-0.5 text-[11px] text-slate-400">
                              <span className="inline-flex items-center gap-1">
                                <Gamepad2
                                  className="h-3 w-3 text-red-400 shrink-0"
                                  aria-hidden="true"
                                />
                                <span>{session.gameName || 'Roblox'}</span>
                              </span>
                              {session.placeId && session.placeId !== '0' && (
                                <span className="inline-flex items-center gap-1">
                                  <span
                                    dir="ltr"
                                    className="inline-flex items-center gap-1 font-mono text-[11px] text-slate-300"
                                  >
                                    <MapPin className="h-2.5 w-2.5 text-slate-500" aria-hidden="true" />
                                    {session.placeId}
                                  </span>
                                  <button
                                    type="button"
                                    onClick={() =>
                                      onCopy(session.placeId, `pid-${session.id}`)
                                    }
                                    aria-label={isAr ? 'نسخ PlaceId' : 'Copy PlaceId'}
                                    title={isAr ? 'نسخ PlaceId' : 'Copy PlaceId'}
                                    className="rounded p-0.5 text-slate-500 hover:text-white cursor-pointer"
                                  >
                                    {copiedKey === `pid-${session.id}` ? (
                                      <Check className="h-2.5 w-2.5 text-red-400" />
                                    ) : (
                                      <Copy className="h-2.5 w-2.5" />
                                    )}
                                  </button>
                                </span>
                              )}
                            </div>
                            {session.jobId && (
                              <div className="flex flex-wrap items-center gap-1.5 pt-0.5">
                                <span
                                  dir="ltr"
                                  className="font-mono text-[10px] text-slate-500"
                                  title={session.jobId}
                                >
                                  Job: {shortJobId}
                                </span>
                                <button
                                  type="button"
                                  onClick={() =>
                                    onCopy(session.jobId, `job-${session.id}`)
                                  }
                                  aria-label={isAr ? 'نسخ JobId' : 'Copy server JobId'}
                                  title={isAr ? 'نسخ JobId' : 'Copy JobId'}
                                  className="rounded p-0.5 text-slate-500 hover:text-white cursor-pointer"
                                >
                                  {copiedKey === `job-${session.id}` ? (
                                    <Check className="h-2.5 w-2.5 text-red-400" />
                                  ) : (
                                    <Copy className="h-2.5 w-2.5" />
                                  )}
                                </button>
                                {joinProtocolUrl && (
                                  <a
                                    href={joinProtocolUrl}
                                    title={
                                      isAr
                                        ? 'فتح روبلوكس والانضمام لنفس السيرفر'
                                        : 'Launch Roblox & Join Same Server'
                                    }
                                    className="inline-flex items-center gap-1 rounded border border-red-500/35 bg-red-500/15 px-1.5 py-0.5 text-[10px] font-semibold text-red-300 transition-colors hover:bg-red-500/25 whitespace-nowrap"
                                  >
                                    <LogIn className="h-2.5 w-2.5" aria-hidden="true" />
                                    <span>{isAr ? 'انضمام للسيرفر' : 'Join Server'}</span>
                                  </a>
                                )}
                                {teleportLua && (
                                  <button
                                    type="button"
                                    onClick={() =>
                                      onCopy(teleportLua, `tp-${session.id}`)
                                    }
                                    title={
                                      isAr
                                        ? 'نسخ أمر TeleportService للانضمام من المشغّل'
                                        : 'Copy TeleportService Lua command'
                                    }
                                    className="inline-flex items-center gap-1 rounded border border-slate-200/[0.1] bg-[#0B0E14] px-1.5 py-0.5 text-[10px] font-medium text-slate-300 hover:border-red-400/45 hover:text-white cursor-pointer whitespace-nowrap"
                                  >
                                    {copiedKey === `tp-${session.id}` ? (
                                      <Check className="h-2.5 w-2.5 text-red-400" />
                                    ) : (
                                      <Terminal className="h-2.5 w-2.5" />
                                    )}
                                    <span>{isAr ? 'كود الدخول' : 'Join Lua'}</span>
                                  </button>
                                )}
                              </div>
                            )}
                          </div>
                        </td>

                        {/* Details */}
                        <td className="px-6 py-4 align-top">
                          <div className="space-y-1 text-[11px] text-slate-400">
                            <div className="flex flex-wrap items-center gap-x-2 gap-y-0.5">
                              <span
                                className={`font-semibold ${
                                  session.executor &&
                                  session.executor !== 'Roblox Executor'
                                    ? 'text-red-300'
                                    : 'text-slate-200'
                                }`}
                              >
                                {session.executor || 'Roblox Executor'}
                              </span>
                              <span className="text-slate-600">·</span>
                              <span className="font-mono text-[11px] text-slate-400 tabular-nums">
                                {isAr
                                  ? `${session.runsCount} تشغيل`
                                  : `${session.runsCount} runs`}
                              </span>
                            </div>
                            <div>
                              {session.keyPreview ? (
                                <span className="inline-flex items-center gap-1 text-[11px] text-amber-300">
                                  <span>{isAr ? 'مفتاح:' : 'Key:'}</span>
                                  <span dir="ltr" className="font-mono">
                                    {session.keyPreview}
                                  </span>
                                </span>
                              ) : (
                                <span className="text-[11px] text-slate-500">
                                  {isAr ? 'تشغيل بدون مفتاح' : 'Keyless access'}
                                </span>
                              )}
                            </div>
                            <p className="font-mono text-[10px] text-slate-500 tabular-nums">
                              {isAr ? 'آخر نشاط: ' : 'Last seen: '}
                              {formatShortTime(session.lastSeenAt, locale)}
                            </p>
                          </div>
                        </td>

                        {/* Controls */}
                        <td className="px-6 py-4 align-top text-end whitespace-nowrap">
                          <div className="inline-flex items-center gap-1.5">
                            <button
                              type="button"
                              disabled={isBusy}
                              onClick={() => openNotifyBar(session)}
                              title={
                                isAr
                                  ? 'إرسال إشعار داخل اللعبة دون طرد'
                                  : 'Send In-Game Notification (No Kick)'
                              }
                              className={`inline-flex items-center gap-1 rounded-lg border px-2.5 py-1.5 text-[11px] font-semibold transition-colors whitespace-nowrap cursor-pointer disabled:opacity-50 ${
                                notifyingSessionId === session.id
                                  ? 'border-red-400/60 bg-red-500/20 text-red-200'
                                  : 'border-slate-200/[0.1] bg-[#0B0E14] text-red-300 hover:border-red-400/50 hover:bg-red-500/15'
                              }`}
                            >
                              <Bell className="h-3 w-3 shrink-0" aria-hidden="true" />
                              <span>{isAr ? 'إشعار' : 'Notify'}</span>
                            </button>

                            <button
                              type="button"
                              disabled={isBusy}
                              onClick={() => openKickBar(session)}
                              title={
                                isAr ? 'طرد / إيقاف الجلسة فوراً' : 'Kick / Stop Session'
                              }
                              className={`inline-flex items-center gap-1 rounded-lg border px-2.5 py-1.5 text-[11px] font-semibold transition-colors whitespace-nowrap cursor-pointer disabled:opacity-50 ${
                                kickingSessionId === session.id
                                  ? 'border-amber-400/60 bg-amber-500/20 text-amber-200'
                                  : 'border-slate-200/[0.1] bg-[#0B0E14] text-amber-300 hover:border-amber-400/50 hover:bg-amber-500/15'
                              }`}
                            >
                              <Power className="h-3 w-3 shrink-0" aria-hidden="true" />
                              <span>{isAr ? 'طرد' : 'Kick'}</span>
                            </button>

                            {activeBan ? (
                              <button
                                type="button"
                                disabled={isBusy}
                                onClick={() => handleUnban(activeBan)}
                                title={isAr ? 'رفع الحظر' : 'Unban Player'}
                                className="inline-flex items-center gap-1 rounded-lg border border-emerald-500/35 bg-emerald-500/10 px-2.5 py-1.5 text-[11px] font-semibold text-emerald-300 hover:bg-emerald-500/20 whitespace-nowrap cursor-pointer disabled:opacity-50"
                              >
                                <UserCheck className="h-3 w-3 shrink-0" aria-hidden="true" />
                                <span>{isAr ? 'رفع الحظر' : 'Unban'}</span>
                              </button>
                            ) : (
                              <button
                                type="button"
                                disabled={isBusy}
                                onClick={() => openBanBar(session)}
                                title={isAr ? 'حظر من السكربتات' : 'Ban from Scripts'}
                                className={`inline-flex items-center gap-1 rounded-lg border px-2.5 py-1.5 text-[11px] font-semibold transition-colors whitespace-nowrap cursor-pointer disabled:opacity-50 ${
                                  banningSessionId === session.id
                                    ? 'border-rose-400/60 bg-rose-500/20 text-rose-200'
                                    : 'border-slate-200/[0.1] bg-[#0B0E14] text-rose-300 hover:border-rose-500/50 hover:bg-rose-500/15'
                                }`}
                              >
                                <Ban className="h-3 w-3 shrink-0" aria-hidden="true" />
                                <span>{isAr ? 'حظر' : 'Ban'}</span>
                              </button>
                            )}

                            <button
                              type="button"
                              disabled={isBusy}
                              onClick={() => handleDeleteSession(session)}
                              aria-label={isAr ? `حذف جلسة ${session.username || session.robloxUserId}` : `Delete session for ${session.username || session.robloxUserId}`}
                              title={isAr ? 'حذف من القائمة' : 'Remove session record'}
                              className="rounded-lg border border-slate-200/[0.1] bg-[#0B0E14] p-1.5 text-slate-500 hover:border-rose-500/45 hover:text-rose-400 cursor-pointer disabled:opacity-50"
                            >
                              <Trash2 className="h-3.5 w-3.5" aria-hidden="true" />
                            </button>
                          </div>
                        </td>
                      </tr>

                      {/* Inline Notify Row */}
                      {notifyingSessionId === session.id && (
                        <tr key={`${session.id}-notify`} className="bg-red-500/[0.06]">
                          <td colSpan={5} className="px-6 py-3.5">
                            <div className="flex flex-col gap-2.5 lg:flex-row lg:items-center lg:justify-between">
                              <div className="flex flex-1 flex-col gap-2 sm:flex-row sm:items-center">
                                <input
                                  type="text"
                                  value={notifyTitleInput}
                                  onChange={(e) => setNotifyTitleInput(e.target.value)}
                                  maxLength={60}
                                  placeholder={isAr ? 'العنوان' : 'Title'}
                                  className="sm:w-44 rounded-lg border border-red-500/35 bg-[#0B0E14] px-3 py-1.5 text-xs text-white focus:border-red-400 focus:outline-none"
                                />
                                <input
                                  type="text"
                                  value={notifyMessageInput}
                                  onChange={(e) => setNotifyMessageInput(e.target.value)}
                                  maxLength={240}
                                  placeholder={
                                    isAr
                                      ? 'اكتب رسالة التنبيه التي ستظهر للاعب داخل اللعبة...'
                                      : 'Enter in-game notification message...'
                                  }
                                  className="flex-1 rounded-lg border border-red-500/35 bg-[#0B0E14] px-3 py-1.5 text-xs text-white placeholder:text-slate-500 focus:border-red-400 focus:outline-none"
                                />
                              </div>
                              <div className="flex items-center gap-2 shrink-0">
                                <button
                                  type="button"
                                  disabled={isBusy}
                                  onClick={() => handleSendPlayerNotify(session)}
                                  className="inline-flex items-center gap-1 rounded-lg bg-red-600 px-3.5 py-1.5 text-xs font-bold text-white hover:bg-red-500 whitespace-nowrap cursor-pointer disabled:opacity-50"
                                >
                                  <Send className="h-3 w-3" aria-hidden="true" />
                                  <span>{isAr ? 'إرسال الإشعار' : 'Send Notice'}</span>
                                </button>
                                <button
                                  type="button"
                                  onClick={() => setNotifyingSessionId(null)}
                                  className="rounded-lg border border-slate-200/[0.1] px-3 py-1.5 text-xs text-slate-400 hover:text-white whitespace-nowrap cursor-pointer"
                                >
                                  {isAr ? 'إلغاء' : 'Cancel'}
                                </button>
                              </div>
                            </div>
                          </td>
                        </tr>
                      )}

                      {/* Inline Kick Row */}
                      {kickingSessionId === session.id && (
                        <tr key={`${session.id}-kick`} className="bg-amber-500/[0.05]">
                          <td colSpan={5} className="px-6 py-3.5">
                            <div className="flex flex-col gap-2.5 sm:flex-row sm:items-center sm:justify-between">
                              <div className="flex flex-1 items-center gap-2.5">
                                <span className="text-xs font-semibold text-amber-300 whitespace-nowrap">
                                  {isAr ? 'رسالة الطرد / الإيقاف:' : 'Kick / Stop Reason:'}
                                </span>
                                <input
                                  type="text"
                                  value={kickReasonInput}
                                  onChange={(e) => setKickReasonInput(e.target.value)}
                                  maxLength={140}
                                  className="flex-1 rounded-lg border border-amber-500/35 bg-[#0B0E14] px-3 py-1.5 text-xs text-white focus:border-amber-400 focus:outline-none"
                                />
                              </div>
                              <div className="flex items-center gap-2 shrink-0">
                                <button
                                  type="button"
                                  disabled={isBusy}
                                  onClick={() => handleConfirmKick(session)}
                                  className="rounded-lg bg-amber-500 px-3.5 py-1.5 text-xs font-bold text-[#0B0E14] hover:bg-amber-400 whitespace-nowrap cursor-pointer disabled:opacity-50"
                                >
                                  {isAr ? 'تأكيد الطرد الآن' : 'Confirm Kick Now'}
                                </button>
                                <button
                                  type="button"
                                  onClick={() => setKickingSessionId(null)}
                                  className="rounded-lg border border-slate-200/[0.1] px-3 py-1.5 text-xs text-slate-400 hover:text-white whitespace-nowrap cursor-pointer"
                                >
                                  {isAr ? 'إلغاء' : 'Cancel'}
                                </button>
                              </div>
                            </div>
                          </td>
                        </tr>
                      )}

                      {/* Inline Ban Row */}
                      {banningSessionId === session.id && (
                        <tr key={`${session.id}-ban`} className="bg-rose-500/[0.05]">
                          <td colSpan={5} className="px-6 py-3.5">
                            <div className="flex flex-col gap-2.5 lg:flex-row lg:items-center lg:justify-between">
                              <div className="flex flex-1 flex-col gap-2 sm:flex-row sm:items-center">
                                <select
                                  value={banScopeInput}
                                  onChange={(e) => setBanScopeInput(e.target.value)}
                                  className="rounded-lg border border-rose-500/35 bg-[#0B0E14] px-3 py-1.5 text-xs text-white focus:border-rose-400 focus:outline-none"
                                >
                                  <option value="all">
                                    {isAr
                                      ? 'حظر من جميع السكربتات'
                                      : 'Ban from ALL Scripts'}
                                  </option>
                                  <option value={session.scriptId}>
                                    {isAr
                                      ? `حظر من (${session.scriptTitle}) فقط`
                                      : `Ban from (${session.scriptTitle}) only`}
                                  </option>
                                </select>
                                <input
                                  type="text"
                                  value={banReasonInput}
                                  onChange={(e) => setBanReasonInput(e.target.value)}
                                  maxLength={140}
                                  placeholder={isAr ? 'سبب الحظر...' : 'Ban reason...'}
                                  className="flex-1 rounded-lg border border-rose-500/35 bg-[#0B0E14] px-3 py-1.5 text-xs text-white focus:border-rose-400 focus:outline-none"
                                />
                              </div>
                              <div className="flex items-center gap-2 shrink-0">
                                <button
                                  type="button"
                                  disabled={isBusy}
                                  onClick={() => handleConfirmBanSession(session)}
                                  className="rounded-lg bg-rose-600 px-3.5 py-1.5 text-xs font-bold text-white hover:bg-rose-500 whitespace-nowrap cursor-pointer disabled:opacity-50"
                                >
                                  {isAr ? 'تأكيد الحظر والطرد' : 'Confirm Ban & Kick'}
                                </button>
                                <button
                                  type="button"
                                  onClick={() => setBanningSessionId(null)}
                                  className="rounded-lg border border-slate-200/[0.1] px-3 py-1.5 text-xs text-slate-400 hover:text-white whitespace-nowrap cursor-pointer"
                                >
                                  {isAr ? 'إلغاء' : 'Cancel'}
                                </button>
                              </div>
                            </div>
                          </td>
                        </tr>
                      )}
                    </Fragment>
                  );
                })
              )}
            </tbody>
          </table>
        </div>
      </section>

      {/* Suspicious Accounts List */}
      <section
        className={`haven-surface overflow-hidden rounded-xl ${
          suspicious.length > 0 ? 'border-rose-500/30' : ''
        }`}
      >
        <div className="flex flex-wrap items-center justify-between gap-3 border-b border-slate-200/[0.08] px-6 py-4">
          <div className="flex items-center gap-2.5">
            <AlertTriangle
              className={`h-4 w-4 shrink-0 ${
                suspicious.length > 0 ? 'text-rose-400' : 'text-slate-500'
              }`}
              aria-hidden="true"
            />
            <div>
              <h3 className="flex items-center gap-2 text-sm font-bold text-white">
                <span>
                  {isAr
                    ? 'الحسابات المشبوهة (محاولات استخراج السكربت)'
                    : 'Suspicious Accounts (Extraction Attempts)'}
                </span>
                <span className="font-mono text-xs text-rose-300 tabular-nums">
                  ({suspicious.length})
                </span>
              </h3>
              <p className="mt-0.5 text-[11px] text-slate-400">
                {isAr
                  ? 'أي عميل يحاول استخراج السكربت أو التلاعب ببيئة التشغيل يتم طرده فوراً وإضافته هنا تلقائياً.'
                  : 'Any client caught tampering or attempting script extraction is kicked immediately and logged here.'}
              </p>
            </div>
          </div>

          {suspicious.length > 0 && (
            <button
              type="button"
              disabled={busyId === 'clear-all-suspicious'}
              onClick={handleClearAllSuspicious}
              className="inline-flex items-center gap-1.5 rounded-lg border border-slate-200/[0.1] bg-[#0B0E14] px-3 py-1.5 text-[11px] font-semibold text-slate-300 hover:border-rose-500/45 hover:text-rose-300 whitespace-nowrap cursor-pointer disabled:opacity-50"
            >
              <Trash2 className="h-3 w-3" aria-hidden="true" />
              <span>{isAr ? 'مسح القائمة' : 'Clear List'}</span>
            </button>
          )}
        </div>

        <div className="overflow-x-auto">
          <table className="w-full border-collapse text-sm">
            <thead>
              <tr className="border-b border-slate-200/[0.08] bg-[#0E131E]/60 text-xs font-semibold text-slate-400">
                <th className="px-6 py-3 text-start">
                  {isAr ? 'الحساب والآيدي' : 'Account & User ID'}
                </th>
                <th className="px-6 py-3 text-start">
                  {isAr ? 'السكربت والمشغّل' : 'Script & Executor'}
                </th>
                <th className="px-6 py-3 text-start">
                  {isAr ? 'سبب الرصد' : 'Detection Reason'}
                </th>
                <th className="px-6 py-3 text-start">
                  {isAr ? 'المحاولات والوقت' : 'Attempts & Time'}
                </th>
                <th className="px-6 py-3 text-end">
                  {isAr ? 'التحكم الفوري' : 'Actions'}
                </th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-200/[0.06]">
              {suspicious.length === 0 ? (
                <tr>
                  <td
                    colSpan={5}
                    className="px-6 py-8 text-center text-xs text-slate-500"
                  >
                    <span className="inline-flex items-center gap-1.5">
                      <ShieldCheck
                        className="h-3.5 w-3.5 text-red-400"
                        aria-hidden="true"
                      />
                      {isAr
                        ? 'لا توجد حسابات مشبوهة أو محاولات استخراج مرصودة حالياً.'
                        : 'No suspicious accounts or extraction attempts detected.'}
                    </span>
                  </td>
                </tr>
              ) : (
                suspicious.map((entry) => {
                  const isBusy = busyId === entry.id;
                  const isFresh = recentSuspiciousIds.has(entry.id);
                  const alreadyBanned =
                    entry.robloxUserId !== '0' &&
                    bans.some(
                      (b) =>
                        b.robloxUserId === entry.robloxUserId &&
                        (b.scriptId === 'all' || b.scriptId === entry.scriptId)
                    );

                  const susProfileUrl = buildRobloxProfileUrl(entry.robloxUserId);
                  return (
                    <tr
                      key={entry.id}
                      className={`transition-colors hover:bg-rose-500/[0.03] ${
                        isFresh ? 'haven-live-flash' : ''
                      }`}
                    >
                      <td className="px-6 py-3.5 align-top">
                        <div className="flex items-start gap-2.5">
                          {renderRobloxAvatar(
                            entry.robloxUserId,
                            entry.displayName || entry.username || '?',
                            'h-8 w-8'
                          )}
                          <div className="flex flex-col gap-0.5">
                            {susProfileUrl ? (
                              <a
                                href={susProfileUrl}
                                target="_blank"
                                rel="noopener noreferrer"
                                className="inline-flex items-center gap-1 text-xs font-bold text-white hover:text-red-300"
                              >
                                <span>
                                  {entry.displayName ||
                                    entry.username ||
                                    `ID ${entry.robloxUserId}`}
                                </span>
                                <ExternalLink className="h-3 w-3 text-slate-500" aria-hidden="true" />
                              </a>
                            ) : (
                              <span className="text-xs font-bold text-white">
                                {entry.displayName ||
                                  entry.username ||
                                  (entry.robloxUserId !== '0'
                                    ? `ID ${entry.robloxUserId}`
                                    : isAr
                                    ? 'عميل غير معرّف'
                                    : 'Unidentified Client')}
                              </span>
                            )}
                            {entry.username && (
                              <span dir="ltr" className="text-[11px] text-slate-400">
                                @{entry.username}
                              </span>
                            )}
                            <div className="mt-0.5 flex items-center gap-1.5">
                              <span
                                dir="ltr"
                                className="font-mono text-[11px] font-semibold text-rose-300 tabular-nums"
                              >
                                ID: {entry.robloxUserId}
                              </span>
                              {entry.robloxUserId !== '0' && (
                                <button
                                  type="button"
                                  onClick={() =>
                                    onCopy(entry.robloxUserId, `sus-uid-${entry.id}`)
                                  }
                                  aria-label={isAr ? 'نسخ الآيدي' : 'Copy User ID'}
                                  className="rounded p-0.5 text-slate-500 hover:text-white cursor-pointer"
                                >
                                  {copiedKey === `sus-uid-${entry.id}` ? (
                                    <Check className="h-3 w-3 text-red-400" />
                                  ) : (
                                    <Copy className="h-3 w-3" />
                                  )}
                                </button>
                              )}
                            </div>
                          </div>
                        </div>
                      </td>

                      <td className="px-6 py-3.5 align-top">
                        <div className="space-y-0.5">
                          <p className="text-xs font-semibold text-white">
                            {entry.scriptTitle}
                          </p>
                          <p className="text-[11px] text-slate-400">
                            {entry.gameName || 'Roblox'}
                            {entry.placeId && entry.placeId !== '0'
                              ? ` · Place ${entry.placeId}`
                              : ''}
                          </p>
                          <p className="text-[11px] font-medium text-red-300">
                            {entry.executor || 'Roblox Executor'}
                          </p>
                        </div>
                      </td>

                      <td className="px-6 py-3.5 align-top">
                        <p className="text-xs font-semibold text-rose-300">
                          {formatSuspiciousReason(entry.reason, isAr)}
                        </p>
                        {entry.devicePreview && (
                          <p
                            dir="ltr"
                            className="mt-0.5 max-w-[260px] truncate font-mono text-[10px] text-slate-500"
                            title={entry.devicePreview}
                          >
                            {entry.devicePreview}
                          </p>
                        )}
                      </td>

                      <td className="px-6 py-3.5 align-top whitespace-nowrap">
                        <p className="font-mono text-xs font-bold text-amber-300 tabular-nums">
                          {isAr
                            ? `${entry.attemptsCount} محاولة`
                            : `${entry.attemptsCount} attempt${entry.attemptsCount === 1 ? '' : 's'}`}
                        </p>
                        <p className="mt-0.5 font-mono text-[10px] text-slate-500 tabular-nums">
                          {formatShortTime(entry.lastDetectedAt, locale)}
                        </p>
                      </td>

                      <td className="px-6 py-3.5 align-top text-end whitespace-nowrap">
                        <div className="inline-flex items-center gap-1.5">
                          {alreadyBanned ? (
                            <span className="inline-flex items-center gap-1 px-2 py-1 text-[11px] font-semibold text-rose-400">
                              <Ban className="h-3 w-3" aria-hidden="true" />
                              {isAr ? 'محظور' : 'Banned'}
                            </span>
                          ) : entry.robloxUserId !== '0' ? (
                            <button
                              type="button"
                              disabled={isBusy}
                              onClick={() => handleBanSuspicious(entry)}
                              className="inline-flex items-center gap-1 rounded-lg bg-rose-600 px-2.5 py-1.5 text-[11px] font-bold text-white transition-colors hover:bg-rose-500 whitespace-nowrap cursor-pointer disabled:opacity-50"
                            >
                              <Ban className="h-3 w-3 shrink-0" aria-hidden="true" />
                              <span>{isAr ? 'حظر فوري' : 'Ban Now'}</span>
                            </button>
                          ) : null}
                          <button
                            type="button"
                            disabled={isBusy}
                            onClick={() => handleDismissSuspicious(entry.id)}
                            aria-label={isAr ? 'حذف من المشبوهين' : 'Dismiss suspicious entry'}
                            title={isAr ? 'حذف من القائمة' : 'Dismiss'}
                            className="rounded-lg border border-slate-200/[0.1] bg-[#0B0E14] p-1.5 text-slate-500 hover:border-rose-500/45 hover:text-rose-400 cursor-pointer disabled:opacity-50"
                          >
                            <Trash2 className="h-3.5 w-3.5" aria-hidden="true" />
                          </button>
                        </div>
                      </td>
                    </tr>
                  );
                })
              )}
            </tbody>
          </table>
        </div>
      </section>

      {/* Banned Accounts List */}
      <section className="haven-surface overflow-hidden rounded-xl">
        <div className="flex items-center justify-between border-b border-slate-200/[0.08] px-6 py-4">
          <div className="flex items-center gap-2">
            <ShieldBan className="h-4 w-4 text-rose-400" aria-hidden="true" />
            <h3 className="text-sm font-bold text-white">
              {isAr ? 'قائمة الحسابات المحظورة من السكربتات' : 'Banned Accounts List'}
            </h3>
            <span className="font-mono text-xs text-slate-500 tabular-nums">
              ({bans.length})
            </span>
          </div>
        </div>

        <div className="overflow-x-auto">
          <table className="w-full border-collapse text-sm">
            <thead>
              <tr className="border-b border-slate-200/[0.08] bg-[#0E131E]/60 text-xs font-semibold text-slate-400">
                <th className="px-6 py-3 text-start">
                  {isAr ? 'الحساب والآيدي' : 'Account & User ID'}
                </th>
                <th className="px-6 py-3 text-start">
                  {isAr ? 'نطاق الحظر' : 'Scope'}
                </th>
                <th className="px-6 py-3 text-start">
                  {isAr ? 'السبب' : 'Reason'}
                </th>
                <th className="px-6 py-3 text-start">
                  {isAr ? 'التاريخ' : 'Date'}
                </th>
                <th className="px-6 py-3 text-end">
                  {isAr ? 'إجراء' : 'Action'}
                </th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-200/[0.06]">
              {bans.length === 0 ? (
                <tr>
                  <td
                    colSpan={5}
                    className="px-6 py-8 text-center text-xs text-slate-500"
                  >
                    <span className="inline-flex items-center gap-1.5">
                      <ShieldCheck className="h-3.5 w-3.5 text-red-400" aria-hidden="true" />
                      {isAr
                        ? 'لا توجد حسابات محظورة حالياً.'
                        : 'No banned accounts currently.'}
                    </span>
                  </td>
                </tr>
              ) : (
                bans.map((ban) => {
                  const banProfileUrl = buildRobloxProfileUrl(ban.robloxUserId);
                  return (
                    <tr key={ban.id} className="hover:bg-slate-200/[0.025]">
                      <td className="px-6 py-3.5">
                        <div className="flex items-center gap-2.5">
                          {renderRobloxAvatar(
                            ban.robloxUserId,
                            ban.displayName || ban.username || 'R',
                            'h-8 w-8'
                          )}
                          <div className="flex flex-col gap-0.5">
                            {banProfileUrl ? (
                              <a
                                href={banProfileUrl}
                                target="_blank"
                                rel="noopener noreferrer"
                                className="inline-flex items-center gap-1 text-xs font-semibold text-white hover:text-red-300"
                              >
                                <span>
                                  {ban.displayName || ban.username || `ID ${ban.robloxUserId}`}
                                </span>
                                <ExternalLink className="h-3 w-3 text-slate-500" aria-hidden="true" />
                              </a>
                            ) : (
                              <span className="text-xs font-semibold text-white">
                                {ban.displayName || ban.username || `ID ${ban.robloxUserId}`}
                              </span>
                            )}
                            <span dir="ltr" className="font-mono text-[11px] text-rose-300 tabular-nums">
                              ID: {ban.robloxUserId}
                              {ban.username ? ` · @${ban.username}` : ''}
                            </span>
                          </div>
                        </div>
                      </td>
                      <td className="px-6 py-3.5 text-xs text-slate-300 whitespace-nowrap">
                        {ban.scriptId === 'all'
                          ? isAr
                            ? 'جميع السكربتات'
                            : 'All Scripts'
                          : scriptTitleMap.get(ban.scriptId) || ban.scriptId}
                      </td>
                      <td className="px-6 py-3.5 text-xs text-slate-400">
                        {ban.reason || '—'}
                      </td>
                      <td className="px-6 py-3.5 font-mono text-[11px] tabular-nums text-slate-500 whitespace-nowrap">
                        {formatShortTime(ban.createdAt, locale)}
                      </td>
                      <td className="px-6 py-3.5 text-end whitespace-nowrap">
                        <button
                          type="button"
                          disabled={busyId === ban.id}
                          onClick={() => handleUnban(ban)}
                          className="inline-flex items-center gap-1 rounded-lg border border-emerald-500/35 bg-emerald-500/10 px-2.5 py-1.5 text-[11px] font-semibold text-emerald-300 hover:bg-emerald-500/20 whitespace-nowrap cursor-pointer disabled:opacity-50"
                        >
                          <UserCheck className="h-3 w-3 shrink-0" aria-hidden="true" />
                          <span>{isAr ? 'رفع الحظر' : 'Unban'}</span>
                        </button>
                      </td>
                    </tr>
                  );
                })
              )}
            </tbody>
          </table>
        </div>
      </section>
    </div>
  );
}
