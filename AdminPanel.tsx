import {
  Activity,
  AlertTriangle,
  ArrowLeft,
  ArrowRight,
  Check,
  ChevronDown,
  Copy,
  FileCode2,
  KeyRound,
  Link2,
  LogOut,
  Megaphone,
  Pause,
  Pencil,
  Play,
  Plus,
  PowerOff,
  Radio,
  RefreshCw,
  RotateCcw,
  Search,
  Shield,
  ShieldAlert,
  ShieldCheck,
  Trash2,
  Upload,
  UserPlus,
  Users,
  X,
} from 'lucide-react';
import {
  useCallback,
  useEffect,
  useMemo,
  useRef,
  useState,
  type ChangeEvent,
  type FormEvent,
} from 'react';
import { COPY, COVER_IMAGES, type Locale } from './i18n.ts';
import {
  connectAdminRealtimeStream,
  type StreamConnectionState,
} from './adminStream.ts';
import {
  buildLoadstring,
  buildRawPath,
  buildRawUrl,
  computeScriptStats,
  DEFAULT_ANNOUNCEMENT,
  extractUniqueGames,
  formatCompactNumber,
  isPlayerSessionOnline,
  isSafeAnnouncementUrl,
  isSafeHttpImageUrl,
  normalizeAnnouncement,
  normalizeDiscordIdInput,
  sanitizeSlug,
  validateCustomAccessKey,
  validateDiscordId,
  validateSlug,
  type AdminEntry,
  type AdminRole,
  type AnnouncementTone,
  type AuthUser,
  type BannedPlayerEntry,
  type PlatformAnnouncement,
  type PlayerSessionEntry,
  type RawAccessLog,
  type ScriptCategory,
  type ScriptItem,
  type ScriptKeyEntry,
  type ScriptProtectionMode,
  type ScriptStatus,
  type ScriptVisibility,
  type SuspiciousPlayerEntry,
} from './havenLogic.ts';
import { AnnouncementBanner } from './AnnouncementBanner.tsx';
import { HavenEmblem } from './Navbar.tsx';
import { PlayersControlPanel } from './PlayersControlPanel.tsx';

interface AdminPanelProps {
  locale: Locale;
  origin: string;
  token: string;
  user: AuthUser;
  onBackHome: () => void;
  onSignOut: () => void;
  onAccessRevoked: (reason?: string) => void;
  onUserUpdated: (user: AuthUser) => void;
  onInspectRaw: (script: ScriptItem) => void;
  onScriptsChanged: () => void;
}

type AdminTab = 'scripts' | 'players' | 'keys' | 'logs' | 'admins' | 'announcement';
type LogFilter = 'all' | 'allowed' | 'blocked';

interface ScriptFormState {
  id: string | null;
  rawId: string | null;
  title: string;
  titleEn: string;
  gameName: string;
  slug: string;
  version: string;
  category: ScriptCategory;
  status: ScriptStatus;
  visibility: ScriptVisibility;
  protectionMode: ScriptProtectionMode;
  allowedPlaceIds: string;
  coverKey: 'universal' | 'archipelago' | 'metropolis';
  customCoverUrl: string;
  description: string;
  descriptionEn: string;
  code: string;
}

interface LiveArrivalBanner {
  id: string;
  username: string;
  scriptTitle: string;
  gameName: string;
  executor: string;
}

interface SuspiciousAlertBanner {
  id: string;
  username: string;
  robloxUserId: string;
  scriptTitle: string;
  reason: string;
}

const EMPTY_SCRIPT_FORM: ScriptFormState = {
  id: null,
  rawId: null,
  title: '',
  titleEn: '',
  gameName: '',
  slug: '',
  version: '1.0.0',
  category: 'universal',
  status: 'active',
  visibility: 'public',
  protectionMode: 'shield',
  allowedPlaceIds: '',
  coverKey: 'universal',
  customCoverUrl: '',
  description: '',
  descriptionEn: '',
  code: `-- Haven Team Lua Script\nlocal Players = game:GetService("Players")\nprint("[Haven hub] Loaded for " .. Players.LocalPlayer.Name)\n`,
};

function formatByteSize(bytes: number): string {
  if (bytes >= 1024 * 1024) {
    return `${(bytes / (1024 * 1024)).toFixed(2)} MB`;
  }
  if (bytes >= 1024) {
    return `${(bytes / 1024).toFixed(1)} KB`;
  }
  return `${bytes.toLocaleString()} bytes`;
}

function countNewlines(text: string): number {
  if (!text) return 0;
  let lines = 1;
  for (let i = 0; i < text.length; i++) {
    if (text.charCodeAt(i) === 10) lines++;
  }
  return lines;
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

function formatKeyExpiryLabel(
  entry: ScriptKeyEntry,
  locale: Locale,
  nowMs: number,
  labels: { lifetime: string; expired: string; paused: string }
): { text: string; tone: 'neutral' | 'amber' | 'rose' | 'blue' } {
  const isAr = locale === 'ar';
  if (entry.paused) {
    if (typeof entry.pausedRemainingMs === 'number' && entry.pausedRemainingMs > 0) {
      const days = Math.ceil(entry.pausedRemainingMs / (24 * 60 * 60 * 1000));
      return {
        text: isAr ? `مجمّد (${days}ي متبقية)` : `Paused (${days}d frozen)`,
        tone: 'amber',
      };
    }
    return { text: labels.paused, tone: 'amber' };
  }
  if (!entry.expiresAt) {
    return { text: labels.lifetime, tone: 'neutral' };
  }
  const expMs = new Date(entry.expiresAt).getTime();
  if (!Number.isFinite(expMs)) return { text: labels.lifetime, tone: 'neutral' };
  const diffMs = expMs - nowMs;
  if (diffMs <= 0) {
    return { text: labels.expired, tone: 'rose' };
  }
  const hours = Math.ceil(diffMs / (60 * 60 * 1000));
  if (hours < 24) {
    return {
      text: isAr ? `متبقي ${hours} س` : `${hours}h left`,
      tone: 'amber',
    };
  }
  const days = Math.ceil(diffMs / (24 * 60 * 60 * 1000));
  return {
    text: isAr ? `متبقي ${days} يوم` : `${days}d left`,
    tone: days <= 3 ? 'amber' : 'blue',
  };
}

export function AdminPanel({
  locale,
  origin,
  token,
  user,
  onBackHome,
  onSignOut,
  onAccessRevoked,
  onUserUpdated,
  onInspectRaw,
  onScriptsChanged,
}: AdminPanelProps) {
  const t = COPY[locale];
  const isRtl = locale === 'ar';

  const [activeTab, setActiveTab] = useState<AdminTab>('scripts');
  const [scripts, setScripts] = useState<ScriptItem[]>([]);
  const [keys, setKeys] = useState<ScriptKeyEntry[]>([]);
  const [admins, setAdmins] = useState<AdminEntry[]>([]);
  const [logs, setLogs] = useState<RawAccessLog[]>([]);
  const [logsTotalCount, setLogsTotalCount] = useState(0);
  const [sessions, setSessions] = useState<PlayerSessionEntry[]>([]);
  const [bans, setBans] = useState<BannedPlayerEntry[]>([]);
  const [suspicious, setSuspicious] = useState<SuspiciousPlayerEntry[]>([]);
  const [loading, setLoading] = useState(true);
  const [errorBanner, setErrorBanner] = useState<string | null>(null);
  const [copiedKey, setCopiedKey] = useState<string | null>(null);

  // Real-Time SSE Stream & Live Presence state
  const [streamState, setStreamState] = useState<StreamConnectionState>('connecting');
  const [recentSessionIds, setRecentSessionIds] = useState<Set<string>>(() => new Set());
  const [recentLogIds, setRecentLogIds] = useState<Set<string>>(() => new Set());
  const [recentSuspiciousIds, setRecentSuspiciousIds] = useState<Set<string>>(
    () => new Set()
  );
  const [liveBanner, setLiveBanner] = useState<LiveArrivalBanner | null>(null);
  const [suspiciousAlert, setSuspiciousAlert] =
    useState<SuspiciousAlertBanner | null>(null);
  const [nowTick, setNowTick] = useState(() => Date.now());

  const [verifyingAccess, setVerifyingAccess] = useState(false);
  const revokedRef = useRef(false);
  const userRef = useRef(user);
  userRef.current = user;
  const flashTimersRef = useRef<number[]>([]);
  const bannerTimerRef = useRef<number | null>(null);
  const suspiciousBannerTimerRef = useRef<number | null>(null);

  // Scripts filters
  const [searchQuery, setSearchQuery] = useState('');
  const [gameFilter, setGameFilter] = useState<string>('all');

  // Keys search
  const [keySearch, setKeySearch] = useState('');

  // Logs filter, search, pagination & cleanup
  const [logFilter, setLogFilter] = useState<LogFilter>('all');
  const [logSearch, setLogSearch] = useState('');
  const [visibleLogsCount, setVisibleLogsCount] = useState(50);
  const [cleaningLogs, setCleaningLogs] = useState(false);
  const [confirmClearAllLogs, setConfirmClearAllLogs] = useState(false);
  const [logsFeedback, setLogsFeedback] = useState<string | null>(null);

  // Script Editor Modal
  const [editorOpen, setEditorOpen] = useState(false);
  const [form, setForm] = useState<ScriptFormState>(EMPTY_SCRIPT_FORM);
  const [loadingScriptCode, setLoadingScriptCode] = useState(false);
  const [savingScript, setSavingScript] = useState(false);
  const [editorError, setEditorError] = useState<string | null>(null);
  const [confirmDeleteId, setConfirmDeleteId] = useState<string | null>(null);
  const [confirmKillSwitchId, setConfirmKillSwitchId] = useState<string | null>(null);
  const [killingScriptId, setKillingScriptId] = useState<string | null>(null);
  const [actionNotice, setActionNotice] = useState<string | null>(null);
  const fileInputRef = useRef<HTMLInputElement | null>(null);

  // Access Keys Form
  const [keyScriptId, setKeyScriptId] = useState<string>('all');
  const [customKeyInput, setCustomKeyInput] = useState('');
  const [keyNote, setKeyNote] = useState('');
  const [keyMaxUses, setKeyMaxUses] = useState('');
  const [keyExpiresDays, setKeyExpiresDays] = useState('');
  const [creatingKey, setCreatingKey] = useState(false);
  const [keyError, setKeyError] = useState<string | null>(null);
  const [busyKeyId, setBusyKeyId] = useState<string | null>(null);

  // Add Admin Form
  const [newAdminId, setNewAdminId] = useState('');
  const [newAdminLabel, setNewAdminLabel] = useState('');
  const [newAdminRole, setNewAdminRole] = useState<AdminRole>('admin');
  const [adminFormError, setAdminFormError] = useState<string | null>(null);
  const [adminFormSuccess, setAdminFormSuccess] = useState<string | null>(null);
  const [addingAdmin, setAddingAdmin] = useState(false);
  const [updatingAdminId, setUpdatingAdminId] = useState<string | null>(null);

  // Announcement Banner Settings
  const [announcementForm, setAnnouncementForm] = useState<PlatformAnnouncement>(
    DEFAULT_ANNOUNCEMENT
  );
  const [savingAnnouncement, setSavingAnnouncement] = useState(false);
  const [announcementError, setAnnouncementError] = useState<string | null>(null);
  const [announcementSaved, setAnnouncementSaved] = useState(false);

  useEffect(() => {
    return () => {
      for (const id of flashTimersRef.current) {
        window.clearTimeout(id);
      }
      if (bannerTimerRef.current !== null) {
        window.clearTimeout(bannerTimerRef.current);
      }
      if (suspiciousBannerTimerRef.current !== null) {
        window.clearTimeout(suspiciousBannerTimerRef.current);
      }
    };
  }, []);

  useEffect(() => {
    const id = window.setInterval(() => setNowTick(Date.now()), 10_000);
    return () => window.clearInterval(id);
  }, []);

  const triggerRevocation = useCallback(
    (reason?: string) => {
      if (revokedRef.current) return;
      revokedRef.current = true;
      onAccessRevoked(reason);
    },
    [onAccessRevoked]
  );

  const verifyAdminAccess = useCallback(async (): Promise<boolean> => {
    if (revokedRef.current) return false;
    setVerifyingAccess(true);
    try {
      const res = await fetch('/api/admin/verify', {
        method: 'GET',
        credentials: 'include',
        headers: { Authorization: `Bearer ${token}` },
        cache: 'no-store',
      });

      if (res.status === 401 || res.status === 403) {
        triggerRevocation(
          locale === 'ar'
            ? 'تم إنهاء جلسة الإدارة لعدم توفر صلاحية المشرف أو انتهاء الجلسة.'
            : 'Admin session ended because administrator privileges were revoked or expired.'
        );
        return false;
      }

      if (res.ok) {
        const data = (await res.json().catch(() => ({}))) as { user?: AuthUser };
        if (data.user) {
          if (!data.user.isAdmin) {
            triggerRevocation();
            return false;
          }
          if (
            data.user.role !== userRef.current.role ||
            data.user.displayName !== userRef.current.displayName
          ) {
            onUserUpdated(data.user);
          }
        }
        return true;
      }
      return true;
    } catch {
      return true;
    } finally {
      setVerifyingAccess(false);
    }
  }, [token, locale, triggerRevocation, onUserUpdated]);

  const adminFetch = useCallback(
    async (input: string, init?: RequestInit): Promise<Response> => {
      const headers = new Headers(init?.headers);
      headers.set('Authorization', `Bearer ${token}`);
      headers.set('X-Requested-With', 'HavenHub');

      const res = await fetch(input, {
        ...init,
        credentials: 'include',
        headers,
        cache: 'no-store',
      });

      if (res.status === 401) {
        triggerRevocation(
          locale === 'ar'
            ? 'تم رفض الإجراء لأن صلاحية الإدارة لم تعد صالحة.'
            : 'Action rejected because administrator privileges are no longer valid.'
        );
        return res;
      }

      if (res.status === 403) {
        const errPayload = (await res
          .clone()
          .json()
          .catch(() => ({}))) as { code?: string };
        // Keep non-owner admins inside the panel if they hit an owner-only endpoint
        if (errPayload.code !== 'OWNER_REQUIRED') {
          triggerRevocation(
            locale === 'ar'
              ? 'تم رفض الإجراء لأن صلاحية الإدارة لم تعد صالحة.'
              : 'Action rejected because administrator privileges are no longer valid.'
          );
        }
        return res;
      }

      const method = (init?.method || 'GET').toUpperCase();
      if (
        res.ok &&
        (method === 'POST' ||
          method === 'PUT' ||
          method === 'PATCH' ||
          method === 'DELETE')
      ) {
        await verifyAdminAccess();
      }

      return res;
    },
    [token, locale, triggerRevocation, verifyAdminAccess]
  );

  const flashSessionRow = useCallback((sessionId: string) => {
    setRecentSessionIds((prev) => {
      const next = new Set(prev);
      next.add(sessionId);
      return next;
    });
    const timer = window.setTimeout(() => {
      setRecentSessionIds((prev) => {
        if (!prev.has(sessionId)) return prev;
        const next = new Set(prev);
        next.delete(sessionId);
        return next;
      });
    }, 4500);
    flashTimersRef.current.push(timer);
  }, []);

  const flashLogRow = useCallback((logId: string) => {
    setRecentLogIds((prev) => {
      const next = new Set(prev);
      next.add(logId);
      return next;
    });
    const timer = window.setTimeout(() => {
      setRecentLogIds((prev) => {
        if (!prev.has(logId)) return prev;
        const next = new Set(prev);
        next.delete(logId);
        return next;
      });
    }, 4500);
    flashTimersRef.current.push(timer);
  }, []);

  const flashSuspiciousRow = useCallback((entryId: string) => {
    setRecentSuspiciousIds((prev) => {
      const next = new Set(prev);
      next.add(entryId);
      return next;
    });
    const timer = window.setTimeout(() => {
      setRecentSuspiciousIds((prev) => {
        if (!prev.has(entryId)) return prev;
        const next = new Set(prev);
        next.delete(entryId);
        return next;
      });
    }, 5500);
    flashTimersRef.current.push(timer);
  }, []);

  const fetchAllAdminData = useCallback(
    async (options?: { silent?: boolean }) => {
      const silent = Boolean(options?.silent);
      if (!silent) {
        setLoading(true);
        setErrorBanner(null);
      }
      try {
        const [
          scriptsRes,
          keysRes,
          adminsRes,
          logsRes,
          sessionsRes,
          announcementRes,
        ] = await Promise.all([
          adminFetch('/api/admin/scripts'),
          adminFetch('/api/admin/keys'),
          adminFetch('/api/admin/admins'),
          adminFetch('/api/admin/logs?limit=1000'),
          adminFetch('/api/admin/sessions'),
          adminFetch('/api/admin/announcement'),
        ]);

        if (
          revokedRef.current ||
          scriptsRes.status === 401 ||
          scriptsRes.status === 403
        ) {
          return;
        }

        const [
          scriptsJson,
          keysJson,
          adminsJson,
          logsJson,
          sessionsJson,
          announcementJson,
        ] = await Promise.all([
          scriptsRes.ok ? scriptsRes.json() : Promise.resolve({}),
          keysRes.ok ? keysRes.json() : Promise.resolve({}),
          adminsRes.ok ? adminsRes.json() : Promise.resolve({}),
          logsRes.ok ? logsRes.json() : Promise.resolve({}),
          sessionsRes.ok ? sessionsRes.json() : Promise.resolve({}),
          announcementRes.ok ? announcementRes.json() : Promise.resolve({}),
        ]);

        const fetchedLogs = Array.isArray(logsJson.logs) ? logsJson.logs : [];
        if (Array.isArray(scriptsJson.scripts)) setScripts(scriptsJson.scripts);
        if (Array.isArray(keysJson.keys)) setKeys(keysJson.keys);
        if (Array.isArray(adminsJson.admins)) setAdmins(adminsJson.admins);
        if (Array.isArray(logsJson.logs)) {
          setLogs(fetchedLogs);
          setLogsTotalCount(
            typeof logsJson.totalCount === 'number'
              ? logsJson.totalCount
              : fetchedLogs.length
          );
        }
        if (Array.isArray(sessionsJson.sessions)) setSessions(sessionsJson.sessions);
        if (Array.isArray(sessionsJson.bans)) setBans(sessionsJson.bans);
        if (Array.isArray(sessionsJson.suspicious)) {
          setSuspicious(sessionsJson.suspicious);
        }
        if (announcementJson?.announcement) {
          setAnnouncementForm(normalizeAnnouncement(announcementJson.announcement));
        }
      } catch {
        if (!silent) {
          setErrorBanner(
            locale === 'ar'
              ? 'تعذّر تحميل بيانات لوحة الإدارة.'
              : 'Failed to load admin console data.'
          );
        }
      } finally {
        if (!silent) setLoading(false);
      }
    },
    [adminFetch, locale]
  );

  const refreshLogsAndSessionsSilent = useCallback(async () => {
    try {
      const [logsRes, sessionsRes] = await Promise.all([
        adminFetch('/api/admin/logs?limit=1000'),
        adminFetch('/api/admin/sessions'),
      ]);
      if (revokedRef.current) return;
      if (logsRes.ok) {
        const logsJson = await logsRes.json();
        const fetchedLogs = Array.isArray(logsJson.logs) ? logsJson.logs : [];
        setLogs(fetchedLogs);
        setLogsTotalCount(
          typeof logsJson.totalCount === 'number'
            ? logsJson.totalCount
            : fetchedLogs.length
        );
      }
      if (sessionsRes.ok) {
        const sessionsJson = await sessionsRes.json();
        setSessions(Array.isArray(sessionsJson.sessions) ? sessionsJson.sessions : []);
        setBans(Array.isArray(sessionsJson.bans) ? sessionsJson.bans : []);
        if (Array.isArray(sessionsJson.suspicious)) {
          setSuspicious(sessionsJson.suspicious);
        }
      }
    } catch {
      // Ignore transient background refresh errors
    }
  }, [adminFetch]);

  useEffect(() => {
    void (async () => {
      const ok = await verifyAdminAccess();
      if (ok) {
        await fetchAllAdminData();
      }
    })();
  }, [verifyAdminAccess, fetchAllAdminData]);

  // Real-time SSE stream subscription
  useEffect(() => {
    const unsubscribe = connectAdminRealtimeStream({
      token,
      onStateChange: (state) => {
        setStreamState(state);
      },
      onAuthRevoked: (reason) => {
        triggerRevocation(reason);
      },
      onReconnected: () => {
        void fetchAllAdminData({ silent: true });
      },
      onEvent: (event, payload) => {
        if (!payload || typeof payload !== 'object') return;
        const data = payload as Record<string, unknown>;

        if (event === 'session:upsert' && data.session && typeof data.session === 'object') {
          const incoming = data.session as PlayerSessionEntry;
          setNowTick(Date.now());
          setSessions((prev) => {
            const exists = prev.some((item) => item.id === incoming.id);
            const filtered = prev.filter((item) => item.id !== incoming.id);
            const next = [incoming, ...filtered].sort(
              (a, b) =>
                new Date(b.lastSeenAt).getTime() - new Date(a.lastSeenAt).getTime()
            );
            if (!exists || incoming.status === 'active') {
              flashSessionRow(incoming.id);
            }
            return next;
          });

          if (incoming.status === 'active' && !incoming.forceKick) {
            setLiveBanner({
              id: incoming.id,
              username: incoming.displayName || incoming.username || `ID ${incoming.robloxUserId}`,
              scriptTitle: incoming.scriptTitle,
              gameName: incoming.gameName || 'Roblox',
              executor: incoming.executor || 'Roblox Executor',
            });
            if (bannerTimerRef.current !== null) {
              window.clearTimeout(bannerTimerRef.current);
            }
            bannerTimerRef.current = window.setTimeout(() => {
              setLiveBanner(null);
            }, 6500);
          }
          return;
        }

        if (event === 'session:deleted' && typeof data.id === 'string') {
          setSessions((prev) => prev.filter((item) => item.id !== data.id));
          return;
        }

        if (event === 'log:created' && data.log && typeof data.log === 'object') {
          const incomingLog = data.log as RawAccessLog;
          setLogs((prev) => {
            if (prev.some((item) => item.id === incomingLog.id)) return prev;
            return [incomingLog, ...prev].slice(0, 1000);
          });
          setLogsTotalCount((prev) => Math.min(prev + 1, 1000));
          flashLogRow(incomingLog.id);

          const scriptId = typeof data.scriptId === 'string' ? data.scriptId : null;
          const hits = typeof data.hits === 'number' ? data.hits : null;
          const blockedHits = typeof data.blockedHits === 'number' ? data.blockedHits : null;
          if (scriptId && (hits !== null || blockedHits !== null)) {
            setScripts((prev) =>
              prev.map((s) =>
                s.id === scriptId
                  ? {
                      ...s,
                      hits: hits !== null ? hits : s.hits,
                      blockedHits: blockedHits !== null ? blockedHits : s.blockedHits,
                    }
                  : s
              )
            );
          }
          return;
        }

        if (event === 'logs:cleared') {
          void refreshLogsAndSessionsSilent();
          return;
        }

        if (event === 'ban:created' && data.ban && typeof data.ban === 'object') {
          const incomingBan = data.ban as BannedPlayerEntry;
          setBans((prev) => [
            incomingBan,
            ...prev.filter((item) => item.id !== incomingBan.id),
          ]);
          return;
        }

        if (event === 'ban:deleted' && typeof data.id === 'string') {
          setBans((prev) => prev.filter((item) => item.id !== data.id));
          return;
        }

        if (
          event === 'suspicious:upsert' &&
          data.suspicious &&
          typeof data.suspicious === 'object'
        ) {
          const incoming = data.suspicious as SuspiciousPlayerEntry;
          setSuspicious((prev) => {
            const filtered = prev.filter((item) => item.id !== incoming.id);
            return [incoming, ...filtered].sort(
              (a, b) =>
                new Date(b.lastDetectedAt).getTime() -
                new Date(a.lastDetectedAt).getTime()
            );
          });
          flashSuspiciousRow(incoming.id);
          setSuspiciousAlert({
            id: incoming.id,
            username:
              incoming.displayName ||
              incoming.username ||
              (incoming.robloxUserId && incoming.robloxUserId !== '0'
                ? `ID ${incoming.robloxUserId}`
                : 'Unknown'),
            robloxUserId: incoming.robloxUserId,
            scriptTitle: incoming.scriptTitle,
            reason: incoming.reason,
          });
          if (suspiciousBannerTimerRef.current !== null) {
            window.clearTimeout(suspiciousBannerTimerRef.current);
          }
          suspiciousBannerTimerRef.current = window.setTimeout(() => {
            setSuspiciousAlert(null);
          }, 9000);
          return;
        }

        if (event === 'suspicious:deleted') {
          if (data.all === true) {
            setSuspicious([]);
          } else if (typeof data.id === 'string') {
            setSuspicious((prev) => prev.filter((item) => item.id !== data.id));
          }
          return;
        }

        if (event === 'script:changed') {
          void fetchAllAdminData({ silent: true });
        }
      },
    });

    return () => {
      unsubscribe();
    };
  }, [
    token,
    triggerRevocation,
    fetchAllAdminData,
    refreshLogsAndSessionsSilent,
    flashSessionRow,
    flashLogRow,
    flashSuspiciousRow,
  ]);

  const handleSelectTab = useCallback(
    (nextTab: AdminTab) => {
      setActiveTab(nextTab);
      void verifyAdminAccess();
    },
    [verifyAdminAccess]
  );

  const handleJumpToLivePlayers = useCallback(() => {
    setActiveTab('players');
    void verifyAdminAccess();
  }, [verifyAdminAccess]);

  useEffect(() => {
    setVisibleLogsCount(50);
  }, [logFilter, logSearch]);

  useEffect(() => {
    if (!editorOpen) return;
    const onKey = (e: KeyboardEvent) => {
      if (e.key === 'Escape') setEditorOpen(false);
    };
    window.addEventListener('keydown', onKey);
    return () => window.removeEventListener('keydown', onKey);
  }, [editorOpen]);

  const stats = useMemo(() => computeScriptStats(scripts), [scripts]);
  const uniqueGames = useMemo(() => extractUniqueGames(scripts), [scripts]);

  const onlinePlayersCount = useMemo(() => {
    return sessions.filter((session) => {
      const banned =
        session.status === 'banned' ||
        bans.some(
          (b) =>
            (b.scriptId === 'all' || b.scriptId === session.scriptId) &&
            session.robloxUserId !== '0' &&
            b.robloxUserId === session.robloxUserId
        );
      return !banned && isPlayerSessionOnline(session, nowTick);
    }).length;
  }, [sessions, bans, nowTick]);

  const totalBlockedAttempts = useMemo(() => {
    const scriptBlocked = scripts.reduce(
      (sum, s) => sum + (s.blockedHits || 0),
      0
    );
    const logBlocked = logs.filter((l) => l.statusCode >= 400).length;
    return Math.max(scriptBlocked, logBlocked);
  }, [scripts, logs]);

  const activeKeysCount = useMemo(
    () => keys.filter((k) => k.active).length,
    [keys]
  );

  const filteredScripts = useMemo(() => {
    const q = searchQuery.trim().toLowerCase();
    return scripts.filter((s) => {
      if (
        gameFilter !== 'all' &&
        s.gameName.trim().toLowerCase() !== gameFilter.toLowerCase()
      ) {
        return false;
      }
      if (!q) return true;
      return (
        s.title.toLowerCase().includes(q) ||
        s.titleEn.toLowerCase().includes(q) ||
        s.gameName.toLowerCase().includes(q) ||
        s.slug.toLowerCase().includes(q) ||
        s.rawId.toLowerCase().includes(q)
      );
    });
  }, [scripts, searchQuery, gameFilter]);

  const filteredKeys = useMemo(() => {
    const q = keySearch.trim().toLowerCase();
    if (!q) return keys;
    return keys.filter(
      (k) =>
        k.key.toLowerCase().includes(q) ||
        k.note.toLowerCase().includes(q) ||
        (k.boundHwidPreview || '').toLowerCase().includes(q)
    );
  }, [keys, keySearch]);

  const filteredLogs = useMemo(() => {
    const q = logSearch.trim().toLowerCase();
    return logs.filter((l) => {
      if (logFilter === 'allowed' && l.statusCode >= 400) return false;
      if (logFilter === 'blocked' && l.statusCode < 400) return false;
      if (!q) return true;
      return (
        l.slug.toLowerCase().includes(q) ||
        l.scriptTitle.toLowerCase().includes(q) ||
        l.clientType.toLowerCase().includes(q) ||
        (l.reason || '').toLowerCase().includes(q)
      );
    });
  }, [logs, logFilter, logSearch]);

  const openCreateEditor = () => {
    void verifyAdminAccess();
    setEditorError(null);
    setLoadingScriptCode(false);
    setForm(EMPTY_SCRIPT_FORM);
    setEditorOpen(true);
  };

  const openEditEditor = (script: ScriptItem) => {
    void verifyAdminAccess();
    setEditorError(null);
    const needsHydration = Boolean(script.codeDeferred && !script.code);
    setLoadingScriptCode(needsHydration);
    setForm({
      id: script.id,
      rawId: script.rawId,
      title: script.title,
      titleEn: script.titleEn,
      gameName: script.gameName,
      slug: script.slug,
      version: script.version,
      category: script.category || 'universal',
      status: script.status,
      visibility: script.visibility,
      protectionMode: script.protectionMode === 'keyed' ? 'keyed' : 'shield',
      allowedPlaceIds: Array.isArray(script.allowedPlaceIds)
        ? script.allowedPlaceIds.join(', ')
        : '',
      coverKey: script.coverKey,
      customCoverUrl: script.customCoverUrl || '',
      description: script.description,
      descriptionEn: script.descriptionEn,
      code: script.code || '',
    });
    setEditorOpen(true);

    if (needsHydration) {
      void (async () => {
        try {
          const res = await adminFetch(`/api/admin/scripts/${script.id}`);
          if (revokedRef.current) return;
          if (!res.ok) {
            setEditorError(
              locale === 'ar'
                ? 'تعذّر تحميل الكود الكامل للسكربت.'
                : 'Failed to load full script source.'
            );
            return;
          }
          const data = (await res.json()) as { script?: ScriptItem };
          if (data.script && typeof data.script.code === 'string') {
            setForm((prev) =>
              prev.id === script.id ? { ...prev, code: data.script!.code } : prev
            );
          }
        } catch {
          setEditorError(
            locale === 'ar'
              ? 'تعذّر تحميل الكود الكامل للسكربت.'
              : 'Failed to load full script source.'
          );
        } finally {
          setLoadingScriptCode(false);
        }
      })();
    }
  };

  const handleLuaFileUpload = (e: ChangeEvent<HTMLInputElement>) => {
    const file = e.target.files?.[0];
    if (!file) return;
    const reader = new FileReader();
    reader.onload = () => {
      const content = typeof reader.result === 'string' ? reader.result : '';
      const inferredSlug = sanitizeSlug(file.name);
      setForm((prev) => ({
        ...prev,
        code: content || prev.code,
        slug: prev.slug.trim() ? prev.slug : inferredSlug,
      }));
    };
    reader.readAsText(file);
    e.target.value = '';
  };

  const handleSaveScript = async (e: FormEvent) => {
    e.preventDefault();
    setEditorError(null);

    const cleanedSlug = sanitizeSlug(form.slug);
    const slugCheck = validateSlug(cleanedSlug);
    if (!slugCheck.valid) {
      setEditorError(slugCheck.error || 'Invalid slug');
      return;
    }
    if (!form.title.trim() || !form.gameName.trim() || !form.code.trim()) {
      setEditorError(
        locale === 'ar'
          ? 'يرجى تعبئة اسم السكربت واسم اللعبة وكود Lua.'
          : 'Script name, game name, and Lua source code are required.'
      );
      return;
    }
    if (!isSafeHttpImageUrl(form.customCoverUrl)) {
      setEditorError(
        locale === 'ar'
          ? 'رابط الصورة المخصصة يجب أن يبدأ بـ https://'
          : 'Custom cover URL must be a valid https:// URL.'
      );
      return;
    }

    setSavingScript(true);
    try {
      const isEdit = Boolean(form.id);
      const url = isEdit
        ? `/api/admin/scripts/${form.id}`
        : '/api/admin/scripts';
      const res = await adminFetch(url, {
        method: isEdit ? 'PUT' : 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          ...form,
          category: 'universal',
          slug: cleanedSlug,
          customCoverUrl: form.customCoverUrl.trim() || undefined,
          titleEn: form.titleEn.trim() || form.title.trim(),
          descriptionEn: form.descriptionEn.trim() || form.description.trim(),
        }),
      });
      if (revokedRef.current) return;
      const data = (await res.json()) as { script?: ScriptItem; error?: string };
      if (!res.ok || !data.script) {
        setEditorError(data.error || 'Could not save script');
        setSavingScript(false);
        return;
      }

      setEditorOpen(false);
      await fetchAllAdminData({ silent: true });
      onScriptsChanged();
    } catch {
      setEditorError('Network error while saving script');
    } finally {
      setSavingScript(false);
    }
  };

  const handleDeleteScript = async (id: string) => {
    try {
      const res = await adminFetch(`/api/admin/scripts/${id}`, {
        method: 'DELETE',
      });
      if (res.ok && !revokedRef.current) {
        setConfirmDeleteId(null);
        await fetchAllAdminData({ silent: true });
        onScriptsChanged();
      }
    } catch {
      setErrorBanner('Failed to delete script');
    }
  };

  const handleKillSwitchScript = async (script: ScriptItem) => {
    setKillingScriptId(script.id);
    setErrorBanner(null);
    try {
      const res = await adminFetch(`/api/admin/scripts/${script.id}/kill-switch`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          reason:
            locale === 'ar'
              ? `تم إيقاف السكربت (${script.title}) بشكل طارئ من قبل الإدارة.`
              : `Script (${script.titleEn || script.title}) was stopped via emergency Kill Switch.`,
        }),
      });
      if (revokedRef.current) return;
      const data = await res.json().catch(() => ({}));
      if (!res.ok) {
        setErrorBanner(data.error || 'Failed to activate kill switch');
        return;
      }
      setConfirmKillSwitchId(null);
      await fetchAllAdminData({ silent: true });
      onScriptsChanged();
      const kicked = Number(data.kickedLiveCount || data.flaggedSessionsCount || 0);
      const msg =
        locale === 'ar'
          ? `تم تنفيذ الإيقاف الطارئ للسكربت «${script.title}» وتعطيله فوراً${
              kicked > 0 ? ` مع طرد ${kicked} لاعب متصل.` : '.'
            }`
          : `Emergency Kill Switch executed for "${script.titleEn || script.title}"${
              kicked > 0 ? ` — ${kicked} live player(s) kicked immediately.` : '.'
            }`;
      setActionNotice(msg);
      window.setTimeout(() => {
        setActionNotice((prev) => (prev === msg ? null : prev));
      }, 6000);
    } catch {
      setErrorBanner('Network error while triggering kill switch');
    } finally {
      setKillingScriptId(null);
    }
  };

  const handleCreateKey = async (e: FormEvent) => {
    e.preventDefault();
    setKeyError(null);

    const customCheck = validateCustomAccessKey(customKeyInput);
    if (!customCheck.valid) {
      setKeyError(
        locale === 'ar'
          ? 'المفتاح المخصص يجب أن يكون بين 3 و 64 حرفاً (أحرف إنجليزية وأرقام والرموز - _ . فقط).'
          : customCheck.error || 'Invalid custom key format'
      );
      return;
    }

    setCreatingKey(true);
    try {
      const res = await adminFetch('/api/admin/keys', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          scriptId: keyScriptId,
          customKey: customCheck.normalized || undefined,
          note: keyNote.trim(),
          maxUses: keyMaxUses.trim() ? Number(keyMaxUses.trim()) : null,
          expiresInDays: keyExpiresDays.trim()
            ? Number(keyExpiresDays.trim())
            : null,
        }),
      });
      if (revokedRef.current) return;
      const data = (await res.json()) as { key?: ScriptKeyEntry; error?: string };
      if (!res.ok || !data.key) {
        setKeyError(
          res.status === 409 && locale === 'ar'
            ? 'هذا المفتاح مستخدم مسبقاً، يرجى اختيار مفتاح مختلف.'
            : data.error || 'Failed to generate key'
        );
        setCreatingKey(false);
        return;
      }
      setCustomKeyInput('');
      setKeyNote('');
      setKeyMaxUses('');
      setKeyExpiresDays('');
      await fetchAllAdminData({ silent: true });
    } catch {
      setKeyError('Network error while generating key');
    } finally {
      setCreatingKey(false);
    }
  };

  const handleToggleKey = async (id: string) => {
    setBusyKeyId(id);
    try {
      const res = await adminFetch(`/api/admin/keys/${id}/toggle`, {
        method: 'PATCH',
      });
      if (res.ok && !revokedRef.current) await fetchAllAdminData({ silent: true });
    } catch {
      setKeyError('Failed to update key');
    } finally {
      setBusyKeyId(null);
    }
  };

  const handleTogglePauseKey = async (id: string) => {
    setBusyKeyId(id);
    setKeyError(null);
    try {
      const res = await adminFetch(`/api/admin/keys/${id}/pause`, {
        method: 'PATCH',
      });
      if (res.ok && !revokedRef.current) await fetchAllAdminData({ silent: true });
    } catch {
      setKeyError('Failed to pause/resume key');
    } finally {
      setBusyKeyId(null);
    }
  };

  const handleExtendKey = async (id: string, days: number) => {
    setBusyKeyId(id);
    setKeyError(null);
    try {
      const res = await adminFetch(`/api/admin/keys/${id}/extend`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ days }),
      });
      if (res.ok && !revokedRef.current) {
        await fetchAllAdminData({ silent: true });
        const msg =
          locale === 'ar'
            ? `تم تمديد صلاحية المفتاح +${days} يوم بنجاح.`
            : `Key duration extended by +${days} days.`;
        setActionNotice(msg);
        window.setTimeout(() => {
          setActionNotice((prev) => (prev === msg ? null : prev));
        }, 4000);
      }
    } catch {
      setKeyError('Failed to extend key duration');
    } finally {
      setBusyKeyId(null);
    }
  };

  const handleResetKeyDevice = async (id: string) => {
    setKeyError(null);
    try {
      const res = await adminFetch(`/api/admin/keys/${id}/reset-hwid`, {
        method: 'POST',
      });
      if (res.ok && !revokedRef.current) await fetchAllAdminData({ silent: true });
    } catch {
      setKeyError('Failed to reset device lock');
    }
  };

  const handleDeleteKey = async (id: string) => {
    try {
      const res = await adminFetch(`/api/admin/keys/${id}`, {
        method: 'DELETE',
      });
      if (res.ok && !revokedRef.current) await fetchAllAdminData({ silent: true });
    } catch {
      setKeyError('Failed to delete key');
    }
  };

  const copyValue = async (key: string, value: string) => {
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
    setCopiedKey(key);
    window.setTimeout(() => setCopiedKey(null), 1600);
  };

  const handleAddAdmin = async (e: FormEvent) => {
    e.preventDefault();
    setAdminFormError(null);
    setAdminFormSuccess(null);

    const normalizedId = normalizeDiscordIdInput(newAdminId);
    const check = validateDiscordId(normalizedId);
    if (!check.valid) {
      setAdminFormError(
        locale === 'ar'
          ? 'معرف ديسكورد يجب أن يتكون من 17 إلى 20 رقماً فقط.'
          : check.error || 'Invalid Discord ID'
      );
      return;
    }

    setAddingAdmin(true);
    try {
      const res = await adminFetch('/api/admin/admins', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          discordId: normalizedId,
          label: newAdminLabel.trim(),
          role: newAdminRole,
        }),
      });
      if (revokedRef.current) return;
      const data = (await res.json()) as { error?: string };
      if (!res.ok) {
        setAdminFormError(data.error || 'Failed to add Discord ID');
        setAddingAdmin(false);
        return;
      }
      setNewAdminId('');
      setNewAdminLabel('');
      const addedRoleLabel =
        newAdminRole === 'owner'
          ? locale === 'ar'
            ? 'مالك'
            : 'Owner'
          : locale === 'ar'
          ? 'مشرف'
          : 'Admin';
      setNewAdminRole('admin');
      setAdminFormSuccess(
        locale === 'ar'
          ? `تمت إضافة ${normalizedId} بصلاحية ${addedRoleLabel} بنجاح — ستظهر لوحة الإدارة لديه تلقائياً.`
          : `Added ${normalizedId} as ${addedRoleLabel} — the Admin Console will appear for them automatically.`
      );
      await fetchAllAdminData({ silent: true });
    } catch {
      setAdminFormError('Network error while adding admin');
    } finally {
      setAddingAdmin(false);
    }
  };

  const handleUpdateAdminRole = async (discordId: string, nextRole: AdminRole) => {
    setAdminFormError(null);
    setAdminFormSuccess(null);
    setUpdatingAdminId(discordId);
    try {
      const res = await adminFetch(`/api/admin/admins/${discordId}`, {
        method: 'PATCH',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ role: nextRole }),
      });
      if (revokedRef.current) return;
      const data = (await res.json()) as { error?: string };
      if (!res.ok) {
        setAdminFormError(data.error || 'Failed to update admin role');
        return;
      }
      setAdminFormSuccess(
        locale === 'ar'
          ? `تم تحديث صلاحية ${discordId} إلى ${nextRole === 'owner' ? 'مالك' : 'مشرف'}.`
          : `Updated ${discordId} role to ${nextRole === 'owner' ? 'Owner' : 'Admin'}.`
      );
      await fetchAllAdminData({ silent: true });
    } catch {
      setAdminFormError('Network error while updating admin role');
    } finally {
      setUpdatingAdminId(null);
    }
  };

  const handleRemoveAdmin = async (discordId: string) => {
    setAdminFormError(null);
    setAdminFormSuccess(null);
    try {
      const res = await adminFetch(`/api/admin/admins/${discordId}`, {
        method: 'DELETE',
      });
      if (revokedRef.current) return;
      const data = (await res.json()) as { error?: string };
      if (!res.ok) {
        setAdminFormError(data.error || 'Cannot remove admin');
        return;
      }
      await fetchAllAdminData({ silent: true });
    } catch {
      setAdminFormError('Network error while removing admin');
    }
  };

  const handleBulkDeleteLogs = async (
    mode: 'all' | 'blocked' | 'older',
    olderThanDays = 7
  ) => {
    setCleaningLogs(true);
    setLogsFeedback(null);
    try {
      const params = new URLSearchParams({ mode });
      if (mode === 'older') {
        params.set('olderThanDays', String(olderThanDays));
      }
      const res = await adminFetch(`/api/admin/logs?${params.toString()}`, {
        method: 'DELETE',
      });
      if (revokedRef.current) return;
      const data = await res.json().catch(() => ({}));
      if (res.ok) {
        const deleted = Number(data.deletedCount || 0);
        setConfirmClearAllLogs(false);
        await refreshLogsAndSessionsSilent();
        setLogsFeedback(
          locale === 'ar'
            ? deleted > 0
              ? `تم حذف ${deleted} سجل بنجاح.`
              : 'لا توجد سجلات مطابقة للحذف.'
            : deleted > 0
            ? `Deleted ${deleted} log entries.`
            : 'No matching logs to delete.'
        );
        window.setTimeout(() => setLogsFeedback(null), 4000);
      }
    } finally {
      setCleaningLogs(false);
    }
  };

  const handleDeleteSingleLog = async (id: string) => {
    try {
      const res = await adminFetch(`/api/admin/logs/${id}`, {
        method: 'DELETE',
      });
      if (res.ok && !revokedRef.current) {
        setLogs((prev) => prev.filter((item) => item.id !== id));
        setLogsTotalCount((prev) => Math.max(0, prev - 1));
      }
    } catch {
      // ignore
    }
  };

  const handleSaveAnnouncement = async (e: FormEvent) => {
    e.preventDefault();
    setAnnouncementError(null);
    setAnnouncementSaved(false);

    if (
      announcementForm.enabled &&
      !announcementForm.messageAr.trim() &&
      !announcementForm.messageEn.trim()
    ) {
      setAnnouncementError(
        locale === 'ar'
          ? 'يرجى كتابة نص الإعلان قبل التفعيل.'
          : 'Please enter an announcement message when enabled.'
      );
      return;
    }

    if (
      announcementForm.linkUrl?.trim() &&
      !isSafeAnnouncementUrl(announcementForm.linkUrl)
    ) {
      setAnnouncementError(
        locale === 'ar'
          ? 'الرابط يجب أن يكون رابط https:// آمن أو وسم مثل #catalog.'
          : 'Link URL must be a safe anchor (e.g. #catalog) or public https:// URL.'
      );
      return;
    }

    setSavingAnnouncement(true);
    try {
      const res = await adminFetch('/api/admin/announcement', {
        method: 'PUT',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          enabled: announcementForm.enabled,
          tone: announcementForm.tone,
          messageAr: announcementForm.messageAr,
          messageEn: announcementForm.messageEn,
          linkLabelAr: announcementForm.linkLabelAr || '',
          linkLabelEn: announcementForm.linkLabelEn || '',
          linkUrl: announcementForm.linkUrl || '',
        }),
      });
      if (revokedRef.current) return;
      const data = (await res.json()) as {
        announcement?: PlatformAnnouncement;
        error?: string;
      };
      if (!res.ok || !data.announcement) {
        setAnnouncementError(data.error || 'Failed to save announcement');
        return;
      }
      setAnnouncementForm(normalizeAnnouncement(data.announcement));
      setAnnouncementSaved(true);
      onScriptsChanged();
      window.setTimeout(() => setAnnouncementSaved(false), 3000);
    } catch {
      setAnnouncementError('Network error while saving announcement');
    } finally {
      setSavingAnnouncement(false);
    }
  };

  const handleManualRefresh = async () => {
    const ok = await verifyAdminAccess();
    if (ok) {
      await fetchAllAdminData();
    }
  };

  const previewSlug = sanitizeSlug(form.slug || 'my-script') || 'my-script';
  const previewRawId = form.rawId || '<auto-id>';
  const previewRawUrl = `${origin.replace(/\/+$/, '')}/loader/${previewRawId}/${previewSlug}.lua`;
  const previewLoadstring =
    form.protectionMode === 'keyed'
      ? `script_key="YOUR_HAVEN_KEY"\nloadstring(game:HttpGet("${previewRawUrl}", true))()`
      : `loadstring(game:HttpGet("${previewRawUrl}", true))()`;

  const scriptTitleMap = useMemo(() => {
    const map = new Map<string, string>();
    for (const s of scripts) {
      map.set(s.id, locale === 'ar' ? s.title : s.titleEn || s.title);
    }
    return map;
  }, [scripts, locale]);

  const codeLineCount = useMemo(() => countNewlines(form.code), [form.code]);

  const navItems: {
    id: AdminTab;
    icon: typeof FileCode2;
    label: string;
    count: number;
    liveOnline?: number;
    suspiciousCount?: number;
  }[] = [
    {
      id: 'scripts',
      icon: FileCode2,
      label: t.admin.tabs.scripts,
      count: scripts.length,
    },
    {
      id: 'players',
      icon: Users,
      label: t.admin.tabs.players,
      count: sessions.length,
      liveOnline: onlinePlayersCount,
      suspiciousCount: suspicious.length,
    },
    {
      id: 'keys',
      icon: KeyRound,
      label: t.admin.tabs.keys,
      count: activeKeysCount,
    },
    {
      id: 'logs',
      icon: Activity,
      label: t.admin.tabs.logs,
      count: logsTotalCount,
    },
    {
      id: 'admins',
      icon: Shield,
      label: t.admin.tabs.admins,
      count: admins.length,
    },
    {
      id: 'announcement',
      icon: Megaphone,
      label: t.admin.tabs.announcement,
      count: announcementForm.enabled ? 1 : 0,
    },
  ];

  const streamLabel =
    streamState === 'connected'
      ? locale === 'ar'
        ? 'بث مباشر'
        : 'Live Stream'
      : streamState === 'reconnecting'
      ? locale === 'ar'
        ? 'إعادة الاتصال...'
        : 'Reconnecting...'
      : streamState === 'connecting'
      ? locale === 'ar'
        ? 'جارٍ الاتصال...'
        : 'Connecting...'
      : locale === 'ar'
      ? 'غير متصل'
      : 'Offline';

  return (
    <div className="flex min-h-screen flex-col bg-[#0B0E14] text-slate-100">
      {/* ================================================================== */}
      {/* 2-TIER EXECUTIVE TOP-DOCK COMMAND SHELL (Full-Width Workspace)     */}
      {/* ================================================================== */}
      <header className="sticky top-0 z-30 border-b border-slate-200/[0.08] bg-[#0D111B]/95 backdrop-blur-xl">
        {/* Tier 1: Brand Breadcrumb + Live Telemetry + Identity & Actions */}
        <div className="mx-auto flex h-16 max-w-[1440px] items-center justify-between gap-4 px-5 sm:px-8">
          <div className="flex items-center gap-3 min-w-0">
            <HavenEmblem className="h-8 w-8 shrink-0" />
            <div className="flex items-center gap-2 text-sm min-w-0">
              <span
                dir="ltr"
                className="font-display font-bold tracking-tight text-white whitespace-nowrap"
              >
                Haven hub
              </span>
              <span aria-hidden="true" className="text-slate-600">
                /
              </span>
              <span className="truncate font-semibold text-slate-300">
                {t.admin.sidebarTitle}
              </span>
            </div>
          </div>

          <div className="flex items-center gap-2.5 sm:gap-3 shrink-0">
            {/* Genuine SSE Connection Telemetry */}
            <div
              className="hidden md:inline-flex items-center gap-1.5 text-xs font-medium whitespace-nowrap"
              title={
                locale === 'ar'
                  ? 'اتصال البث الفوري مع الخادم'
                  : 'Real-time server stream status'
              }
            >
              {streamState === 'connected' ? (
                <span className="h-2 w-2 rounded-full bg-emerald-400 animate-pulse" />
              ) : (
                <Radio
                  className={`h-3.5 w-3.5 ${
                    streamState === 'disconnected'
                      ? 'text-rose-400'
                      : 'text-amber-400 animate-pulse'
                  }`}
                  aria-hidden="true"
                />
              )}
              <span
                className={
                  streamState === 'connected'
                    ? 'text-emerald-400'
                    : streamState === 'disconnected'
                    ? 'text-rose-400'
                    : 'text-amber-300'
                }
              >
                {streamLabel}
              </span>
            </div>

            <span aria-hidden="true" className="hidden md:block h-4 w-px bg-slate-200/10" />

            {/* Compact Admin Identity */}
            <div className="hidden lg:flex items-center gap-2">
              {user.avatarUrl ? (
                <img
                  src={user.avatarUrl}
                  alt={user.displayName}
                  referrerPolicy="no-referrer"
                  className="h-7 w-7 rounded-full border border-slate-200/15 object-cover shrink-0"
                />
              ) : (
                <div className="flex h-7 w-7 items-center justify-center rounded-full border border-slate-200/15 bg-[#161C2C] font-display text-[11px] font-bold text-red-300 shrink-0">
                  {user.displayName.slice(0, 2).toUpperCase()}
                </div>
              )}
              <div className="leading-tight">
                <p className="max-w-[120px] truncate text-xs font-semibold text-white">
                  {user.displayName}
                </p>
                <p className="text-[10px] text-slate-400">
                  {verifyingAccess
                    ? locale === 'ar'
                      ? 'جارٍ التحقق...'
                      : 'Verifying...'
                    : user.role === 'owner'
                    ? t.admin.roleOwner
                    : t.admin.roleAdmin}
                </p>
              </div>
            </div>

            <button
              type="button"
              onClick={handleManualRefresh}
              disabled={loading}
              aria-label={t.admin.refresh}
              title={t.admin.refresh}
              className="inline-flex h-9 items-center gap-1.5 rounded-lg border border-slate-200/[0.09] bg-[#111622] px-3 text-xs font-medium text-slate-300 transition-colors hover:border-red-400/45 hover:text-white disabled:opacity-50 whitespace-nowrap cursor-pointer"
            >
              <RefreshCw
                className={`h-3.5 w-3.5 shrink-0 ${loading ? 'animate-spin' : ''}`}
                aria-hidden="true"
              />
              <span className="hidden sm:inline">{t.admin.refresh}</span>
            </button>

            <button
              type="button"
              onClick={onBackHome}
              className="inline-flex h-9 items-center gap-1.5 rounded-lg border border-slate-200/[0.09] bg-[#111622] px-3 text-xs font-medium text-slate-300 transition-colors hover:border-slate-200/25 hover:text-white whitespace-nowrap cursor-pointer"
            >
              {isRtl ? (
                <ArrowRight className="h-3.5 w-3.5 shrink-0" aria-hidden="true" />
              ) : (
                <ArrowLeft className="h-3.5 w-3.5 shrink-0" aria-hidden="true" />
              )}
              <span className="hidden sm:inline">{t.admin.backToSite}</span>
            </button>

            <button
              type="button"
              onClick={openCreateEditor}
              className="inline-flex h-9 items-center gap-1.5 rounded-lg bg-red-600 px-3.5 text-xs font-bold text-white transition-colors hover:bg-red-500 whitespace-nowrap cursor-pointer"
            >
              <Plus className="h-4 w-4 shrink-0" aria-hidden="true" />
              <span className="hidden sm:inline">{t.admin.newScript}</span>
            </button>

            <button
              type="button"
              onClick={onSignOut}
              aria-label={t.admin.signOut}
              title={t.admin.signOut}
              className="flex h-9 w-9 items-center justify-center rounded-lg border border-slate-200/[0.09] bg-[#111622] text-slate-400 transition-colors hover:border-rose-500/45 hover:text-rose-300 shrink-0 cursor-pointer"
            >
              <LogOut className="h-4 w-4" aria-hidden="true" />
            </button>
          </div>
        </div>

        {/* Tier 2: Precision Horizontal Workspace Tab Rail */}
        <div className="border-t border-slate-200/[0.06] bg-[#0B0E14]/70">
          <nav
            aria-label="Admin Navigation"
            className="mx-auto flex max-w-[1440px] items-center gap-1 overflow-x-auto px-5 sm:px-8"
          >
            {navItems.map(({ id, icon: Icon, label, count, liveOnline, suspiciousCount }) => {
              const active = activeTab === id;
              return (
                <button
                  key={id}
                  type="button"
                  onClick={() => handleSelectTab(id)}
                  className={`relative inline-flex items-center gap-2 border-b-2 px-3.5 py-3 text-xs font-semibold transition-colors whitespace-nowrap shrink-0 cursor-pointer ${
                    active
                      ? 'border-red-500 text-white'
                      : 'border-transparent text-slate-400 hover:text-slate-200'
                  }`}
                >
                  <Icon
                    className={`h-3.5 w-3.5 shrink-0 ${
                      active ? 'text-red-400' : 'text-slate-500'
                    }`}
                    aria-hidden="true"
                  />
                  <span>{label}</span>
                  {typeof liveOnline === 'number' && liveOnline > 0 && (
                    <span className="inline-flex items-center gap-1 font-mono text-[11px] font-bold text-emerald-400 tabular-nums">
                      <span className="h-1.5 w-1.5 rounded-full bg-emerald-400 animate-pulse" />
                      {liveOnline}
                    </span>
                  )}
                  {typeof suspiciousCount === 'number' && suspiciousCount > 0 && (
                    <span
                      title={
                        locale === 'ar'
                          ? `${suspiciousCount} حساب مشبوه`
                          : `${suspiciousCount} suspicious`
                      }
                      className="inline-flex items-center gap-0.5 font-mono text-[11px] font-bold text-rose-400 tabular-nums"
                    >
                      <AlertTriangle className="h-3 w-3 shrink-0" aria-hidden="true" />
                      {suspiciousCount}
                    </span>
                  )}
                  {!(id === 'players' && ((liveOnline ?? 0) > 0 || (suspiciousCount ?? 0) > 0)) && (
                    <span
                      className={`font-mono text-[11px] tabular-nums ${
                        active ? 'text-red-300' : 'text-slate-500'
                      }`}
                    >
                      {count}
                    </span>
                  )}
                </button>
              );
            })}
          </nav>
        </div>
      </header>

      {/* ================================================================== */}
      {/* FULL-WIDTH EXECUTIVE WORKSPACE CANVAS                              */}
      {/* ================================================================== */}
      <main className="mx-auto w-full max-w-[1440px] flex-1 px-5 py-6 sm:px-8 sm:py-8 space-y-6">
        {/* Live Extraction / Suspicious Alert Banner */}
        {suspiciousAlert && (
          <div
            role="alert"
            className="haven-live-flash flex flex-wrap items-center justify-between gap-3 rounded-xl border border-rose-500/45 bg-rose-500/[0.12] px-4 py-3 text-xs text-rose-100"
          >
            <div className="flex items-center gap-2.5 min-w-0">
              <AlertTriangle className="h-4 w-4 shrink-0 text-rose-400 animate-pulse" aria-hidden="true" />
              <span className="truncate">
                {locale === 'ar' ? (
                  <>
                    تم رصد محاولة استخراج وطرد الحساب{' '}
                    <strong className="text-white">{suspiciousAlert.username}</strong>{' '}
                    {suspiciousAlert.robloxUserId && suspiciousAlert.robloxUserId !== '0'
                      ? `(ID: ${suspiciousAlert.robloxUserId}) `
                      : ''}
                    على سكربت{' '}
                    <strong className="text-rose-300">{suspiciousAlert.scriptTitle}</strong>{' '}
                    وإضافته إلى قائمة المشبوهين.
                  </>
                ) : (
                  <>
                    Extraction attempt detected & kicked:{' '}
                    <strong className="text-white">{suspiciousAlert.username}</strong> on{' '}
                    <strong className="text-rose-300">{suspiciousAlert.scriptTitle}</strong> — flagged as suspicious.
                  </>
                )}
              </span>
            </div>
            <div className="flex items-center gap-2 shrink-0">
              <button
                type="button"
                onClick={handleJumpToLivePlayers}
                className="rounded-lg bg-rose-600 px-3 py-1 text-[11px] font-bold text-white transition-colors hover:bg-rose-500 whitespace-nowrap cursor-pointer"
              >
                {locale === 'ar' ? 'فتح قائمة المشبوهين' : 'Inspect Suspicious'}
              </button>
              <button
                type="button"
                onClick={() => setSuspiciousAlert(null)}
                aria-label="Dismiss"
                className="rounded p-1 text-rose-200/70 hover:text-white cursor-pointer"
              >
                <X className="h-3.5 w-3.5" aria-hidden="true" />
              </button>
            </div>
          </div>
        )}

        {/* Live Script Execution Arrival Banner */}
        {liveBanner && (
          <div
            role="status"
            className="haven-live-flash flex flex-wrap items-center justify-between gap-3 rounded-xl border border-red-500/40 bg-red-500/[0.1] px-4 py-3 text-xs text-red-100"
          >
            <div className="flex items-center gap-2.5 min-w-0">
              <span className="h-2 w-2 rounded-full bg-emerald-400 animate-pulse shrink-0" />
              <span className="truncate">
                {locale === 'ar' ? (
                  <>
                    اللاعب <strong className="text-white">{liveBanner.username}</strong>{' '}
                    يشغّل <strong className="text-red-300">{liveBanner.scriptTitle}</strong>{' '}
                    الآن في {liveBanner.gameName}
                    {liveBanner.executor ? (
                      <span className="text-red-200"> ({liveBanner.executor})</span>
                    ) : null}
                  </>
                ) : (
                  <>
                    Player <strong className="text-white">{liveBanner.username}</strong>{' '}
                    just launched <strong className="text-red-300">{liveBanner.scriptTitle}</strong>{' '}
                    in {liveBanner.gameName}
                    {liveBanner.executor ? (
                      <span className="text-red-200"> via {liveBanner.executor}</span>
                    ) : null}
                  </>
                )}
              </span>
            </div>
            <div className="flex items-center gap-2 shrink-0">
              <button
                type="button"
                onClick={handleJumpToLivePlayers}
                className="rounded-lg bg-red-600 px-3 py-1 text-[11px] font-bold text-white transition-colors hover:bg-red-500 whitespace-nowrap cursor-pointer"
              >
                {locale === 'ar' ? 'عرض الجلسة والتحكم' : 'View & Control'}
              </button>
              <button
                type="button"
                onClick={() => setLiveBanner(null)}
                aria-label="Dismiss"
                className="rounded p-1 text-red-200/70 hover:text-white cursor-pointer"
              >
                <X className="h-3.5 w-3.5" aria-hidden="true" />
              </button>
            </div>
          </div>
        )}

        {actionNotice && (
          <div
            role="status"
            className="flex items-center justify-between gap-3 rounded-xl border border-amber-500/35 bg-amber-500/10 px-4 py-3 text-xs text-amber-100"
          >
            <span>{actionNotice}</span>
            <button
              type="button"
              onClick={() => setActionNotice(null)}
              aria-label="Dismiss"
              className="text-amber-300 hover:text-white cursor-pointer"
            >
              <X className="h-4 w-4" aria-hidden="true" />
            </button>
          </div>
        )}

        {errorBanner && (
          <div
            role="alert"
            className="flex items-center justify-between gap-3 rounded-xl border border-rose-500/35 bg-rose-500/10 px-4 py-3 text-xs text-rose-200"
          >
            <span>{errorBanner}</span>
            <button
              type="button"
              onClick={() => setErrorBanner(null)}
              className="text-rose-300 hover:text-white cursor-pointer"
            >
              <X className="h-4 w-4" aria-hidden="true" />
            </button>
          </div>
        )}

        {/* Unified Single-Elevation 4-Column Executive KPI Bar (hidden on Players tab which has its own dedicated moderation metrics bar) */}
        {activeTab !== 'players' && (
        <section
          aria-label="Executive metrics"
          className="haven-surface grid grid-cols-2 divide-x divide-y divide-slate-200/[0.07] rtl:divide-x-reverse overflow-hidden rounded-xl lg:grid-cols-4 lg:divide-y-0"
        >
          <button
            type="button"
            onClick={handleJumpToLivePlayers}
            className="group px-6 py-5 text-start transition-colors hover:bg-slate-200/[0.03] cursor-pointer"
          >
            <div className="flex items-center justify-between text-xs text-slate-400">
              <span className="font-medium">
                {locale === 'ar' ? 'اللاعبون المتصلون الآن' : 'Live Players Now'}
              </span>
              <Users className="h-4 w-4 text-emerald-400" aria-hidden="true" />
            </div>
            <div className="mt-2 flex items-baseline gap-2.5">
              <p className="font-mono text-2xl font-bold tabular-nums text-emerald-400">
                {onlinePlayersCount}
              </p>
              <span className="text-[11px] text-slate-500 tabular-nums">
                / {sessions.length} {locale === 'ar' ? 'جلسة' : 'tracked'}
              </span>
            </div>
          </button>

          <button
            type="button"
            onClick={() => handleSelectTab('scripts')}
            className="group px-6 py-5 text-start transition-colors hover:bg-slate-200/[0.03] cursor-pointer"
          >
            <div className="flex items-center justify-between text-xs text-slate-400">
              <span className="font-medium">{t.admin.tabs.scripts}</span>
              <FileCode2 className="h-4 w-4 text-red-400" aria-hidden="true" />
            </div>
            <div className="mt-2 flex items-baseline gap-2.5">
              <p className="font-mono text-2xl font-bold tabular-nums text-white">
                {stats.totalScripts}
              </p>
              <span className="text-[11px] text-slate-500 tabular-nums">
                · {uniqueGames.length} {locale === 'ar' ? 'ألعاب' : 'games'}
              </span>
            </div>
          </button>

          <button
            type="button"
            onClick={() => handleSelectTab('logs')}
            className="group px-6 py-5 text-start transition-colors hover:bg-slate-200/[0.03] cursor-pointer"
          >
            <div className="flex items-center justify-between text-xs text-slate-400">
              <span className="font-medium">
                {locale === 'ar' ? 'إجمالي التشغيلات' : 'Total Executions'}
              </span>
              <ShieldCheck className="h-4 w-4 text-red-400" aria-hidden="true" />
            </div>
            <p className="mt-2 font-mono text-2xl font-bold tabular-nums text-white">
              {formatCompactNumber(stats.totalHits)}
            </p>
          </button>

          <button
            type="button"
            onClick={handleJumpToLivePlayers}
            className="group px-6 py-5 text-start transition-colors hover:bg-slate-200/[0.03] cursor-pointer"
          >
            <div className="flex items-center justify-between text-xs text-slate-400">
              <span className="font-medium">
                {locale === 'ar' ? 'محاولات محظورة' : 'Blocked Attempts'}
              </span>
              <ShieldAlert
                className={`h-4 w-4 ${
                  suspicious.length > 0 ? 'text-rose-400' : 'text-amber-400'
                }`}
                aria-hidden="true"
              />
            </div>
            <div className="mt-2 flex items-baseline gap-2.5">
              <p className="font-mono text-2xl font-bold tabular-nums text-amber-400">
                {formatCompactNumber(totalBlockedAttempts)}
              </p>
              {suspicious.length > 0 && (
                <span className="text-[11px] font-semibold text-rose-400 tabular-nums">
                  · {suspicious.length}{' '}
                  {locale === 'ar' ? 'مشبوه' : 'suspicious'}
                </span>
              )}
            </div>
          </button>
        </section>
        )}

        {/* ================================================================ */}
        {/* TAB 1: SCRIPTS MANAGER                                           */}
        {/* ================================================================ */}
        {activeTab === 'scripts' && (
          <section className="space-y-4">
            <div className="flex flex-col gap-3 sm:flex-row sm:items-center sm:justify-between">
              <div className="relative flex-1 max-w-md">
                <Search
                  className="pointer-events-none absolute top-1/2 start-3.5 h-4 w-4 -translate-y-1/2 text-slate-500"
                  aria-hidden="true"
                />
                <input
                  type="text"
                  value={searchQuery}
                  onChange={(e) => setSearchQuery(e.target.value)}
                  placeholder={t.library.searchPlaceholder}
                  aria-label={t.library.searchPlaceholder}
                  className="w-full rounded-xl border border-slate-200/[0.09] bg-[#111622] py-2.5 ps-10 pe-9 text-sm text-white placeholder:text-slate-500 focus:border-red-400 focus:outline-none"
                />
                {searchQuery && (
                  <button
                    type="button"
                    onClick={() => setSearchQuery('')}
                    aria-label={t.hero.clearSearch}
                    className="absolute top-1/2 end-2.5 -translate-y-1/2 text-slate-500 hover:text-white cursor-pointer"
                  >
                    <X className="h-4 w-4" aria-hidden="true" />
                  </button>
                )}
              </div>

              {uniqueGames.length > 0 && (
                <div className="relative w-full sm:w-56">
                  <select
                    value={gameFilter}
                    onChange={(e) => setGameFilter(e.target.value)}
                    aria-label={t.admin.allGamesFilter}
                    className="w-full appearance-none rounded-xl border border-slate-200/[0.09] bg-[#111622] py-2.5 ps-3.5 pe-9 text-xs font-medium text-slate-200 focus:border-red-400 focus:outline-none cursor-pointer"
                  >
                    <option value="all">
                      {t.admin.allGamesFilter} ({scripts.length})
                    </option>
                    {uniqueGames.map((g) => (
                      <option key={g.gameName} value={g.gameName}>
                        {g.gameName} ({g.count})
                      </option>
                    ))}
                  </select>
                  <ChevronDown
                    className="pointer-events-none absolute top-1/2 end-3 h-3.5 w-3.5 -translate-y-1/2 text-slate-400"
                    aria-hidden="true"
                  />
                </div>
              )}
            </div>

            <div className="haven-surface overflow-x-auto rounded-xl">
              <table className="w-full border-collapse text-sm">
                <thead>
                  <tr className="border-b border-slate-200/[0.08] bg-[#0E131E]/60 text-xs font-semibold text-slate-400">
                    <th className="px-6 py-3.5 text-start">{t.admin.table.script}</th>
                    <th className="px-6 py-3.5 text-start">{t.admin.table.slug}</th>
                    <th className="px-6 py-3.5 text-start">{t.admin.table.status}</th>
                    <th className="px-6 py-3.5 text-end">{t.admin.table.hits}</th>
                    <th className="px-6 py-3.5 text-end">{t.admin.table.actions}</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-200/[0.06]">
                  {loading ? (
                    <tr>
                      <td colSpan={5} className="px-6 py-12 text-center text-xs text-slate-500">
                        ...
                      </td>
                    </tr>
                  ) : filteredScripts.length === 0 ? (
                    <tr>
                      <td colSpan={5} className="px-6 py-14 text-center">
                        <p className="text-sm text-slate-400">
                          {scripts.length === 0
                            ? t.admin.noScripts
                            : t.admin.noMatchingScripts}
                        </p>
                        {scripts.length === 0 && (
                          <button
                            type="button"
                            onClick={openCreateEditor}
                            className="mt-4 inline-flex items-center gap-1.5 rounded-lg bg-red-600 px-4 py-2 text-xs font-bold text-white hover:bg-red-500 cursor-pointer"
                          >
                            <Plus className="h-4 w-4" aria-hidden="true" />
                            <span>{t.admin.newScript}</span>
                          </button>
                        )}
                      </td>
                    </tr>
                  ) : (
                    filteredScripts.map((script) => {
                      const title =
                        locale === 'ar'
                          ? script.title
                          : script.titleEn || script.title;
                      const protectionMode =
                        script.protectionMode === 'keyed' ? 'keyed' : 'shield';
                      const rawPath = buildRawPath(script.slug, script.rawId);
                      const rawUrl = buildRawUrl(origin, script.slug, script.rawId);
                      const loadstring = buildLoadstring(
                        origin,
                        script.slug,
                        script.rawId,
                        protectionMode
                      );
                      const coverSrc =
                        script.customCoverUrl?.trim() ||
                        COVER_IMAGES[script.coverKey] ||
                        COVER_IMAGES.universal;
                      const statusColor =
                        script.status === 'active'
                          ? 'text-emerald-400'
                          : script.status === 'updating'
                          ? 'text-amber-400'
                          : 'text-rose-400';

                      return (
                        <tr
                          key={script.id}
                          className="transition-colors hover:bg-slate-200/[0.025]"
                        >
                          <td className="px-6 py-4">
                            <div className="flex items-center gap-3.5 min-w-0">
                              <img
                                src={coverSrc}
                                alt={title}
                                referrerPolicy="no-referrer"
                                className="h-10 w-16 shrink-0 rounded-lg border border-slate-200/[0.09] object-cover"
                              />
                              <div className="min-w-0">
                                <p className="truncate font-semibold text-white">
                                  {title}
                                </p>
                                <p className="mt-0.5 truncate text-xs text-slate-400">
                                  <span className="font-semibold text-red-400">
                                    {script.gameName}
                                  </span>{' '}
                                  ·{' '}
                                  <span className="font-mono">
                                    v{script.version.replace(/^v/i, '')}
                                  </span>{' '}
                                  ·{' '}
                                  <span>{t.library.visibility[script.visibility]}</span>
                                </p>
                              </div>
                            </div>
                          </td>

                          <td className="px-6 py-4">
                            <span
                              dir="ltr"
                              title={rawPath}
                              className="block max-w-[260px] truncate text-left font-mono text-xs text-red-300"
                            >
                              {rawPath}
                            </span>
                          </td>

                          <td className="px-6 py-4 text-xs whitespace-nowrap">
                            <span className={`font-semibold ${statusColor}`}>
                              {t.library.status[script.status]}
                            </span>
                            <span className="mx-1.5 text-slate-600">·</span>
                            <span className="text-slate-300">
                              {t.library.protection[protectionMode]}
                            </span>
                          </td>

                          <td className="px-6 py-4 text-end font-mono text-xs tabular-nums whitespace-nowrap">
                            <span className="text-emerald-400">
                              {script.hits.toLocaleString()}
                            </span>
                            <span className="mx-1 text-slate-600">/</span>
                            <span className="text-amber-400">
                              {(script.blockedHits || 0).toLocaleString()}
                            </span>
                          </td>

                          <td className="px-6 py-4">
                            <div className="flex items-center justify-end gap-1.5">
                              <button
                                type="button"
                                onClick={() =>
                                  copyValue(`ls-${script.id}`, loadstring)
                                }
                                aria-label={`Copy loadstring for ${script.slug}`}
                                title={t.library.copyLoader}
                                className="rounded-lg border border-slate-200/[0.09] bg-[#0B0E14] p-2 text-slate-300 transition-colors hover:border-red-400/50 hover:text-white cursor-pointer"
                              >
                                {copiedKey === `ls-${script.id}` ? (
                                  <Check
                                    className="h-3.5 w-3.5 text-red-400"
                                    aria-hidden="true"
                                  />
                                ) : (
                                  <Copy className="h-3.5 w-3.5" aria-hidden="true" />
                                )}
                              </button>
                              <button
                                type="button"
                                onClick={() =>
                                  copyValue(`url-${script.id}`, rawUrl)
                                }
                                aria-label={`Copy loader URL for ${script.slug}`}
                                title={t.library.copyRawUrl}
                                className="rounded-lg border border-slate-200/[0.09] bg-[#0B0E14] p-2 text-slate-300 transition-colors hover:border-red-400/50 hover:text-white cursor-pointer"
                              >
                                {copiedKey === `url-${script.id}` ? (
                                  <Check
                                    className="h-3.5 w-3.5 text-red-400"
                                    aria-hidden="true"
                                  />
                                ) : (
                                  <Link2 className="h-3.5 w-3.5" aria-hidden="true" />
                                )}
                              </button>
                              <button
                                type="button"
                                onClick={() => onInspectRaw(script)}
                                aria-label={`Preview loader for ${script.slug}`}
                                title={t.library.inspectRaw}
                                className="rounded-lg border border-slate-200/[0.09] bg-[#0B0E14] p-2 text-slate-300 transition-colors hover:border-red-400/50 hover:text-white cursor-pointer"
                              >
                                <ShieldCheck
                                  className="h-3.5 w-3.5"
                                  aria-hidden="true"
                                />
                              </button>
                              <button
                                type="button"
                                onClick={() => openEditEditor(script)}
                                aria-label={`Edit ${script.slug}`}
                                title={t.admin.editScript}
                                className="rounded-lg border border-slate-200/[0.09] bg-[#0B0E14] p-2 text-slate-300 transition-colors hover:border-red-400/50 hover:text-white cursor-pointer"
                              >
                                <Pencil className="h-3.5 w-3.5" aria-hidden="true" />
                              </button>

                              {confirmKillSwitchId === script.id ? (
                                <div className="flex items-center gap-1">
                                  <button
                                    type="button"
                                    disabled={killingScriptId === script.id}
                                    onClick={() => handleKillSwitchScript(script)}
                                    className="rounded-lg bg-amber-500 px-2.5 py-1.5 text-xs font-bold text-[#0B0E14] hover:bg-amber-400 whitespace-nowrap cursor-pointer disabled:opacity-50"
                                  >
                                    {t.admin.confirmKillSwitch}
                                  </button>
                                  <button
                                    type="button"
                                    onClick={() => setConfirmKillSwitchId(null)}
                                    aria-label={t.admin.cancel}
                                    className="rounded-lg border border-slate-200/[0.09] p-1.5 text-slate-400 hover:text-white cursor-pointer"
                                  >
                                    <X className="h-3.5 w-3.5" aria-hidden="true" />
                                  </button>
                                </div>
                              ) : (
                                <button
                                  type="button"
                                  disabled={
                                    script.visibility === 'disabled' &&
                                    script.status === 'patched'
                                  }
                                  onClick={() => {
                                    setConfirmDeleteId(null);
                                    setConfirmKillSwitchId(script.id);
                                  }}
                                  aria-label={`Kill switch ${script.slug}`}
                                  title={t.admin.killSwitch}
                                  className="rounded-lg border border-amber-500/30 bg-amber-500/[0.09] p-2 text-amber-300 transition-colors hover:border-amber-400/60 hover:bg-amber-500/20 disabled:opacity-30 disabled:cursor-not-allowed cursor-pointer"
                                >
                                  <PowerOff className="h-3.5 w-3.5" aria-hidden="true" />
                                </button>
                              )}

                              {confirmDeleteId === script.id ? (
                                <div className="flex items-center gap-1">
                                  <button
                                    type="button"
                                    onClick={() => handleDeleteScript(script.id)}
                                    className="rounded-lg bg-rose-600 px-2.5 py-1.5 text-xs font-semibold text-white hover:bg-rose-500 whitespace-nowrap cursor-pointer"
                                  >
                                    {t.admin.confirmDelete}
                                  </button>
                                  <button
                                    type="button"
                                    onClick={() => setConfirmDeleteId(null)}
                                    aria-label={t.admin.cancel}
                                    className="rounded-lg border border-slate-200/[0.09] p-1.5 text-slate-400 hover:text-white cursor-pointer"
                                  >
                                    <X className="h-3.5 w-3.5" aria-hidden="true" />
                                  </button>
                                </div>
                              ) : (
                                <button
                                  type="button"
                                  onClick={() => {
                                    setConfirmKillSwitchId(null);
                                    setConfirmDeleteId(script.id);
                                  }}
                                  aria-label={`Delete ${script.slug}`}
                                  title={t.admin.delete}
                                  className="rounded-lg border border-slate-200/[0.09] bg-[#0B0E14] p-2 text-slate-400 transition-colors hover:border-rose-500/50 hover:text-rose-400 cursor-pointer"
                                >
                                  <Trash2 className="h-3.5 w-3.5" aria-hidden="true" />
                                </button>
                              )}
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
        )}

        {/* ================================================================ */}
        {/* TAB 2: DEDICATED LIVE PLAYERS, BROADCAST & ANTI-TAMPER CENTER    */}
        {/* ================================================================ */}
        {activeTab === 'players' && (
          <PlayersControlPanel
            locale={locale}
            adminFetch={adminFetch}
            scripts={scripts}
            sessions={sessions}
            bans={bans}
            suspicious={suspicious}
            recentSessionIds={recentSessionIds}
            recentSuspiciousIds={recentSuspiciousIds}
            streamConnected={streamState === 'connected'}
            copiedKey={copiedKey}
            onCopy={(text, id) => copyValue(id, text)}
            onRefreshSilent={refreshLogsAndSessionsSilent}
          />
        )}

        {/* ================================================================ */}
        {/* TAB 3: ACCESS KEYS                                               */}
        {/* ================================================================ */}
        {activeTab === 'keys' && (
          <section className="grid gap-6 lg:grid-cols-12">
            <form
              onSubmit={handleCreateKey}
              className="haven-surface h-fit rounded-xl p-6 space-y-4 lg:col-span-4"
            >
              <div className="flex items-center gap-2.5">
                <KeyRound className="h-5 w-5 text-red-400" aria-hidden="true" />
                <h2 className="text-base font-bold text-white">
                  {t.admin.keysSection.createTitle}
                </h2>
              </div>
              <p className="text-xs leading-relaxed text-slate-400">
                {t.admin.keysSection.createSubtitle}
              </p>

              <div>
                <label
                  htmlFor="key-script-scope"
                  className="mb-1.5 block text-xs font-semibold text-slate-300"
                >
                  {t.admin.keysSection.scriptScope}
                </label>
                <select
                  id="key-script-scope"
                  value={keyScriptId}
                  onChange={(e) => setKeyScriptId(e.target.value)}
                  className="w-full rounded-lg border border-slate-200/[0.1] bg-[#0B0E14] px-3.5 py-2.5 text-sm text-white focus:border-red-400 focus:outline-none"
                >
                  <option value="all">{t.admin.keysSection.allScripts}</option>
                  {scripts.map((s) => (
                    <option key={s.id} value={s.id}>
                      {locale === 'ar' ? s.title : s.titleEn || s.title} —{' '}
                      {s.gameName}
                    </option>
                  ))}
                </select>
              </div>

              <div>
                <label
                  htmlFor="key-custom-value"
                  className="mb-1.5 block text-xs font-semibold text-slate-300"
                >
                  {t.admin.keysSection.customKeyLabel}
                </label>
                <input
                  id="key-custom-value"
                  type="text"
                  dir="ltr"
                  maxLength={64}
                  value={customKeyInput}
                  onChange={(e) => setCustomKeyInput(e.target.value)}
                  placeholder={t.admin.keysSection.customKeyPlaceholder}
                  className="w-full rounded-lg border border-slate-200/[0.1] bg-[#0B0E14] px-3.5 py-2.5 font-mono text-sm uppercase text-red-300 placeholder:normal-case placeholder:font-sans placeholder:text-xs placeholder:text-slate-500 focus:border-red-400 focus:outline-none"
                />
                <p className="mt-1 text-[11px] text-slate-500">
                  {t.admin.keysSection.customKeyHint}
                </p>
              </div>

              <div>
                <label
                  htmlFor="key-note"
                  className="mb-1.5 block text-xs font-semibold text-slate-300"
                >
                  {t.admin.keysSection.noteLabel}
                </label>
                <input
                  id="key-note"
                  type="text"
                  value={keyNote}
                  onChange={(e) => setKeyNote(e.target.value)}
                  placeholder={locale === 'ar' ? 'مشترك VIP' : 'VIP Member'}
                  className="w-full rounded-lg border border-slate-200/[0.1] bg-[#0B0E14] px-3.5 py-2.5 text-sm text-white placeholder:text-slate-500 focus:border-red-400 focus:outline-none"
                />
              </div>

              <div className="grid grid-cols-2 gap-3">
                <div>
                  <label
                    htmlFor="key-max-uses"
                    className="mb-1.5 block text-xs font-semibold text-slate-300"
                  >
                    {t.admin.keysSection.maxUsesLabel}
                  </label>
                  <input
                    id="key-max-uses"
                    type="number"
                    min={1}
                    value={keyMaxUses}
                    onChange={(e) => setKeyMaxUses(e.target.value)}
                    placeholder="∞"
                    className="w-full rounded-lg border border-slate-200/[0.1] bg-[#0B0E14] px-3.5 py-2 font-mono text-sm text-white focus:border-red-400 focus:outline-none"
                  />
                </div>
                <div>
                  <label
                    htmlFor="key-expires-days"
                    className="mb-1.5 block text-xs font-semibold text-slate-300"
                  >
                    {t.admin.keysSection.expiresDaysLabel}
                  </label>
                  <input
                    id="key-expires-days"
                    type="number"
                    min={1}
                    value={keyExpiresDays}
                    onChange={(e) => setKeyExpiresDays(e.target.value)}
                    placeholder="30"
                    className="w-full rounded-lg border border-slate-200/[0.1] bg-[#0B0E14] px-3.5 py-2 font-mono text-sm text-white focus:border-red-400 focus:outline-none"
                  />
                </div>
              </div>

              {keyError && (
                <p
                  role="alert"
                  className="rounded-lg border border-rose-500/35 bg-rose-500/10 px-3 py-2 text-xs text-rose-300"
                >
                  {keyError}
                </p>
              )}

              <button
                type="submit"
                disabled={creatingKey}
                className="w-full rounded-lg bg-red-600 px-4 py-2.5 text-sm font-bold text-white transition-colors hover:bg-red-500 disabled:opacity-60 cursor-pointer"
              >
                {t.admin.keysSection.createButton}
              </button>
            </form>

            <div className="haven-surface overflow-hidden rounded-xl lg:col-span-8">
              <div className="flex flex-col gap-3 border-b border-slate-200/[0.08] px-6 py-4 sm:flex-row sm:items-center sm:justify-between">
                <h2 className="text-base font-bold text-white">
                  {t.admin.tabs.keys}{' '}
                  <span className="font-mono text-xs font-normal text-slate-500 tabular-nums">
                    ({filteredKeys.length})
                  </span>
                </h2>
                <div className="relative w-full sm:w-64">
                  <Search
                    className="pointer-events-none absolute top-1/2 start-3 h-3.5 w-3.5 -translate-y-1/2 text-slate-500"
                    aria-hidden="true"
                  />
                  <input
                    type="text"
                    value={keySearch}
                    onChange={(e) => setKeySearch(e.target.value)}
                    placeholder={t.admin.searchKeysPlaceholder}
                    aria-label={t.admin.searchKeysPlaceholder}
                    className="w-full rounded-lg border border-slate-200/[0.09] bg-[#0B0E14] py-1.5 ps-8 pe-3 text-xs text-white placeholder:text-slate-500 focus:border-red-400 focus:outline-none"
                  />
                </div>
              </div>

              <div className="overflow-x-auto">
                <table className="w-full border-collapse text-sm">
                  <thead>
                    <tr className="border-b border-slate-200/[0.08] bg-[#0E131E]/60 text-xs font-semibold text-slate-400">
                      <th className="px-6 py-3 text-start">{t.admin.table.key}</th>
                      <th className="px-6 py-3 text-start">{t.admin.table.scope}</th>
                      <th className="px-6 py-3 text-start">{t.admin.table.hwid}</th>
                      <th className="px-6 py-3 text-start">{t.admin.table.usage}</th>
                      <th className="px-6 py-3 text-end">{t.admin.table.actions}</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-slate-200/[0.06]">
                    {filteredKeys.length === 0 ? (
                      <tr>
                        <td
                          colSpan={5}
                          className="px-6 py-12 text-center text-xs text-slate-400"
                        >
                          {t.admin.noKeys}
                        </td>
                      </tr>
                    ) : (
                      filteredKeys.map((entry) => {
                        const expiryInfo = formatKeyExpiryLabel(entry, locale, nowTick, {
                          lifetime: t.admin.keysSection.lifetime,
                          expired: t.admin.keysSection.expired,
                          paused: t.admin.keysSection.paused,
                        });
                        const isKeyBusy = busyKeyId === entry.id;
                        return (
                          <tr key={entry.id} className="hover:bg-slate-200/[0.025]">
                            <td className="px-6 py-3.5">
                              <span
                                dir="ltr"
                                className="font-mono text-xs font-semibold text-red-300"
                              >
                                {entry.key}
                              </span>
                              {entry.note && (
                                <p className="mt-0.5 text-xs text-slate-400">
                                  {entry.note}
                                </p>
                              )}
                            </td>
                            <td className="px-6 py-3.5 text-xs text-slate-300">
                              {entry.scriptId === 'all'
                                ? t.admin.keysSection.allScripts
                                : scriptTitleMap.get(entry.scriptId) ||
                                  entry.scriptId}
                            </td>
                            <td className="px-6 py-3.5 text-xs whitespace-nowrap">
                              {entry.boundHwidPreview ? (
                                <span
                                  dir="ltr"
                                  className="font-mono text-slate-300"
                                >
                                  {entry.boundHwidPreview}
                                </span>
                              ) : (
                                <span className="text-slate-500">
                                  {t.admin.keysSection.hwidUnbound}
                                </span>
                              )}
                              {typeof entry.strikes === 'number' &&
                                entry.strikes > 0 && (
                                  <p className="mt-0.5 font-mono text-[11px] text-amber-400">
                                    {entry.strikes}/3{' '}
                                    {t.admin.keysSection.strikesLabel}
                                  </p>
                                )}
                            </td>
                            <td className="px-6 py-3.5 text-xs whitespace-nowrap">
                              <div>
                                <span className="font-mono tabular-nums text-white">
                                  {entry.uses} / {entry.maxUses ?? '∞'}
                                </span>
                                <span className="mx-1.5 text-slate-600">·</span>
                                <span
                                  className={
                                    !entry.active
                                      ? 'font-semibold text-rose-400'
                                      : entry.paused
                                      ? 'font-semibold text-amber-300'
                                      : 'font-semibold text-emerald-400'
                                  }
                                >
                                  {!entry.active
                                    ? t.admin.keysSection.revoked
                                    : entry.paused
                                    ? t.admin.keysSection.paused
                                    : t.admin.keysSection.active}
                                </span>
                              </div>
                              <p
                                className={`mt-0.5 text-[11px] tabular-nums ${
                                  expiryInfo.tone === 'rose'
                                    ? 'text-rose-400'
                                    : expiryInfo.tone === 'amber'
                                    ? 'text-amber-300'
                                    : expiryInfo.tone === 'blue'
                                    ? 'text-slate-400'
                                    : 'text-slate-500'
                                }`}
                              >
                                {expiryInfo.text}
                              </p>
                            </td>
                            <td className="px-6 py-3.5">
                              <div className="flex items-center justify-end gap-1.5">
                                <button
                                  type="button"
                                  onClick={() =>
                                    copyValue(`key-${entry.id}`, entry.key)
                                  }
                                  aria-label={`Copy key ${entry.key}`}
                                  className="rounded-lg border border-slate-200/[0.09] bg-[#0B0E14] p-1.5 text-slate-300 hover:border-red-400/50 hover:text-white cursor-pointer"
                                >
                                  {copiedKey === `key-${entry.id}` ? (
                                    <Check
                                      className="h-3.5 w-3.5 text-red-400"
                                      aria-hidden="true"
                                    />
                                  ) : (
                                    <Copy
                                      className="h-3.5 w-3.5"
                                      aria-hidden="true"
                                    />
                                  )}
                                </button>
                                <button
                                  type="button"
                                  disabled={isKeyBusy}
                                  onClick={() => handleExtendKey(entry.id, 7)}
                                  title={
                                    locale === 'ar'
                                      ? 'تمديد الصلاحية 7 أيام'
                                      : 'Extend expiry by 7 days'
                                  }
                                  className="rounded-lg border border-slate-200/[0.09] bg-[#0B0E14] px-2 py-1 font-mono text-[11px] font-semibold text-red-300 hover:border-red-400/50 hover:bg-red-500/15 whitespace-nowrap cursor-pointer disabled:opacity-40"
                                >
                                  {t.admin.keysSection.extend7d}
                                </button>
                                <button
                                  type="button"
                                  disabled={isKeyBusy}
                                  onClick={() => handleExtendKey(entry.id, 30)}
                                  title={
                                    locale === 'ar'
                                      ? 'تمديد الصلاحية 30 يوماً'
                                      : 'Extend expiry by 30 days'
                                  }
                                  className="rounded-lg border border-slate-200/[0.09] bg-[#0B0E14] px-2 py-1 font-mono text-[11px] font-semibold text-red-300 hover:border-red-400/50 hover:bg-red-500/15 whitespace-nowrap cursor-pointer disabled:opacity-40"
                                >
                                  {t.admin.keysSection.extend30d}
                                </button>
                                <button
                                  type="button"
                                  disabled={isKeyBusy || !entry.active}
                                  onClick={() => handleTogglePauseKey(entry.id)}
                                  aria-label={
                                    entry.paused
                                      ? `Resume key ${entry.key}`
                                      : `Pause key ${entry.key}`
                                  }
                                  title={
                                    entry.paused
                                      ? t.admin.keysSection.resumeKey
                                      : t.admin.keysSection.pauseKey
                                  }
                                  className={`rounded-lg border p-1.5 transition-colors cursor-pointer disabled:opacity-35 disabled:cursor-not-allowed ${
                                    entry.paused
                                      ? 'border-amber-400/50 bg-amber-500/15 text-amber-200 hover:bg-amber-500/25'
                                      : 'border-slate-200/[0.09] bg-[#0B0E14] text-amber-300 hover:border-amber-400/50 hover:bg-amber-500/10'
                                  }`}
                                >
                                  {entry.paused ? (
                                    <Play className="h-3.5 w-3.5" aria-hidden="true" />
                                  ) : (
                                    <Pause className="h-3.5 w-3.5" aria-hidden="true" />
                                  )}
                                </button>
                                {entry.boundHwidPreview && (
                                  <button
                                    type="button"
                                    disabled={isKeyBusy}
                                    onClick={() => handleResetKeyDevice(entry.id)}
                                    aria-label={`Reset device for ${entry.key}`}
                                    title={t.admin.keysSection.resetHwid}
                                    className="rounded-lg border border-slate-200/[0.09] bg-[#0B0E14] p-1.5 text-amber-300 hover:border-amber-400/50 hover:text-amber-200 cursor-pointer disabled:opacity-40"
                                  >
                                    <RotateCcw
                                      className="h-3.5 w-3.5"
                                      aria-hidden="true"
                                    />
                                  </button>
                                )}
                                <button
                                  type="button"
                                  disabled={isKeyBusy}
                                  onClick={() => handleToggleKey(entry.id)}
                                  className="rounded-lg border border-slate-200/[0.09] bg-[#0B0E14] px-2.5 py-1 text-xs font-medium text-slate-300 hover:border-slate-200/25 hover:text-white whitespace-nowrap cursor-pointer disabled:opacity-40"
                                >
                                  {entry.active
                                    ? t.admin.keysSection.toggleRevoke
                                    : t.admin.keysSection.toggleActivate}
                                </button>
                                <button
                                  type="button"
                                  disabled={isKeyBusy}
                                  onClick={() => handleDeleteKey(entry.id)}
                                  aria-label={`Delete key ${entry.key}`}
                                  className="rounded-lg border border-slate-200/[0.09] bg-[#0B0E14] p-1.5 text-slate-400 hover:border-rose-500/45 hover:text-rose-400 cursor-pointer disabled:opacity-40"
                                >
                                  <Trash2
                                    className="h-3.5 w-3.5"
                                    aria-hidden="true"
                                  />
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
            </div>
          </section>
        )}

        {/* ================================================================ */}
        {/* TAB 4: LIVE ACTIVITY LOGS                                        */}
        {/* ================================================================ */}
        {activeTab === 'logs' && (
          <section className="haven-surface overflow-hidden rounded-xl">
            <div className="flex flex-col gap-4 border-b border-slate-200/[0.08] px-6 py-5 lg:flex-row lg:items-center lg:justify-between">
              <div>
                <div className="flex flex-wrap items-center gap-3">
                  <h2 className="text-base font-bold text-white">
                    {t.admin.logsHeading}
                  </h2>
                  <span
                    dir="ltr"
                    className="font-mono text-xs font-semibold text-slate-400 tabular-nums"
                  >
                    {filteredLogs.length} / {logsTotalCount} (Max 1,000)
                  </span>
                </div>
                <p className="mt-0.5 text-xs text-slate-400">
                  {t.admin.logsSubheading}
                </p>
              </div>

              <div className="flex flex-wrap items-center gap-2.5">
                <div className="flex items-center rounded-lg border border-slate-200/[0.08] bg-[#0B0E14] p-0.5">
                  {(['all', 'allowed', 'blocked'] as LogFilter[]).map((mode) => (
                    <button
                      key={mode}
                      type="button"
                      onClick={() => setLogFilter(mode)}
                      className={`rounded-md px-3 py-1.5 text-xs font-semibold transition-colors whitespace-nowrap cursor-pointer ${
                        logFilter === mode
                          ? 'bg-red-600 text-white'
                          : 'text-slate-400 hover:text-white'
                      }`}
                    >
                      {t.admin.logFilters[mode]}
                    </button>
                  ))}
                </div>

                <div className="relative w-full sm:w-56">
                  <Search
                    className="pointer-events-none absolute top-1/2 start-3 h-3.5 w-3.5 -translate-y-1/2 text-slate-500"
                    aria-hidden="true"
                  />
                  <input
                    type="text"
                    value={logSearch}
                    onChange={(e) => setLogSearch(e.target.value)}
                    placeholder={t.admin.searchLogsPlaceholder}
                    aria-label={t.admin.searchLogsPlaceholder}
                    className="w-full rounded-lg border border-slate-200/[0.09] bg-[#0B0E14] py-1.5 ps-8 pe-3 text-xs text-white placeholder:text-slate-500 focus:border-red-400 focus:outline-none"
                  />
                </div>
              </div>
            </div>

            {/* Log Cleanup Toolbar */}
            <div className="flex flex-wrap items-center justify-between gap-3 border-b border-slate-200/[0.06] bg-[#0E131E] px-6 py-3">
              <span className="text-[11px] text-slate-400">
                {logsFeedback ? (
                  <span className="font-semibold text-red-300">
                    {logsFeedback}
                  </span>
                ) : locale === 'ar' ? (
                  'يتم تحديث السجل فورياً لحظة بلحظة مع حفظ آخر 1,000 عملية وإمكانية حذف السجلات القديمة في أي وقت.'
                ) : (
                  'Updates instantaneously in real time. Retains up to 1,000 logs with anytime cleanup.'
                )}
              </span>

              <div className="flex flex-wrap items-center gap-2">
                <button
                  type="button"
                  disabled={cleaningLogs || logs.length === 0}
                  onClick={() => handleBulkDeleteLogs('older', 7)}
                  className="rounded-lg border border-slate-200/[0.09] bg-[#111622] px-2.5 py-1 text-[11px] font-medium text-slate-300 hover:border-slate-200/25 hover:text-white disabled:opacity-40 whitespace-nowrap cursor-pointer"
                >
                  {locale === 'ar' ? 'حذف الأقدم من 7 أيام' : 'Clear > 7 Days'}
                </button>
                <button
                  type="button"
                  disabled={cleaningLogs || logs.length === 0}
                  onClick={() => handleBulkDeleteLogs('blocked')}
                  className="rounded-lg border border-slate-200/[0.09] bg-[#111622] px-2.5 py-1 text-[11px] font-medium text-amber-300 hover:border-amber-500/45 hover:text-amber-200 disabled:opacity-40 whitespace-nowrap cursor-pointer"
                >
                  {locale === 'ar' ? 'حذف المحظورة' : 'Clear Blocked'}
                </button>
                {confirmClearAllLogs ? (
                  <div className="inline-flex items-center gap-1.5 rounded-lg border border-rose-500/40 bg-rose-500/10 px-2 py-0.5">
                    <span className="text-[11px] font-semibold text-rose-200 whitespace-nowrap">
                      {locale === 'ar' ? 'حذف كل السجلات؟' : 'Clear all?'}
                    </span>
                    <button
                      type="button"
                      disabled={cleaningLogs}
                      onClick={() => handleBulkDeleteLogs('all')}
                      className="rounded bg-rose-600 px-2 py-0.5 text-[11px] font-bold text-white hover:bg-rose-500 cursor-pointer"
                    >
                      {locale === 'ar' ? 'تأكيد' : 'Confirm'}
                    </button>
                    <button
                      type="button"
                      onClick={() => setConfirmClearAllLogs(false)}
                      className="px-1.5 py-0.5 text-[11px] text-slate-400 hover:text-white cursor-pointer"
                    >
                      {locale === 'ar' ? 'إلغاء' : 'Cancel'}
                    </button>
                  </div>
                ) : (
                  <button
                    type="button"
                    disabled={cleaningLogs || logs.length === 0}
                    onClick={() => setConfirmClearAllLogs(true)}
                    className="inline-flex items-center gap-1 rounded-lg border border-rose-500/30 bg-rose-500/10 px-2.5 py-1 text-[11px] font-semibold text-rose-300 hover:bg-rose-500/20 disabled:opacity-40 whitespace-nowrap cursor-pointer"
                  >
                    <Trash2 className="h-3 w-3" aria-hidden="true" />
                    <span>{locale === 'ar' ? 'حذف الكل' : 'Clear All'}</span>
                  </button>
                )}
              </div>
            </div>

            <div className="overflow-x-auto">
              <table className="w-full border-collapse text-sm">
                <thead>
                  <tr className="border-b border-slate-200/[0.08] bg-[#0E131E]/60 text-xs font-semibold text-slate-400">
                    <th className="px-6 py-3 text-start">{t.admin.table.client}</th>
                    <th className="px-6 py-3 text-start">{t.admin.table.script}</th>
                    <th className="px-6 py-3 text-start">{t.admin.table.httpStatus}</th>
                    <th className="px-6 py-3 text-start">{t.admin.table.reason}</th>
                    <th className="px-6 py-3 text-end">{t.admin.table.time}</th>
                    <th className="w-12 px-3 py-3 text-end">
                      <span className="sr-only">
                        {locale === 'ar' ? 'حذف' : 'Delete'}
                      </span>
                    </th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-200/[0.06]">
                  {filteredLogs.length === 0 ? (
                    <tr>
                      <td
                        colSpan={6}
                        className="px-6 py-12 text-center text-xs text-slate-400"
                      >
                        {t.admin.noLogs}
                      </td>
                    </tr>
                  ) : (
                    filteredLogs.slice(0, visibleLogsCount).map((log) => {
                      const allowed = log.statusCode < 400;
                      const isFresh = recentLogIds.has(log.id);
                      return (
                        <tr
                          key={log.id}
                          className={`transition-colors hover:bg-slate-200/[0.025] ${
                            isFresh ? 'haven-live-flash' : ''
                          }`}
                        >
                          <td className="px-6 py-3 text-xs font-semibold whitespace-nowrap">
                            <span
                              className={
                                log.clientType === 'Browser' ||
                                log.clientType === 'CLI / Script'
                                  ? 'text-amber-300'
                                  : log.clientType === 'Haven Admin'
                                  ? 'text-sky-300'
                                  : log.clientType !== 'Roblox Executor'
                                  ? 'text-red-300'
                                  : 'text-slate-200'
                              }
                            >
                              {log.clientType}
                            </span>
                          </td>
                          <td className="px-6 py-3">
                            <p className="text-xs font-semibold text-white">
                              {log.scriptTitle}
                            </p>
                            <span
                              dir="ltr"
                              className="font-mono text-[11px] text-slate-500"
                            >
                              {buildRawPath(log.slug, log.rawId)}
                            </span>
                          </td>
                          <td className="px-6 py-3 font-mono text-xs font-bold tabular-nums whitespace-nowrap">
                            <span
                              className={
                                allowed ? 'text-emerald-400' : 'text-rose-400'
                              }
                            >
                              {log.statusCode}
                            </span>
                          </td>
                          <td className="px-6 py-3 text-xs text-slate-400">
                            {log.reason || '—'}
                          </td>
                          <td className="px-6 py-3 text-end font-mono text-xs tabular-nums text-slate-500 whitespace-nowrap">
                            {formatShortTime(log.timestamp, locale)}
                          </td>
                          <td className="px-3 py-3 text-end whitespace-nowrap">
                            <button
                              type="button"
                              onClick={() => handleDeleteSingleLog(log.id)}
                              aria-label={locale === 'ar' ? 'حذف السجل' : 'Delete log'}
                              className="rounded p-1 text-slate-500 hover:bg-rose-500/10 hover:text-rose-400 cursor-pointer"
                            >
                              <Trash2 className="h-3.5 w-3.5" aria-hidden="true" />
                            </button>
                          </td>
                        </tr>
                      );
                    })
                  )}
                </tbody>
              </table>
            </div>

            {filteredLogs.length > visibleLogsCount && (
              <div className="flex flex-wrap items-center justify-between gap-3 border-t border-slate-200/[0.08] bg-[#0E131E] px-6 py-3">
                <span className="text-xs text-slate-400 tabular-nums">
                  {locale === 'ar'
                    ? `عرض ${Math.min(visibleLogsCount, filteredLogs.length)} من أصل ${filteredLogs.length} سجل`
                    : `Showing ${Math.min(visibleLogsCount, filteredLogs.length)} of ${filteredLogs.length} logs`}
                </span>
                <div className="flex items-center gap-2">
                  <button
                    type="button"
                    onClick={() => setVisibleLogsCount((n) => n + 50)}
                    className="rounded-lg border border-slate-200/[0.1] bg-[#111622] px-3 py-1.5 text-xs font-semibold text-white hover:border-red-400/50 hover:text-red-300 cursor-pointer"
                  >
                    {locale === 'ar' ? 'عرض 50 سجل إضافي' : 'Load 50 More'}
                  </button>
                  <button
                    type="button"
                    onClick={() => setVisibleLogsCount(filteredLogs.length)}
                    className="rounded-lg border border-slate-200/[0.09] bg-[#0B0E14] px-3 py-1.5 text-xs font-medium text-slate-400 hover:text-white cursor-pointer"
                  >
                    {locale === 'ar' ? 'عرض الكل' : 'Show All'}
                  </button>
                </div>
              </div>
            )}
          </section>
        )}

        {/* ================================================================ */}
        {/* TAB 5: AUTHORIZED DISCORD ADMINS                                 */}
        {/* ================================================================ */}
        {activeTab === 'admins' && (
          <section className="grid gap-6 lg:grid-cols-12">
            <form
              onSubmit={handleAddAdmin}
              className="haven-surface h-fit rounded-xl p-6 space-y-4 lg:col-span-4"
            >
              <div className="flex items-center gap-2.5">
                <UserPlus className="h-5 w-5 text-red-400" aria-hidden="true" />
                <h2 className="text-base font-bold text-white">
                  {t.admin.addAdminTitle}
                </h2>
              </div>
              <p className="text-xs leading-relaxed text-slate-400">
                {t.admin.adminsSubheading}
              </p>

              <div>
                <label
                  htmlFor="new-admin-id"
                  className="mb-1.5 block text-xs font-semibold text-slate-300"
                >
                  {t.admin.table.discordId}
                </label>
                <input
                  id="new-admin-id"
                  dir="ltr"
                  type="text"
                  value={newAdminId}
                  onChange={(e) => setNewAdminId(e.target.value)}
                  placeholder="123456789012345678"
                  className="w-full rounded-lg border border-slate-200/[0.1] bg-[#0B0E14] px-3.5 py-2.5 font-mono text-sm text-white placeholder:text-slate-500 focus:border-red-400 focus:outline-none"
                />
              </div>

              <div>
                <label
                  htmlFor="new-admin-label"
                  className="mb-1.5 block text-xs font-semibold text-slate-300"
                >
                  {t.admin.adminLabelField}
                </label>
                <input
                  id="new-admin-label"
                  type="text"
                  value={newAdminLabel}
                  onChange={(e) => setNewAdminLabel(e.target.value)}
                  placeholder={locale === 'ar' ? 'مشرف السكربتات' : 'Script Lead'}
                  className="w-full rounded-lg border border-slate-200/[0.1] bg-[#0B0E14] px-3.5 py-2.5 text-sm text-white placeholder:text-slate-500 focus:border-red-400 focus:outline-none"
                />
              </div>

              <div>
                <label
                  htmlFor="new-admin-role"
                  className="mb-1.5 block text-xs font-semibold text-slate-300"
                >
                  {t.admin.adminRoleField}
                </label>
                <select
                  id="new-admin-role"
                  value={newAdminRole}
                  onChange={(e) => setNewAdminRole(e.target.value as AdminRole)}
                  className="w-full rounded-lg border border-slate-200/[0.1] bg-[#0B0E14] px-3.5 py-2.5 text-sm text-white focus:border-red-400 focus:outline-none"
                >
                  <option value="admin">{t.admin.roleAdmin}</option>
                  <option value="owner">{t.admin.roleOwner}</option>
                </select>
              </div>

              {adminFormError && (
                <p
                  role="alert"
                  className="rounded-lg border border-rose-500/35 bg-rose-500/10 px-3 py-2 text-xs text-rose-300"
                >
                  {adminFormError}
                </p>
              )}

              {adminFormSuccess && (
                <p
                  role="status"
                  className="rounded-lg border border-red-500/35 bg-red-500/10 px-3 py-2 text-xs text-red-200"
                >
                  {adminFormSuccess}
                </p>
              )}

              <button
                type="submit"
                disabled={addingAdmin || user.role !== 'owner'}
                className="w-full rounded-lg bg-red-600 px-4 py-2.5 text-sm font-bold text-white transition-colors hover:bg-red-500 disabled:cursor-not-allowed disabled:opacity-50 cursor-pointer"
              >
                {t.admin.addAdminButton}
              </button>
            </form>

            <div className="haven-surface overflow-hidden rounded-xl lg:col-span-8">
              <div className="border-b border-slate-200/[0.08] px-6 py-4">
                <h2 className="text-base font-bold text-white">
                  {t.admin.adminsHeading}
                </h2>
              </div>
              <div className="overflow-x-auto">
                <table className="w-full border-collapse text-sm">
                  <thead>
                    <tr className="border-b border-slate-200/[0.08] bg-[#0E131E]/60 text-xs font-semibold text-slate-400">
                      <th className="px-6 py-3 text-start">{t.admin.table.discordId}</th>
                      <th className="px-6 py-3 text-start">{t.admin.table.label}</th>
                      <th className="px-6 py-3 text-start">{t.admin.table.role}</th>
                      <th className="px-6 py-3 text-end">{t.admin.table.actions}</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-slate-200/[0.06]">
                    {admins.map((admin) => {
                      const canManageEntry =
                        admin.source === 'panel' &&
                        user.role === 'owner' &&
                        admin.discordId !== user.discordId;
                      return (
                        <tr key={admin.discordId} className="hover:bg-slate-200/[0.025]">
                          <td className="px-6 py-3.5">
                            <span
                              dir="ltr"
                              className="font-mono text-xs text-red-300"
                            >
                              {admin.discordId}
                            </span>
                          </td>
                          <td className="px-6 py-3.5">
                            <p className="font-medium text-white">
                              {admin.label.replace(/\s*\(Environment\)\s*/gi, '').trim() ||
                                (admin.role === 'owner'
                                  ? t.admin.roleOwner
                                  : t.admin.roleAdmin)}
                            </p>
                          </td>
                          <td className="px-6 py-3.5 text-xs">
                            {canManageEntry ? (
                              <select
                                aria-label={`Role for ${admin.discordId}`}
                                value={admin.role}
                                disabled={updatingAdminId === admin.discordId}
                                onChange={(e) =>
                                  void handleUpdateAdminRole(
                                    admin.discordId,
                                    e.target.value as AdminRole
                                  )
                                }
                                className="rounded-lg border border-slate-200/[0.1] bg-[#0B0E14] px-2.5 py-1 text-xs font-semibold text-white focus:border-red-400 focus:outline-none disabled:opacity-50"
                              >
                                <option value="admin">{t.admin.roleAdmin}</option>
                                <option value="owner">{t.admin.roleOwner}</option>
                              </select>
                            ) : (
                              <span
                                className={
                                  admin.role === 'owner'
                                    ? 'font-semibold text-red-400'
                                    : 'font-medium text-slate-300'
                                }
                              >
                                {admin.role === 'owner'
                                  ? t.admin.roleOwner
                                  : t.admin.roleAdmin}
                              </span>
                            )}
                          </td>
                          <td className="px-6 py-3.5 text-end">
                            {canManageEntry ? (
                              <button
                                type="button"
                                onClick={() => handleRemoveAdmin(admin.discordId)}
                                aria-label={`Remove admin ${admin.discordId}`}
                                className="rounded-lg border border-slate-200/[0.09] bg-[#0B0E14] p-1.5 text-slate-400 hover:border-rose-500/50 hover:text-rose-400 cursor-pointer"
                              >
                                <Trash2 className="h-3.5 w-3.5" aria-hidden="true" />
                              </button>
                            ) : (
                              <span className="text-xs text-slate-600">—</span>
                            )}
                          </td>
                        </tr>
                      );
                    })}
                  </tbody>
                </table>
              </div>
            </div>
          </section>
        )}

        {/* ================================================================ */}
        {/* TAB 6: TOP ANNOUNCEMENT BANNER                                   */}
        {/* ================================================================ */}
        {activeTab === 'announcement' && (
          <section className="space-y-5">
            <div className="haven-surface overflow-hidden rounded-xl">
              <div className="flex items-center justify-between border-b border-slate-200/[0.08] px-6 py-3.5">
                <span className="text-xs font-semibold text-slate-400">
                  {t.admin.announcementSection.previewLabel}
                </span>
                <span
                  className={`text-[11px] font-semibold ${
                    announcementForm.enabled ? 'text-red-400' : 'text-slate-500'
                  }`}
                >
                  {announcementForm.enabled
                    ? locale === 'ar'
                      ? 'مفعّل'
                      : 'Active'
                    : locale === 'ar'
                    ? 'مخفي'
                    : 'Hidden'}
                </span>
              </div>
              <div className="bg-[#0B0E14] p-4">
                <div className="overflow-hidden rounded-lg border border-slate-200/[0.08]">
                  <AnnouncementBanner
                    announcement={announcementForm}
                    locale={locale}
                    onDismiss={() => {}}
                  />
                </div>
              </div>
            </div>

            <form
              onSubmit={handleSaveAnnouncement}
              className="haven-surface rounded-xl p-6 space-y-5"
            >
              <div>
                <h2 className="text-base font-bold text-white">
                  {t.admin.announcementSection.heading}
                </h2>
                <p className="mt-1 text-xs text-slate-400">
                  {t.admin.announcementSection.subheading}
                </p>
              </div>

              {announcementError && (
                <div className="rounded-lg border border-rose-500/35 bg-rose-500/10 px-4 py-2.5 text-xs text-rose-300">
                  {announcementError}
                </div>
              )}

              {announcementSaved && (
                <div className="rounded-lg border border-red-500/35 bg-red-500/10 px-4 py-2.5 text-xs text-red-300">
                  {t.admin.announcementSection.savedSuccess}
                </div>
              )}

              <div className="grid gap-4 sm:grid-cols-2">
                <label className="flex items-center justify-between gap-3 rounded-lg border border-slate-200/[0.09] bg-[#0B0E14] px-4 py-3 cursor-pointer">
                  <span className="text-xs font-semibold text-white">
                    {t.admin.announcementSection.enabledLabel}
                  </span>
                  <input
                    type="checkbox"
                    checked={announcementForm.enabled}
                    onChange={(e) =>
                      setAnnouncementForm((prev) => ({
                        ...prev,
                        enabled: e.target.checked,
                      }))
                    }
                    className="h-4 w-4 accent-red-500 cursor-pointer"
                  />
                </label>

                <div>
                  <label
                    htmlFor="announcement-tone"
                    className="mb-1.5 block text-xs font-medium text-slate-400"
                  >
                    {t.admin.announcementSection.toneLabel}
                  </label>
                  <select
                    id="announcement-tone"
                    value={announcementForm.tone}
                    onChange={(e) =>
                      setAnnouncementForm((prev) => ({
                        ...prev,
                        tone: e.target.value as AnnouncementTone,
                      }))
                    }
                    className="w-full rounded-lg border border-slate-200/[0.09] bg-[#0B0E14] px-3.5 py-2.5 text-xs text-white focus:border-red-400 focus:outline-none"
                  >
                    <option value="update">
                      {t.admin.announcementSection.toneUpdate}
                    </option>
                    <option value="maintenance">
                      {t.admin.announcementSection.toneMaintenance}
                    </option>
                  </select>
                </div>
              </div>

              <div className="grid gap-4 sm:grid-cols-2">
                <div>
                  <label
                    htmlFor="announcement-msg-ar"
                    className="mb-1.5 block text-xs font-medium text-slate-400"
                  >
                    {t.admin.announcementSection.messageArLabel}
                  </label>
                  <input
                    id="announcement-msg-ar"
                    type="text"
                    maxLength={200}
                    value={announcementForm.messageAr}
                    onChange={(e) =>
                      setAnnouncementForm((prev) => ({
                        ...prev,
                        messageAr: e.target.value,
                      }))
                    }
                    className="w-full rounded-lg border border-slate-200/[0.09] bg-[#0B0E14] px-3.5 py-2.5 text-xs text-white focus:border-red-400 focus:outline-none"
                  />
                </div>

                <div>
                  <label
                    htmlFor="announcement-msg-en"
                    className="mb-1.5 block text-xs font-medium text-slate-400"
                  >
                    {t.admin.announcementSection.messageEnLabel}
                  </label>
                  <input
                    id="announcement-msg-en"
                    type="text"
                    dir="ltr"
                    maxLength={200}
                    value={announcementForm.messageEn}
                    onChange={(e) =>
                      setAnnouncementForm((prev) => ({
                        ...prev,
                        messageEn: e.target.value,
                      }))
                    }
                    className="w-full rounded-lg border border-slate-200/[0.09] bg-[#0B0E14] px-3.5 py-2.5 text-xs text-white focus:border-red-400 focus:outline-none"
                  />
                </div>
              </div>

              <div className="grid gap-4 sm:grid-cols-3">
                <div>
                  <label
                    htmlFor="announcement-link-ar"
                    className="mb-1.5 block text-xs font-medium text-slate-400"
                  >
                    {t.admin.announcementSection.linkLabelAr}
                  </label>
                  <input
                    id="announcement-link-ar"
                    type="text"
                    maxLength={40}
                    value={announcementForm.linkLabelAr || ''}
                    onChange={(e) =>
                      setAnnouncementForm((prev) => ({
                        ...prev,
                        linkLabelAr: e.target.value,
                      }))
                    }
                    className="w-full rounded-lg border border-slate-200/[0.09] bg-[#0B0E14] px-3.5 py-2.5 text-xs text-white focus:border-red-400 focus:outline-none"
                  />
                </div>

                <div>
                  <label
                    htmlFor="announcement-link-en"
                    className="mb-1.5 block text-xs font-medium text-slate-400"
                  >
                    {t.admin.announcementSection.linkLabelEn}
                  </label>
                  <input
                    id="announcement-link-en"
                    type="text"
                    dir="ltr"
                    maxLength={40}
                    value={announcementForm.linkLabelEn || ''}
                    onChange={(e) =>
                      setAnnouncementForm((prev) => ({
                        ...prev,
                        linkLabelEn: e.target.value,
                      }))
                    }
                    className="w-full rounded-lg border border-slate-200/[0.09] bg-[#0B0E14] px-3.5 py-2.5 text-xs text-white focus:border-red-400 focus:outline-none"
                  />
                </div>

                <div>
                  <label
                    htmlFor="announcement-link-url"
                    className="mb-1.5 block text-xs font-medium text-slate-400"
                  >
                    {t.admin.announcementSection.linkUrlLabel}
                  </label>
                  <input
                    id="announcement-link-url"
                    type="text"
                    dir="ltr"
                    maxLength={256}
                    placeholder="#catalog"
                    value={announcementForm.linkUrl || ''}
                    onChange={(e) =>
                      setAnnouncementForm((prev) => ({
                        ...prev,
                        linkUrl: e.target.value,
                      }))
                    }
                    className="w-full rounded-lg border border-slate-200/[0.09] bg-[#0B0E14] px-3.5 py-2.5 font-mono text-xs text-white placeholder:text-slate-500 focus:border-red-400 focus:outline-none"
                  />
                </div>
              </div>

              <div className="flex justify-end pt-2">
                <button
                  type="submit"
                  disabled={savingAnnouncement}
                  className="inline-flex items-center gap-2 rounded-lg bg-red-600 px-5 py-2.5 text-xs font-bold text-white transition-colors hover:bg-red-500 disabled:opacity-50 cursor-pointer"
                >
                  <Check className="h-3.5 w-3.5" aria-hidden="true" />
                  <span>{t.admin.announcementSection.saveButton}</span>
                </button>
              </div>
            </form>
          </section>
        )}
      </main>

      {/* ================================================================== */}
      {/* 3-SECTION SCRIPT EDITOR MODAL                                      */}
      {/* ================================================================== */}
      {editorOpen && (
        <div
          role="dialog"
          aria-modal="true"
          aria-labelledby="script-editor-title"
          className="fixed inset-0 z-50 flex items-center justify-center bg-slate-950/80 p-4 backdrop-blur-md"
          onClick={(e) => {
            if (e.target === e.currentTarget) setEditorOpen(false);
          }}
        >
          <div className="haven-surface-elevated flex max-h-[90vh] w-full max-w-3xl flex-col overflow-hidden rounded-2xl">
            <div className="flex items-center justify-between border-b border-slate-200/[0.08] px-6 py-4">
              <h2
                id="script-editor-title"
                className="text-base font-bold text-white"
              >
                {form.id ? t.admin.editScript : t.admin.newScript}
              </h2>
              <button
                type="button"
                onClick={() => setEditorOpen(false)}
                aria-label={t.admin.cancel}
                className="flex h-8 w-8 items-center justify-center rounded-lg border border-slate-200/[0.09] bg-[#0B0E14] text-slate-400 hover:text-white cursor-pointer"
              >
                <X className="h-4 w-4" aria-hidden="true" />
              </button>
            </div>

            <form
              onSubmit={handleSaveScript}
              className="flex-1 overflow-y-auto p-6 space-y-6"
            >
              {/* Section 1: Script & Game Identity */}
              <div className="space-y-4">
                <h3 className="text-xs font-bold text-red-400">
                  {t.admin.fields.sectionIdentity}
                </h3>

                <div className="grid gap-4 sm:grid-cols-2">
                  <div>
                    <label
                      htmlFor="script-title"
                      className="mb-1.5 block text-xs font-semibold text-slate-300"
                    >
                      {t.admin.fields.title}
                    </label>
                    <input
                      id="script-title"
                      type="text"
                      required
                      value={form.title}
                      onChange={(e) =>
                        setForm((prev) => ({
                          ...prev,
                          title: e.target.value,
                          slug:
                            prev.id || prev.slug
                              ? prev.slug
                              : sanitizeSlug(e.target.value),
                        }))
                      }
                      placeholder={
                        locale === 'ar'
                          ? 'مثال: Haven Auto Farm'
                          : 'e.g. Haven Auto Farm'
                      }
                      className="w-full rounded-lg border border-slate-200/[0.1] bg-[#0B0E14] px-3.5 py-2.5 text-sm text-white placeholder:text-slate-500 focus:border-red-400 focus:outline-none"
                    />
                  </div>

                  <div>
                    <label
                      htmlFor="script-game"
                      className="mb-1.5 block text-xs font-semibold text-slate-300"
                    >
                      {t.admin.fields.gameName}
                    </label>
                    <input
                      id="script-game"
                      type="text"
                      required
                      list="haven-existing-games"
                      value={form.gameName}
                      onChange={(e) =>
                        setForm((prev) => ({ ...prev, gameName: e.target.value }))
                      }
                      placeholder={
                        locale === 'ar'
                          ? 'مثال: Blox Fruits / Brookhaven'
                          : 'e.g. Blox Fruits / Brookhaven'
                      }
                      className="w-full rounded-lg border border-slate-200/[0.1] bg-[#0B0E14] px-3.5 py-2.5 text-sm text-white placeholder:text-slate-500 focus:border-red-400 focus:outline-none"
                    />
                    <datalist id="haven-existing-games">
                      {uniqueGames.map((g) => (
                        <option key={g.gameName} value={g.gameName} />
                      ))}
                    </datalist>
                  </div>

                  <div>
                    <label
                      htmlFor="script-slug"
                      className="mb-1.5 block text-xs font-semibold text-slate-300"
                    >
                      {t.admin.fields.slug}
                    </label>
                    <input
                      id="script-slug"
                      dir="ltr"
                      type="text"
                      required
                      value={form.slug}
                      onChange={(e) =>
                        setForm((prev) => ({ ...prev, slug: e.target.value }))
                      }
                      placeholder="blox-fruits-hub"
                      className="w-full rounded-lg border border-slate-200/[0.1] bg-[#0B0E14] px-3.5 py-2.5 font-mono text-sm text-white placeholder:text-slate-500 focus:border-red-400 focus:outline-none"
                    />
                  </div>

                  <div>
                    <label
                      htmlFor="script-version"
                      className="mb-1.5 block text-xs font-semibold text-slate-300"
                    >
                      {t.admin.fields.version}
                    </label>
                    <input
                      id="script-version"
                      dir="ltr"
                      type="text"
                      value={form.version}
                      onChange={(e) =>
                        setForm((prev) => ({ ...prev, version: e.target.value }))
                      }
                      placeholder="1.0.0"
                      className="w-full rounded-lg border border-slate-200/[0.1] bg-[#0B0E14] px-3.5 py-2.5 font-mono text-sm text-white focus:border-red-400 focus:outline-none"
                    />
                  </div>
                </div>

                <div>
                  <label
                    htmlFor="script-desc"
                    className="mb-1.5 block text-xs font-semibold text-slate-300"
                  >
                    {t.admin.fields.description}
                  </label>
                  <textarea
                    id="script-desc"
                    rows={2}
                    value={form.description}
                    onChange={(e) =>
                      setForm((prev) => ({ ...prev, description: e.target.value }))
                    }
                    className="w-full rounded-lg border border-slate-200/[0.1] bg-[#0B0E14] px-3.5 py-2.5 text-sm text-white placeholder:text-slate-500 focus:border-red-400 focus:outline-none"
                  />
                </div>
              </div>

              {/* Section 2: Access & Artwork */}
              <div className="space-y-4 border-t border-slate-200/[0.07] pt-5">
                <h3 className="text-xs font-bold text-red-400">
                  {t.admin.fields.sectionProtection}
                </h3>

                <div className="grid gap-4 sm:grid-cols-3">
                  <div>
                    <label
                      htmlFor="script-protection"
                      className="mb-1.5 block text-xs font-semibold text-slate-300"
                    >
                      {t.admin.fields.protectionMode}
                    </label>
                    <select
                      id="script-protection"
                      value={form.protectionMode}
                      onChange={(e) =>
                        setForm((prev) => ({
                          ...prev,
                          protectionMode: e.target.value as ScriptProtectionMode,
                        }))
                      }
                      className="w-full rounded-lg border border-slate-200/[0.1] bg-[#0B0E14] px-3 py-2.5 text-xs text-white focus:border-red-400 focus:outline-none"
                    >
                      <option value="shield">
                        {t.admin.fields.protectionShield}
                      </option>
                      <option value="keyed">
                        {t.admin.fields.protectionKeyed}
                      </option>
                    </select>
                  </div>

                  <div>
                    <label
                      htmlFor="script-status"
                      className="mb-1.5 block text-xs font-semibold text-slate-300"
                    >
                      {t.admin.fields.status}
                    </label>
                    <select
                      id="script-status"
                      value={form.status}
                      onChange={(e) =>
                        setForm((prev) => ({
                          ...prev,
                          status: e.target.value as ScriptStatus,
                        }))
                      }
                      className="w-full rounded-lg border border-slate-200/[0.1] bg-[#0B0E14] px-3 py-2.5 text-xs text-white focus:border-red-400 focus:outline-none"
                    >
                      <option value="active">{t.library.status.active}</option>
                      <option value="updating">{t.library.status.updating}</option>
                      <option value="patched">{t.library.status.patched}</option>
                    </select>
                  </div>

                  <div>
                    <label
                      htmlFor="script-visibility"
                      className="mb-1.5 block text-xs font-semibold text-slate-300"
                    >
                      {t.admin.fields.visibility}
                    </label>
                    <select
                      id="script-visibility"
                      value={form.visibility}
                      onChange={(e) =>
                        setForm((prev) => ({
                          ...prev,
                          visibility: e.target.value as ScriptVisibility,
                        }))
                      }
                      className="w-full rounded-lg border border-slate-200/[0.1] bg-[#0B0E14] px-3 py-2.5 text-xs text-white focus:border-red-400 focus:outline-none"
                    >
                      <option value="public">{t.library.visibility.public}</option>
                      <option value="unlisted">
                        {t.library.visibility.unlisted}
                      </option>
                      <option value="disabled">
                        {t.library.visibility.disabled}
                      </option>
                    </select>
                  </div>
                </div>

                <div className="grid gap-4 sm:grid-cols-2">
                  <div>
                    <label
                      htmlFor="script-place-ids"
                      className="mb-1.5 block text-xs font-semibold text-slate-300"
                    >
                      {t.admin.fields.allowedPlaceIds}
                    </label>
                    <input
                      id="script-place-ids"
                      dir="ltr"
                      type="text"
                      value={form.allowedPlaceIds}
                      onChange={(e) =>
                        setForm((prev) => ({
                          ...prev,
                          allowedPlaceIds: e.target.value,
                        }))
                      }
                      placeholder="2753915549, 4442272183"
                      className="w-full rounded-lg border border-slate-200/[0.1] bg-[#0B0E14] px-3.5 py-2 font-mono text-xs text-white placeholder:text-slate-500 focus:border-red-400 focus:outline-none"
                    />
                    <p className="mt-1 text-[11px] text-slate-500">
                      {t.admin.fields.allowedPlaceIdsHint}
                    </p>
                  </div>

                  <div>
                    <label
                      htmlFor="script-cover-preset"
                      className="mb-1.5 block text-xs font-semibold text-slate-300"
                    >
                      {t.admin.fields.cover}
                    </label>
                    <select
                      id="script-cover-preset"
                      value={form.coverKey}
                      onChange={(e) =>
                        setForm((prev) => ({
                          ...prev,
                          coverKey: e.target.value as
                            | 'universal'
                            | 'archipelago'
                            | 'metropolis',
                        }))
                      }
                      className="w-full rounded-lg border border-slate-200/[0.1] bg-[#0B0E14] px-3 py-2 text-xs text-white focus:border-red-400 focus:outline-none"
                    >
                      <option value="universal">Cobalt Alloy</option>
                      <option value="archipelago">Platinum Wave</option>
                      <option value="metropolis">Horology Gold</option>
                    </select>
                  </div>
                </div>

                <div>
                  <label
                    htmlFor="script-custom-cover"
                    className="mb-1.5 block text-xs font-semibold text-slate-300"
                  >
                    {t.admin.fields.customCoverUrl}
                  </label>
                  <input
                    id="script-custom-cover"
                    dir="ltr"
                    type="url"
                    value={form.customCoverUrl}
                    onChange={(e) =>
                      setForm((prev) => ({
                        ...prev,
                        customCoverUrl: e.target.value,
                      }))
                    }
                    placeholder="https://..."
                    className="w-full rounded-lg border border-slate-200/[0.1] bg-[#0B0E14] px-3.5 py-2 font-mono text-xs text-white placeholder:text-slate-500 focus:border-red-400 focus:outline-none"
                  />
                </div>
              </div>

              {/* Section 3: Lua Source */}
              <div className="space-y-3 border-t border-slate-200/[0.07] pt-5">
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <div>
                    <h3 className="text-xs font-bold text-red-400">
                      {t.admin.fields.sectionSource}
                    </h3>
                    <p className="mt-0.5 font-mono text-[11px] tabular-nums text-slate-500">
                      {loadingScriptCode
                        ? locale === 'ar'
                          ? 'جارٍ تحميل الكود الكامل...'
                          : 'Loading full source...'
                        : `${codeLineCount.toLocaleString()} lines · ${formatByteSize(form.code.length)}`}
                    </p>
                  </div>
                  <div>
                    <input
                      ref={fileInputRef}
                      type="file"
                      accept=".lua,.txt"
                      onChange={handleLuaFileUpload}
                      className="hidden"
                    />
                    <button
                      type="button"
                      onClick={() => fileInputRef.current?.click()}
                      className="inline-flex items-center gap-1.5 rounded-lg border border-slate-200/[0.1] bg-[#0B0E14] px-3 py-1.5 text-xs font-medium text-slate-300 hover:border-red-400/50 hover:text-white cursor-pointer"
                    >
                      <Upload className="h-3.5 w-3.5 text-red-400" aria-hidden="true" />
                      <span>{t.admin.uploadLuaFile}</span>
                    </button>
                  </div>
                </div>

                <textarea
                  id="script-code"
                  dir="ltr"
                  rows={8}
                  required
                  disabled={loadingScriptCode}
                  value={form.code}
                  placeholder={
                    loadingScriptCode
                      ? locale === 'ar'
                        ? 'جارٍ تحميل الكود الكامل من الخادم...'
                        : 'Loading full source from server...'
                      : undefined
                  }
                  onChange={(e) =>
                    setForm((prev) => ({ ...prev, code: e.target.value }))
                  }
                  className="w-full rounded-xl border border-slate-200/[0.1] bg-[#0B0E14] p-3.5 font-mono text-xs leading-relaxed text-slate-200 focus:border-red-400 focus:outline-none disabled:opacity-60"
                />

                <div className="space-y-1.5">
                  <span className="block text-[11px] font-semibold text-slate-400">
                    {t.admin.generatedLoadstring}
                  </span>
                  <pre
                    dir="ltr"
                    className="overflow-x-auto rounded-lg border border-slate-200/[0.08] bg-[#0B0E14] px-3.5 py-2.5 font-mono text-[11px] text-red-300"
                  >
                    {previewLoadstring}
                  </pre>
                </div>
              </div>

              {editorError && (
                <div
                  role="alert"
                  className="rounded-lg border border-rose-500/35 bg-rose-500/10 px-4 py-2.5 text-xs text-rose-300"
                >
                  {editorError}
                </div>
              )}

              <div className="flex items-center justify-end gap-2.5 border-t border-slate-200/[0.07] pt-4">
                <button
                  type="button"
                  onClick={() => setEditorOpen(false)}
                  className="rounded-lg border border-slate-200/[0.1] bg-[#0B0E14] px-4 py-2 text-xs font-medium text-slate-300 hover:text-white cursor-pointer"
                >
                  {t.admin.cancel}
                </button>
                <button
                  type="submit"
                  disabled={savingScript || loadingScriptCode}
                  className="rounded-lg bg-red-600 px-5 py-2 text-xs font-bold text-white transition-colors hover:bg-red-500 disabled:opacity-60 cursor-pointer"
                >
                  {savingScript
                    ? locale === 'ar'
                      ? 'جارٍ الرفع والحفظ...'
                      : 'Uploading & Saving...'
                    : form.id
                    ? t.admin.saveChanges
                    : t.admin.createScript}
                </button>
              </div>
            </form>
          </div>
        </div>
      )}
    </div>
  );
}
