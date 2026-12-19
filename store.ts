import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { MongoClient, type Collection, type Db } from 'mongodb';
import {
  computeExtendedKeyExpiry,
  computePausedKeyPatch,
  DEFAULT_ANNOUNCEMENT,
  isPlayerSessionOnline,
  normalizeAnnouncement,
  normalizeDiscordIdInput,
  parseEnvAdminIds,
  parsePlaceIds,
  type AdminEntry,
  type AdminRole,
  type BannedPlayerEntry,
  type PlatformAnnouncement,
  type PlayerSessionEntry,
  type RawAccessLog,
  type ScriptItem,
  type ScriptKeyEntry,
  type SuspiciousPlayerEntry,
} from './havenLogic.ts';
import { redactConnectionUri } from './security.ts';
import { generateAccessKey } from './shield.ts';

interface StoreData {
  scripts: ScriptItem[];
  admins: AdminEntry[];
  keys: ScriptKeyEntry[];
  logs: RawAccessLog[];
  sessions: PlayerSessionEntry[];
  bans: BannedPlayerEntry[];
  suspicious: SuspiciousPlayerEntry[];
  announcement?: PlatformAnnouncement;
}

const MAX_RETAINED_LOGS = 1000;
const MAX_RETAINED_SESSIONS = 500;
const MAX_RETAINED_SUSPICIOUS = 300;
const INLINE_CODE_MAX_BYTES = 4 * 1024 * 1024; // Store scripts >4MB across chunks to bypass MongoDB 16MB BSON limit cleanly
const MONGO_CHUNK_CHAR_SIZE = 2_000_000; // ~2M chars per chunk document (safely <6MB even with multibyte UTF-8)
const ADMIN_LIST_INLINE_CODE_MAX = 512 * 1024; // Defer huge source payloads in list view; hydrate on edit via GET /api/admin/scripts/:id

interface ScriptCodeChunkDoc {
  scriptId: string;
  index: number;
  data: string;
}

type StoredScriptDoc = ScriptItem & {
  codeChunked?: boolean;
};

interface SettingsDoc {
  key: string;
  value: PlatformAnnouncement;
}

const DATA_DIR = path.resolve(process.cwd(), 'data');
const STORE_PATH = path.resolve(DATA_DIR, 'haven-store.json');
const DEFAULT_DB_NAME = 'HavenWebsite';

function ensureConfinedPath(targetPath: string): void {
  if (!targetPath.startsWith(DATA_DIR + path.sep)) {
    throw new Error('Resolved store path escapes allowed data directory');
  }
}

function createEmptyStoreData(): StoreData {
  return {
    scripts: [],
    admins: [],
    keys: [],
    logs: [],
    sessions: [],
    bans: [],
    suspicious: [],
    announcement: { ...DEFAULT_ANNOUNCEMENT },
  };
}

function stripMongoId<T extends object>(doc: T & { _id?: unknown }): T {
  const { _id: _ignored, ...rest } = doc;
  return rest as T;
}

function normalizeScript(s: ScriptItem): ScriptItem {
  return {
    ...s,
    rawId: s.rawId || crypto.randomBytes(4).toString('hex'),
    protectionMode: s.protectionMode === 'keyed' ? 'keyed' : 'shield',
    allowedPlaceIds: parsePlaceIds(s.allowedPlaceIds),
    blockedHits: typeof s.blockedHits === 'number' ? s.blockedHits : 0,
  };
}

function normalizeKey(k: ScriptKeyEntry): ScriptKeyEntry {
  return {
    ...k,
    paused: Boolean(k.paused),
    pausedAt: k.pausedAt ?? null,
    pausedRemainingMs:
      typeof k.pausedRemainingMs === 'number' ? k.pausedRemainingMs : null,
    boundHwidHash: k.boundHwidHash ?? null,
    boundHwidPreview: k.boundHwidPreview ?? null,
    hwidBoundAt: k.hwidBoundAt ?? null,
    strikes: typeof k.strikes === 'number' ? k.strikes : 0,
  };
}

function normalizeAdminEntry(a: Partial<AdminEntry>): AdminEntry | null {
  const cleanId = normalizeDiscordIdInput(a.discordId);
  if (!/^\d{17,20}$/.test(cleanId)) return null;
  const role: AdminRole = a.role === 'owner' ? 'owner' : 'admin';
  return {
    discordId: cleanId,
    label:
      typeof a.label === 'string' && a.label.trim()
        ? a.label.trim().slice(0, 64)
        : `Discord Admin #${cleanId.slice(-4)}`,
    role,
    source: a.source === 'env' ? 'env' : 'panel',
    addedAt: typeof a.addedAt === 'string' ? a.addedAt : '',
  };
}

class HavenStore {
  private data: StoreData;
  private mongoClient: MongoClient | null = null;
  private db: Db | null = null;
  private scriptsCol: Collection<StoredScriptDoc> | null = null;
  private scriptChunksCol: Collection<ScriptCodeChunkDoc> | null = null;
  private adminsCol: Collection<AdminEntry> | null = null;
  private keysCol: Collection<ScriptKeyEntry> | null = null;
  private logsCol: Collection<RawAccessLog> | null = null;
  private sessionsCol: Collection<PlayerSessionEntry> | null = null;
  private bansCol: Collection<BannedPlayerEntry> | null = null;
  private suspiciousCol: Collection<SuspiciousPlayerEntry> | null = null;
  private settingsCol: Collection<SettingsDoc> | null = null;
  private dbName: string;
  private mode: 'mongodb' | 'local' = 'local';

  constructor() {
    this.dbName = process.env.MONGODB_DB_NAME?.trim() || DEFAULT_DB_NAME;
    this.data = this.loadFromDisk();
  }

  async init(): Promise<void> {
    const uri = process.env.MONGODB_URI?.trim();
    if (!uri) {
      if (process.env.NODE_ENV === 'production' && process.env.REQUIRE_MONGODB === 'true') {
        throw new Error('MONGODB_URI is required when REQUIRE_MONGODB=true.');
      }
      this.mode = 'local';
      return;
    }

    try {
      const client = new MongoClient(uri, {
        maxPoolSize: 10,
        serverSelectionTimeoutMS: 5000,
        connectTimeoutMS: 5000,
      });
      await client.connect();
      const db = client.db(this.dbName);
      await db.command({ ping: 1 });

      const scriptsCol = db.collection<StoredScriptDoc>('scripts');
      const scriptChunksCol = db.collection<ScriptCodeChunkDoc>('script_chunks');
      const adminsCol = db.collection<AdminEntry>('admins');
      const keysCol = db.collection<ScriptKeyEntry>('keys');
      const logsCol = db.collection<RawAccessLog>('logs');
      const sessionsCol = db.collection<PlayerSessionEntry>('sessions');
      const bansCol = db.collection<BannedPlayerEntry>('bans');
      const suspiciousCol = db.collection<SuspiciousPlayerEntry>('suspicious');
      const settingsCol = db.collection<SettingsDoc>('settings');

      await Promise.all([
        scriptsCol.createIndex({ id: 1 }, { unique: true }),
        scriptsCol.createIndex({ rawId: 1 }, { unique: true }),
        scriptsCol.createIndex({ slug: 1 }, { unique: true }),
        scriptChunksCol.createIndex({ scriptId: 1, index: 1 }, { unique: true }),
        adminsCol.createIndex({ discordId: 1 }, { unique: true }),
        keysCol.createIndex({ id: 1 }, { unique: true }),
        keysCol.createIndex({ key: 1 }, { unique: true }),
        logsCol.createIndex({ timestamp: -1 }),
        logsCol.createIndex({ id: 1 }),
        sessionsCol.createIndex({ id: 1 }, { unique: true }),
        sessionsCol.createIndex({ lastSeenAt: -1 }),
        sessionsCol.createIndex({ robloxUserId: 1, scriptId: 1 }),
        bansCol.createIndex({ id: 1 }, { unique: true }),
        bansCol.createIndex({ robloxUserId: 1 }),
        bansCol.createIndex({ deviceHash: 1 }),
        suspiciousCol.createIndex({ id: 1 }, { unique: true }),
        suspiciousCol.createIndex({ lastDetectedAt: -1 }),
        suspiciousCol.createIndex({ robloxUserId: 1, scriptId: 1 }),
        settingsCol.createIndex({ key: 1 }, { unique: true }),
      ]);

      this.mongoClient = client;
      this.db = db;
      this.scriptsCol = scriptsCol;
      this.scriptChunksCol = scriptChunksCol;
      this.adminsCol = adminsCol;
      this.keysCol = keysCol;
      this.logsCol = logsCol;
      this.sessionsCol = sessionsCol;
      this.bansCol = bansCol;
      this.suspiciousCol = suspiciousCol;
      this.settingsCol = settingsCol;
      this.mode = 'mongodb';

      console.log(
        `[HavenStore] Connected to MongoDB database "${this.dbName}" (${redactConnectionUri(uri)})`
      );
    } catch (err) {
      if (process.env.NODE_ENV === 'production' && process.env.REQUIRE_MONGODB === 'true') {
        throw new Error('MongoDB connection failed while REQUIRE_MONGODB=true.');
      }
      this.mode = 'local';
      const safeReason =
        err instanceof Error ? redactConnectionUri(err.message) : 'Connection error';
      console.warn(
        `[HavenStore] MongoDB unavailable (${safeReason}); falling back to confined local store.`
      );
    }
  }

  getStorageStatus(): { mode: 'mongodb' | 'local'; databaseName: string } {
    return {
      mode: this.mode,
      databaseName: this.dbName,
    };
  }

  private loadFromDisk(): StoreData {
    ensureConfinedPath(STORE_PATH);
    try {
      if (fs.existsSync(STORE_PATH)) {
        const raw = fs.readFileSync(STORE_PATH, 'utf8');
        const parsed = JSON.parse(raw) as Partial<StoreData>;
        return {
          scripts: Array.isArray(parsed.scripts)
            ? parsed.scripts.map((s) => normalizeScript(s))
            : [],
          admins: Array.isArray(parsed.admins) ? parsed.admins : [],
          keys: Array.isArray(parsed.keys)
            ? parsed.keys.map((k) => normalizeKey(k))
            : [],
          logs: Array.isArray(parsed.logs) ? parsed.logs : [],
          sessions: Array.isArray(parsed.sessions) ? parsed.sessions : [],
          bans: Array.isArray(parsed.bans) ? parsed.bans : [],
          suspicious: Array.isArray(parsed.suspicious) ? parsed.suspicious : [],
          announcement: parsed.announcement
            ? normalizeAnnouncement(parsed.announcement)
            : { ...DEFAULT_ANNOUNCEMENT },
        };
      }
    } catch {
      // Fall back to empty zero-state store if file is unreadable
    }
    const empty = createEmptyStoreData();
    this.saveToDisk(empty);
    return empty;
  }

  private saveToDisk(nextData: StoreData): void {
    ensureConfinedPath(STORE_PATH);
    fs.mkdirSync(DATA_DIR, { recursive: true });
    const tempPath = path.resolve(
      DATA_DIR,
      `haven-store.${crypto.randomBytes(6).toString('hex')}.tmp`
    );
    ensureConfinedPath(tempPath);
    fs.writeFileSync(tempPath, JSON.stringify(nextData), 'utf8');
    fs.renameSync(tempPath, STORE_PATH);
  }

  getEnvAdminIds(): string[] {
    return parseEnvAdminIds(process.env.ADMIN_DISCORD_IDS);
  }

  async getPanelAdmins(): Promise<AdminEntry[]> {
    if (this.adminsCol) {
      const docs = await this.adminsCol.find({}).toArray();
      return docs
        .map((d) => normalizeAdminEntry(stripMongoId(d)))
        .filter((d): d is AdminEntry => d !== null);
    }
    return this.data.admins
      .map((d) => normalizeAdminEntry(d))
      .filter((d): d is AdminEntry => d !== null);
  }

  async getAllAdmins(): Promise<AdminEntry[]> {
    const envIds = this.getEnvAdminIds();
    const envEntries: AdminEntry[] = envIds.map((discordId) => ({
      discordId,
      label: 'مالك المنصة',
      role: 'owner',
      source: 'env',
      addedAt: '',
    }));

    const panelAdmins = await this.getPanelAdmins();
    const panelEntries = panelAdmins.filter(
      (entry) => !envIds.includes(entry.discordId)
    );
    return [...envEntries, ...panelEntries];
  }

  async addAdmin(
    discordId: string,
    label: string,
    role: AdminRole
  ): Promise<AdminEntry> {
    const cleanId = normalizeDiscordIdInput(discordId);
    const normalizedRole: AdminRole = role === 'owner' ? 'owner' : 'admin';
    const allAdmins = await this.getAllAdmins();
    if (allAdmins.some((a) => a.discordId === cleanId)) {
      throw new Error('This Discord ID is already registered as an admin');
    }

    const entry: AdminEntry = {
      discordId: cleanId,
      label: label.trim().slice(0, 64) || `Discord Admin #${cleanId.slice(-4)}`,
      role: normalizedRole,
      source: 'panel',
      addedAt: new Date().toISOString(),
    };

    if (this.adminsCol) {
      await this.adminsCol.insertOne({ ...entry });
      return entry;
    }

    this.data.admins.push(entry);
    this.saveToDisk(this.data);
    return entry;
  }

  async updateAdminRole(
    discordId: string,
    role: AdminRole
  ): Promise<AdminEntry | null> {
    const cleanId = normalizeDiscordIdInput(discordId);
    const normalizedRole: AdminRole = role === 'owner' ? 'owner' : 'admin';
    if (this.getEnvAdminIds().includes(cleanId)) {
      throw new Error(
        'Environment-configured owners cannot have their role changed from the panel'
      );
    }

    if (this.adminsCol) {
      const existing = await this.adminsCol.findOne({ discordId: cleanId });
      if (!existing) return null;
      await this.adminsCol.updateOne(
        { discordId: cleanId },
        { $set: { role: normalizedRole } }
      );
      return normalizeAdminEntry({ ...stripMongoId(existing), role: normalizedRole });
    }

    const idx = this.data.admins.findIndex(
      (a) => normalizeDiscordIdInput(a.discordId) === cleanId
    );
    if (idx === -1) return null;
    this.data.admins[idx] = {
      ...this.data.admins[idx],
      discordId: cleanId,
      role: normalizedRole,
    };
    this.saveToDisk(this.data);
    return normalizeAdminEntry(this.data.admins[idx]);
  }

  async removeAdmin(discordId: string): Promise<boolean> {
    const cleanId = normalizeDiscordIdInput(discordId);
    if (this.getEnvAdminIds().includes(cleanId)) {
      throw new Error(
        'Environment-configured owners cannot be removed from the panel'
      );
    }
    const allAdmins = await this.getAllAdmins();
    if (allAdmins.length <= 1) {
      throw new Error('At least one administrator must remain configured');
    }

    if (this.adminsCol) {
      const result = await this.adminsCol.deleteOne({ discordId: cleanId });
      return result.deletedCount > 0;
    }

    const idx = this.data.admins.findIndex(
      (a) => normalizeDiscordIdInput(a.discordId) === cleanId
    );
    if (idx === -1) return false;
    this.data.admins.splice(idx, 1);
    this.saveToDisk(this.data);
    return true;
  }

  /**
   * Public catalog NEVER includes script source code (`code` is always stripped).
   */
  async getPublicScripts(): Promise<ScriptItem[]> {
    if (this.scriptsCol) {
      const docs = await this.scriptsCol
        .find({ visibility: 'public' }, { projection: { code: 0 } })
        .sort({ createdAt: -1 })
        .toArray();
      return docs.map((d) => ({
        ...normalizeScript(stripMongoId(d as ScriptItem)),
        code: '',
      }));
    }
    return this.data.scripts
      .filter((s) => s.visibility === 'public')
      .map((s) => ({ ...normalizeScript(s), code: '' }));
  }

  private async persistScriptCodeChunks(
    scriptId: string,
    code: string
  ): Promise<{ inlineCode: string; codeChunked: boolean; codeLength: number }> {
    const codeLength = Buffer.byteLength(code, 'utf8');
    if (!this.scriptChunksCol) {
      return { inlineCode: code, codeChunked: false, codeLength };
    }

    if (codeLength <= INLINE_CODE_MAX_BYTES) {
      await this.scriptChunksCol.deleteMany({ scriptId });
      return { inlineCode: code, codeChunked: false, codeLength };
    }

    await this.scriptChunksCol.deleteMany({ scriptId });
    let index = 0;
    for (let offset = 0; offset < code.length; offset += MONGO_CHUNK_CHAR_SIZE) {
      const slice = code.slice(offset, offset + MONGO_CHUNK_CHAR_SIZE);
      await this.scriptChunksCol.insertOne({
        scriptId,
        index,
        data: slice,
      });
      index += 1;
    }

    return { inlineCode: '', codeChunked: true, codeLength };
  }

  private async hydrateScriptDoc(doc: StoredScriptDoc): Promise<ScriptItem> {
    const clean = stripMongoId(doc);
    const { codeChunked, ...rest } = clean;
    let code = rest.code || '';
    if (codeChunked && this.scriptChunksCol) {
      const chunks = await this.scriptChunksCol
        .find({ scriptId: rest.id })
        .sort({ index: 1 })
        .toArray();
      code = chunks.map((c) => c.data).join('');
    }
    const codeLength =
      typeof rest.codeLength === 'number' && rest.codeLength > 0
        ? rest.codeLength
        : Buffer.byteLength(code, 'utf8');
    return normalizeScript({
      ...rest,
      code,
      codeLength,
      codeDeferred: false,
    });
  }

  async getAllScripts(): Promise<ScriptItem[]> {
    if (this.scriptsCol) {
      const docs = await this.scriptsCol
        .find({})
        .sort({ createdAt: -1 })
        .toArray();
      return docs.map((d) => {
        const clean = stripMongoId(d);
        const { codeChunked, ...rest } = clean;
        const inlineCode = rest.code || '';
        const computedLength =
          typeof rest.codeLength === 'number' && rest.codeLength > 0
            ? rest.codeLength
            : Buffer.byteLength(inlineCode, 'utf8');
        const defer =
          Boolean(codeChunked) || computedLength > ADMIN_LIST_INLINE_CODE_MAX;
        return normalizeScript({
          ...rest,
          code: defer ? '' : inlineCode,
          codeLength: computedLength,
          codeDeferred: defer,
        });
      });
    }
    return this.data.scripts.map((s) => {
      const computedLength =
        typeof s.codeLength === 'number' && s.codeLength > 0
          ? s.codeLength
          : Buffer.byteLength(s.code || '', 'utf8');
      const defer = computedLength > ADMIN_LIST_INLINE_CODE_MAX;
      return normalizeScript({
        ...s,
        code: defer ? '' : s.code,
        codeLength: computedLength,
        codeDeferred: defer,
      });
    });
  }

  async getScriptById(id: string): Promise<ScriptItem | undefined> {
    const cleanId = String(id).trim();
    if (this.scriptsCol) {
      const doc = await this.scriptsCol.findOne({ id: cleanId });
      return doc ? this.hydrateScriptDoc(doc) : undefined;
    }
    const found = this.data.scripts.find((s) => s.id === cleanId);
    if (!found) return undefined;
    return normalizeScript({
      ...found,
      codeLength: Buffer.byteLength(found.code || '', 'utf8'),
      codeDeferred: false,
    });
  }

  async getScriptByRawIdAndSlug(
    rawId: string,
    slug: string
  ): Promise<ScriptItem | undefined> {
    const normalizedRawId = String(rawId).trim().toLowerCase();
    const normalizedSlug = String(slug).trim().toLowerCase();

    if (this.scriptsCol) {
      const doc = await this.scriptsCol.findOne({
        rawId: normalizedRawId,
        slug: normalizedSlug,
      });
      return doc ? this.hydrateScriptDoc(doc) : undefined;
    }

    const found = this.data.scripts.find(
      (s) => s.rawId === normalizedRawId && s.slug === normalizedSlug
    );
    return found ? normalizeScript(found) : undefined;
  }

  async getScriptBySlug(slug: string): Promise<ScriptItem | undefined> {
    const normalizedSlug = String(slug).trim().toLowerCase();
    if (this.scriptsCol) {
      const doc = await this.scriptsCol.findOne({ slug: normalizedSlug });
      return doc ? this.hydrateScriptDoc(doc) : undefined;
    }
    const found = this.data.scripts.find((s) => s.slug === normalizedSlug);
    return found ? normalizeScript(found) : undefined;
  }

  private async generateUniqueRawId(): Promise<string> {
    for (let attempt = 0; attempt < 10; attempt++) {
      const candidate = crypto.randomBytes(4).toString('hex');
      if (this.scriptsCol) {
        const exists = await this.scriptsCol.findOne({ rawId: candidate });
        if (!exists) return candidate;
      } else if (!this.data.scripts.some((s) => s.rawId === candidate)) {
        return candidate;
      }
    }
    return crypto.randomBytes(6).toString('hex');
  }

  async createScript(
    input: Omit<
      ScriptItem,
      'id' | 'rawId' | 'hits' | 'blockedHits' | 'createdAt' | 'updatedAt'
    >
  ): Promise<ScriptItem> {
    const existing = await this.getScriptBySlug(input.slug);
    if (existing) {
      throw new Error('A script with this filename slug already exists');
    }

    const now = new Date().toISOString();
    const id = `scr_${crypto.randomBytes(6).toString('hex')}`;
    const codeLength = Buffer.byteLength(input.code, 'utf8');
    const script: ScriptItem = {
      id,
      rawId: await this.generateUniqueRawId(),
      slug: input.slug,
      title: input.title,
      titleEn: input.titleEn,
      gameName: input.gameName,
      category: input.category,
      version: input.version,
      status: input.status,
      visibility: input.visibility,
      protectionMode: input.protectionMode === 'keyed' ? 'keyed' : 'shield',
      allowedPlaceIds: parsePlaceIds(input.allowedPlaceIds),
      description: input.description,
      descriptionEn: input.descriptionEn,
      coverKey: input.coverKey,
      customCoverUrl: input.customCoverUrl,
      code: input.code,
      codeLength,
      codeDeferred: false,
      hits: 0,
      blockedHits: 0,
      createdByDiscordId: input.createdByDiscordId,
      createdAt: now,
      updatedAt: now,
    };

    if (this.scriptsCol) {
      const persisted = await this.persistScriptCodeChunks(id, input.code);
      const docToInsert: StoredScriptDoc = {
        ...script,
        code: persisted.inlineCode,
        codeChunked: persisted.codeChunked,
        codeLength: persisted.codeLength,
      };
      await this.scriptsCol.insertOne(docToInsert);
      return {
        ...script,
        code:
          persisted.codeLength > ADMIN_LIST_INLINE_CODE_MAX ? '' : input.code,
        codeDeferred: persisted.codeLength > ADMIN_LIST_INLINE_CODE_MAX,
      };
    }

    this.data.scripts.unshift(script);
    this.saveToDisk(this.data);
    return {
      ...script,
      code: codeLength > ADMIN_LIST_INLINE_CODE_MAX ? '' : input.code,
      codeDeferred: codeLength > ADMIN_LIST_INLINE_CODE_MAX,
    };
  }

  async updateScript(
    id: string,
    updates: Partial<
      Omit<
        ScriptItem,
        'id' | 'rawId' | 'hits' | 'blockedHits' | 'createdAt' | 'createdByDiscordId'
      >
    >
  ): Promise<ScriptItem | null> {
    const cleanId = String(id).trim();

    if (this.scriptsCol) {
      const current = await this.scriptsCol.findOne({ id: cleanId });
      if (!current) return null;

      if (updates.slug && updates.slug !== current.slug) {
        const conflict = await this.scriptsCol.findOne({ slug: updates.slug });
        if (conflict) {
          throw new Error('Another script already uses this filename slug');
        }
      }

      const safeSet: Partial<StoredScriptDoc> = {
        updatedAt: new Date().toISOString(),
      };
      if (updates.slug !== undefined) safeSet.slug = updates.slug;
      if (updates.title !== undefined) safeSet.title = updates.title;
      if (updates.titleEn !== undefined) safeSet.titleEn = updates.titleEn;
      if (updates.gameName !== undefined) safeSet.gameName = updates.gameName;
      if (updates.category !== undefined) safeSet.category = updates.category;
      if (updates.version !== undefined) safeSet.version = updates.version;
      if (updates.status !== undefined) safeSet.status = updates.status;
      if (updates.visibility !== undefined) safeSet.visibility = updates.visibility;
      if (updates.protectionMode !== undefined) {
        safeSet.protectionMode = updates.protectionMode;
      }
      if (updates.allowedPlaceIds !== undefined) {
        safeSet.allowedPlaceIds = parsePlaceIds(updates.allowedPlaceIds);
      }
      if (updates.description !== undefined) safeSet.description = updates.description;
      if (updates.descriptionEn !== undefined) safeSet.descriptionEn = updates.descriptionEn;
      if (updates.coverKey !== undefined) safeSet.coverKey = updates.coverKey;
      if (updates.customCoverUrl !== undefined) {
        safeSet.customCoverUrl = updates.customCoverUrl;
      }
      if (updates.code !== undefined) {
        const persisted = await this.persistScriptCodeChunks(cleanId, updates.code);
        safeSet.code = persisted.inlineCode;
        safeSet.codeChunked = persisted.codeChunked;
        safeSet.codeLength = persisted.codeLength;
      }

      const updated = await this.scriptsCol.findOneAndUpdate(
        { id: cleanId },
        { $set: safeSet },
        { returnDocument: 'after' }
      );
      if (!updated) return null;
      const clean = stripMongoId(updated);
      const { codeChunked, ...rest } = clean;
      const computedLength =
        typeof rest.codeLength === 'number' && rest.codeLength > 0
          ? rest.codeLength
          : Buffer.byteLength(rest.code || '', 'utf8');
      const defer =
        Boolean(codeChunked) || computedLength > ADMIN_LIST_INLINE_CODE_MAX;
      return normalizeScript({
        ...rest,
        code: defer ? '' : rest.code || '',
        codeLength: computedLength,
        codeDeferred: defer,
      });
    }

    const idx = this.data.scripts.findIndex((s) => s.id === cleanId);
    if (idx === -1) return null;
    const current = this.data.scripts[idx];

    if (
      updates.slug &&
      updates.slug !== current.slug &&
      this.data.scripts.some((s) => s.slug === updates.slug)
    ) {
      throw new Error('Another script already uses this filename slug');
    }

    const nextCode = updates.code !== undefined ? updates.code : current.code;
    const nextCodeLength = Buffer.byteLength(nextCode || '', 'utf8');
    const updated: ScriptItem = normalizeScript({
      ...current,
      ...updates,
      code: nextCode,
      codeLength: nextCodeLength,
      updatedAt: new Date().toISOString(),
    });
    this.data.scripts[idx] = updated;
    this.saveToDisk(this.data);
    return {
      ...updated,
      code: nextCodeLength > ADMIN_LIST_INLINE_CODE_MAX ? '' : updated.code,
      codeDeferred: nextCodeLength > ADMIN_LIST_INLINE_CODE_MAX,
    };
  }

  async deleteScript(id: string): Promise<boolean> {
    const cleanId = String(id).trim();
    if (this.scriptsCol) {
      const result = await this.scriptsCol.deleteOne({ id: cleanId });
      if (this.scriptChunksCol) {
        await this.scriptChunksCol.deleteMany({ scriptId: cleanId });
      }
      return result.deletedCount > 0;
    }

    const idx = this.data.scripts.findIndex((s) => s.id === cleanId);
    if (idx === -1) return false;
    this.data.scripts.splice(idx, 1);
    this.saveToDisk(this.data);
    return true;
  }

  // =========================================================================
  // ACCESS KEYS (LUARMOR-STYLE KEY WHITELIST + HWID HARDWARE LOCK)
  // =========================================================================
  async getAllKeys(): Promise<ScriptKeyEntry[]> {
    if (this.keysCol) {
      const docs = await this.keysCol.find({}).sort({ createdAt: -1 }).toArray();
      return docs.map((d) => normalizeKey(stripMongoId(d)));
    }
    return this.data.keys.map((k) => normalizeKey(k));
  }

  async createKey(input: {
    scriptId: string;
    note: string;
    maxUses: number | null;
    expiresAt: string | null;
    createdByDiscordId: string;
    customKey?: string;
  }): Promise<ScriptKeyEntry> {
    const cleanCustom = String(input.customKey || '').trim().toUpperCase();
    const finalKey = cleanCustom || generateAccessKey();

    if (cleanCustom) {
      const existing = this.keysCol
        ? await this.keysCol.findOne({ key: finalKey })
        : this.data.keys.find((k) => k.key === finalKey);
      if (existing) {
        throw new Error('This access key already exists');
      }
    }

    const entry: ScriptKeyEntry = {
      id: `key_${crypto.randomBytes(6).toString('hex')}`,
      key: finalKey,
      scriptId: input.scriptId || 'all',
      note: input.note.trim().slice(0, 80),
      active: true,
      paused: false,
      pausedAt: null,
      pausedRemainingMs: null,
      uses: 0,
      maxUses: input.maxUses,
      expiresAt: input.expiresAt,
      boundHwidHash: null,
      boundHwidPreview: null,
      hwidBoundAt: null,
      strikes: 0,
      createdByDiscordId: input.createdByDiscordId,
      createdAt: new Date().toISOString(),
    };

    if (this.keysCol) {
      await this.keysCol.insertOne({ ...entry });
      return entry;
    }

    this.data.keys.unshift(entry);
    this.saveToDisk(this.data);
    return entry;
  }

  async toggleKeyActive(id: string): Promise<ScriptKeyEntry | null> {
    const cleanId = String(id).trim();
    if (this.keysCol) {
      const current = await this.keysCol.findOne({ id: cleanId });
      if (!current) return null;
      const updated = await this.keysCol.findOneAndUpdate(
        { id: cleanId },
        { $set: { active: !current.active } },
        { returnDocument: 'after' }
      );
      return updated ? normalizeKey(stripMongoId(updated)) : null;
    }

    const idx = this.data.keys.findIndex((k) => k.id === cleanId);
    if (idx === -1) return null;
    this.data.keys[idx] = normalizeKey({
      ...this.data.keys[idx],
      active: !this.data.keys[idx].active,
    });
    this.saveToDisk(this.data);
    return this.data.keys[idx];
  }

  async toggleKeyPaused(id: string): Promise<ScriptKeyEntry | null> {
    const cleanId = String(id).trim();
    if (this.keysCol) {
      const current = await this.keysCol.findOne({ id: cleanId });
      if (!current) return null;
      const patch = computePausedKeyPatch(normalizeKey(stripMongoId(current)));
      const updated = await this.keysCol.findOneAndUpdate(
        { id: cleanId },
        { $set: patch },
        { returnDocument: 'after' }
      );
      return updated ? normalizeKey(stripMongoId(updated)) : null;
    }

    const idx = this.data.keys.findIndex((k) => k.id === cleanId);
    if (idx === -1) return null;
    const patch = computePausedKeyPatch(normalizeKey(this.data.keys[idx]));
    this.data.keys[idx] = normalizeKey({
      ...this.data.keys[idx],
      ...patch,
    });
    this.saveToDisk(this.data);
    return this.data.keys[idx];
  }

  async extendKeyExpiry(id: string, addDays: number): Promise<ScriptKeyEntry | null> {
    const cleanId = String(id).trim();
    if (this.keysCol) {
      const current = await this.keysCol.findOne({ id: cleanId });
      if (!current) return null;
      const normalized = normalizeKey(stripMongoId(current));
      const patch = computeExtendedKeyExpiry(
        normalized.expiresAt,
        normalized.paused,
        normalized.pausedRemainingMs,
        addDays
      );
      const updated = await this.keysCol.findOneAndUpdate(
        { id: cleanId },
        { $set: patch },
        { returnDocument: 'after' }
      );
      return updated ? normalizeKey(stripMongoId(updated)) : null;
    }

    const idx = this.data.keys.findIndex((k) => k.id === cleanId);
    if (idx === -1) return null;
    const normalized = normalizeKey(this.data.keys[idx]);
    const patch = computeExtendedKeyExpiry(
      normalized.expiresAt,
      normalized.paused,
      normalized.pausedRemainingMs,
      addDays
    );
    this.data.keys[idx] = normalizeKey({
      ...normalized,
      ...patch,
    });
    this.saveToDisk(this.data);
    return this.data.keys[idx];
  }

  async resetKeyHwid(id: string): Promise<ScriptKeyEntry | null> {
    const cleanId = String(id).trim();
    const resetPatch = {
      boundHwidHash: null,
      boundHwidPreview: null,
      hwidBoundAt: null,
      strikes: 0,
    };

    if (this.keysCol) {
      const updated = await this.keysCol.findOneAndUpdate(
        { id: cleanId },
        { $set: resetPatch },
        { returnDocument: 'after' }
      );
      return updated ? normalizeKey(stripMongoId(updated)) : null;
    }

    const idx = this.data.keys.findIndex((k) => k.id === cleanId);
    if (idx === -1) return null;
    this.data.keys[idx] = normalizeKey({
      ...this.data.keys[idx],
      ...resetPatch,
    });
    this.saveToDisk(this.data);
    return this.data.keys[idx];
  }

  async deleteKey(id: string): Promise<boolean> {
    const cleanId = String(id).trim();
    if (this.keysCol) {
      const res = await this.keysCol.deleteOne({ id: cleanId });
      return res.deletedCount > 0;
    }
    const idx = this.data.keys.findIndex((k) => k.id === cleanId);
    if (idx === -1) return false;
    this.data.keys.splice(idx, 1);
    this.saveToDisk(this.data);
    return true;
  }

  async validateAndConsumeKey(
    keyString: string,
    scriptId: string,
    hwidIdentity?: { hwidHash: string; preview: string } | null
  ): Promise<{
    valid: boolean;
    keyId?: string;
    reason?: string;
    hwidMismatch?: boolean;
    autoBlacklisted?: boolean;
  }> {
    const cleanKey = String(keyString || '').trim().toUpperCase();
    if (!cleanKey) {
      return { valid: false, reason: 'Missing script_key' };
    }

    const rawEntry = this.keysCol
      ? await this.keysCol.findOne({ key: cleanKey })
      : this.data.keys.find((k) => k.key === cleanKey);

    if (!rawEntry) {
      return { valid: false, reason: 'Invalid script_key' };
    }
    const entry = normalizeKey(rawEntry);

    if (!entry.active) {
      return { valid: false, reason: 'script_key has been revoked or blacklisted' };
    }
    if (entry.paused) {
      return { valid: false, reason: 'script_key is temporarily paused by admin' };
    }
    if (entry.scriptId !== 'all' && entry.scriptId !== scriptId) {
      return { valid: false, reason: 'script_key is not authorized for this script' };
    }
    if (entry.expiresAt && new Date(entry.expiresAt).getTime() < Date.now()) {
      return { valid: false, reason: 'script_key has expired' };
    }
    if (entry.maxUses !== null && entry.uses >= entry.maxUses) {
      return { valid: false, reason: 'script_key usage limit reached' };
    }

    if (!hwidIdentity || !hwidIdentity.hwidHash) {
      return { valid: false, reason: 'Hardware fingerprint (HWID) missing' };
    }

    const maxUsesFilter =
      entry.maxUses !== null ? { uses: { $lt: entry.maxUses } } : {};

    // First-use atomic HWID binding (race-condition proof)
    if (!entry.boundHwidHash) {
      const boundAt = new Date().toISOString();
      if (this.keysCol) {
        const res = await this.keysCol.updateOne(
          {
            id: entry.id,
            active: true,
            $or: [{ boundHwidHash: null }, { boundHwidHash: { $exists: false } }],
            ...maxUsesFilter,
          },
          {
            $set: {
              boundHwidHash: hwidIdentity.hwidHash,
              boundHwidPreview: hwidIdentity.preview,
              hwidBoundAt: boundAt,
            },
            $inc: { uses: 1 },
          }
        );
        if (res.modifiedCount !== 1) {
          return {
            valid: false,
            hwidMismatch: true,
            reason: 'Key state changed concurrently — retry or check HWID lock',
          };
        }
      } else {
        const localRef = this.data.keys.find((k) => k.id === entry.id);
        if (
          !localRef ||
          !localRef.active ||
          localRef.boundHwidHash ||
          (localRef.maxUses !== null && localRef.uses >= localRef.maxUses)
        ) {
          return {
            valid: false,
            hwidMismatch: true,
            reason: 'Key state changed concurrently — retry or check HWID lock',
          };
        }
        localRef.boundHwidHash = hwidIdentity.hwidHash;
        localRef.boundHwidPreview = hwidIdentity.preview;
        localRef.hwidBoundAt = boundAt;
        localRef.uses += 1;
        this.saveToDisk(this.data);
      }
      return { valid: true, keyId: entry.id };
    }

    // Enforce HWID Hardware Lock + auto-blacklist after 3 strikes
    if (entry.boundHwidHash !== hwidIdentity.hwidHash) {
      const nextStrikes = (entry.strikes || 0) + 1;
      const shouldBlacklist = nextStrikes >= 3;
      if (this.keysCol) {
        await this.keysCol.updateOne(
          { id: entry.id },
          {
            $set: {
              strikes: nextStrikes,
              ...(shouldBlacklist ? { active: false } : {}),
            },
          }
        );
      } else {
        const localRef = this.data.keys.find((k) => k.id === entry.id);
        if (localRef) {
          localRef.strikes = nextStrikes;
          if (shouldBlacklist) localRef.active = false;
          this.saveToDisk(this.data);
        }
      }

      return {
        valid: false,
        hwidMismatch: true,
        autoBlacklisted: shouldBlacklist,
        reason: shouldBlacklist
          ? 'HWID mismatch — key auto-blacklisted after 3 strikes'
          : `HWID mismatch (${nextStrikes}/3) — key is locked to another device`,
      };
    }

    // Verified HWID match with atomic maxUses & active enforcement
    if (this.keysCol) {
      const res = await this.keysCol.updateOne(
        {
          id: entry.id,
          active: true,
          boundHwidHash: hwidIdentity.hwidHash,
          ...maxUsesFilter,
        },
        { $inc: { uses: 1 } }
      );
      if (res.modifiedCount !== 1) {
        return { valid: false, reason: 'script_key usage limit reached or revoked' };
      }
    } else {
      const localRef = this.data.keys.find((k) => k.id === entry.id);
      if (
        !localRef ||
        !localRef.active ||
        (localRef.maxUses !== null && localRef.uses >= localRef.maxUses)
      ) {
        return { valid: false, reason: 'script_key usage limit reached or revoked' };
      }
      localRef.uses += 1;
      this.saveToDisk(this.data);
    }

    return { valid: true, keyId: entry.id };
  }

  /**
   * Live read-only revocation check used by the 12-second Stage-2 heartbeat kill-switch.
   * Immediately detects when an admin disables, deletes, expires, or resets HWID on a key
   * or disables the script itself.
   */
  async checkKeyStillValid(
    keyId: string,
    scriptId: string,
    hwidHash: string
  ): Promise<{ valid: boolean; reason?: string }> {
    const cleanKeyId = String(keyId || '').trim();
    const cleanScriptId = String(scriptId || '').trim();
    const cleanHwidHash = String(hwidHash || '').trim();
    if (!cleanKeyId || !cleanScriptId || !cleanHwidHash) {
      return { valid: false, reason: 'Invalid session parameters' };
    }

    const rawScript = this.scriptsCol
      ? await this.scriptsCol.findOne({ id: cleanScriptId })
      : this.data.scripts.find((s) => s.id === cleanScriptId);
    if (!rawScript || rawScript.visibility === 'disabled') {
      return { valid: false, reason: 'Script disabled or removed' };
    }

    const rawEntry = this.keysCol
      ? await this.keysCol.findOne({ id: cleanKeyId })
      : this.data.keys.find((k) => k.id === cleanKeyId);
    if (!rawEntry) {
      return { valid: false, reason: 'Key deleted' };
    }
    const entry = normalizeKey(rawEntry);
    if (!entry.active) {
      return { valid: false, reason: 'Key disabled or revoked' };
    }
    if (entry.paused) {
      return { valid: false, reason: 'Key temporarily paused by admin' };
    }
    if (entry.scriptId !== 'all' && entry.scriptId !== cleanScriptId) {
      return { valid: false, reason: 'Key scope revoked' };
    }
    if (entry.expiresAt && new Date(entry.expiresAt).getTime() < Date.now()) {
      return { valid: false, reason: 'Key expired' };
    }
    if (!entry.boundHwidHash || entry.boundHwidHash !== cleanHwidHash) {
      return { valid: false, reason: 'HWID reset or mismatch' };
    }

    return { valid: true };
  }

  // =========================================================================
  // DELIVERY & SHIELD LOGS
  // =========================================================================
  async recordRawHit(
    rawId: string,
    slug: string,
    clientType: RawAccessLog['clientType'],
    statusCode: number,
    reason?: string
  ): Promise<{
    log: RawAccessLog;
    scriptId?: string;
    hits?: number;
    blockedHits?: number;
  }> {
    const cleanRawId = String(rawId || '').trim().toLowerCase();
    const cleanSlug = String(slug || '').trim().toLowerCase();

    if (this.scriptsCol && this.logsCol) {
      const script = cleanRawId
        ? (await this.scriptsCol.findOne({ rawId: cleanRawId, slug: cleanSlug })) ||
          (await this.scriptsCol.findOne({ rawId: cleanRawId }))
        : await this.scriptsCol.findOne({ slug: cleanSlug });

      let nextHits = script?.hits;
      let nextBlockedHits = script?.blockedHits ?? 0;

      if (script && statusCode === 200) {
        await this.scriptsCol.updateOne(
          { id: script.id },
          { $inc: { hits: 1 } }
        );
        nextHits = (script.hits || 0) + 1;
      } else if (script && statusCode === 403) {
        await this.scriptsCol.updateOne(
          { id: script.id },
          { $inc: { blockedHits: 1 } }
        );
        nextBlockedHits = (script.blockedHits || 0) + 1;
      }

      const logEntry: RawAccessLog = {
        id: `log_${crypto.randomBytes(5).toString('hex')}`,
        rawId: script?.rawId || cleanRawId,
        slug: script?.slug || cleanSlug,
        scriptTitle: script ? script.title : cleanSlug,
        clientType,
        timestamp: new Date().toISOString(),
        statusCode,
        reason,
      };
      await this.logsCol.insertOne({ ...logEntry });
      return {
        log: logEntry,
        scriptId: script?.id,
        hits: nextHits,
        blockedHits: nextBlockedHits,
      };
    }

    const script = cleanRawId
      ? this.data.scripts.find(
          (s) => s.rawId === cleanRawId && s.slug === cleanSlug
        ) || this.data.scripts.find((s) => s.rawId === cleanRawId)
      : this.data.scripts.find((s) => s.slug === cleanSlug);

    if (script && statusCode === 200) {
      script.hits += 1;
    } else if (script && statusCode === 403) {
      script.blockedHits = (script.blockedHits || 0) + 1;
    }

    const logEntry: RawAccessLog = {
      id: `log_${crypto.randomBytes(5).toString('hex')}`,
      rawId: script?.rawId || cleanRawId,
      slug: script?.slug || cleanSlug,
      scriptTitle: script ? script.title : cleanSlug,
      clientType,
      timestamp: new Date().toISOString(),
      statusCode,
      reason,
    };

    this.data.logs.unshift(logEntry);
    if (this.data.logs.length > MAX_RETAINED_LOGS) {
      this.data.logs = this.data.logs.slice(0, MAX_RETAINED_LOGS);
    }
    this.saveToDisk(this.data);
    return {
      log: logEntry,
      scriptId: script?.id,
      hits: script?.hits,
      blockedHits: script?.blockedHits,
    };
  }

  async getLogs(limit = 500): Promise<{ logs: RawAccessLog[]; totalCount: number }> {
    const safeLimit = Math.min(Math.max(1, Math.floor(limit)), MAX_RETAINED_LOGS);
    if (this.logsCol) {
      const [docs, totalCount] = await Promise.all([
        this.logsCol.find({}).sort({ timestamp: -1 }).limit(safeLimit).toArray(),
        this.logsCol.countDocuments({}),
      ]);
      return {
        logs: docs.map((d) => stripMongoId(d)),
        totalCount,
      };
    }
    return {
      logs: this.data.logs.slice(0, safeLimit),
      totalCount: this.data.logs.length,
    };
  }

  async deleteLogs(options: {
    mode: 'all' | 'blocked' | 'older';
    olderThanDays?: number;
  }): Promise<number> {
    if (options.mode === 'all') {
      if (this.logsCol) {
        const res = await this.logsCol.deleteMany({});
        return res.deletedCount;
      }
      const count = this.data.logs.length;
      this.data.logs = [];
      this.saveToDisk(this.data);
      return count;
    }

    if (options.mode === 'blocked') {
      if (this.logsCol) {
        const res = await this.logsCol.deleteMany({ statusCode: { $gte: 400 } });
        return res.deletedCount;
      }
      const before = this.data.logs.length;
      this.data.logs = this.data.logs.filter((l) => l.statusCode < 400);
      this.saveToDisk(this.data);
      return before - this.data.logs.length;
    }

    const days = Math.min(Math.max(1, Number(options.olderThanDays || 7)), 3650);
    const cutoffIso = new Date(Date.now() - days * 24 * 60 * 60 * 1000).toISOString();
    if (this.logsCol) {
      const res = await this.logsCol.deleteMany({ timestamp: { $lt: cutoffIso } });
      return res.deletedCount;
    }
    const before = this.data.logs.length;
    this.data.logs = this.data.logs.filter((l) => l.timestamp >= cutoffIso);
    this.saveToDisk(this.data);
    return before - this.data.logs.length;
  }

  async deleteLogById(id: string): Promise<boolean> {
    const cleanId = String(id || '').trim();
    if (this.logsCol) {
      const res = await this.logsCol.deleteOne({ id: cleanId });
      return res.deletedCount > 0;
    }
    const idx = this.data.logs.findIndex((l) => l.id === cleanId);
    if (idx === -1) return false;
    this.data.logs.splice(idx, 1);
    this.saveToDisk(this.data);
    return true;
  }

  // =========================================================================
  // LIVE PLAYER SESSIONS & BAN CONTROL CENTER
  // =========================================================================
  async upsertPlayerSession(input: {
    robloxUserId: string;
    username: string;
    displayName: string;
    scriptId: string;
    rawId: string;
    scriptTitle: string;
    gameName: string;
    placeId: string;
    jobId: string;
    executor: string;
    devicePreview: string;
    deviceHash: string;
    keyId?: string | null;
    keyPreview?: string | null;
  }): Promise<PlayerSessionEntry> {
    const now = new Date().toISOString();
    const uid = input.robloxUserId || '0';

    if (this.sessionsCol) {
      const query =
        uid !== '0'
          ? { robloxUserId: uid, scriptId: input.scriptId }
          : { deviceHash: input.deviceHash, scriptId: input.scriptId };
      const existing = await this.sessionsCol.findOne(query);
      if (existing) {
        const updated = await this.sessionsCol.findOneAndUpdate(
          { id: existing.id },
          {
            $set: {
              robloxUserId: uid,
              username: input.username,
              displayName: input.displayName,
              rawId: input.rawId,
              scriptTitle: input.scriptTitle,
              gameName: input.gameName,
              placeId: input.placeId,
              jobId: input.jobId,
              executor: input.executor,
              devicePreview: input.devicePreview,
              deviceHash: input.deviceHash,
              keyId: input.keyId ?? null,
              keyPreview: input.keyPreview ?? null,
              lastSeenAt: now,
              status: 'active',
              forceKick: false,
              kickReason: null,
            },
            $inc: { runsCount: 1 },
          },
          { returnDocument: 'after' }
        );
        if (updated) return stripMongoId(updated);
      }

      const fresh: PlayerSessionEntry = {
        id: `ses_${crypto.randomBytes(6).toString('hex')}`,
        robloxUserId: uid,
        username: input.username,
        displayName: input.displayName,
        scriptId: input.scriptId,
        rawId: input.rawId,
        scriptTitle: input.scriptTitle,
        gameName: input.gameName,
        placeId: input.placeId,
        jobId: input.jobId,
        executor: input.executor,
        devicePreview: input.devicePreview,
        deviceHash: input.deviceHash,
        keyId: input.keyId ?? null,
        keyPreview: input.keyPreview ?? null,
        runsCount: 1,
        firstSeenAt: now,
        lastSeenAt: now,
        status: 'active',
        forceKick: false,
        kickReason: null,
      };
      await this.sessionsCol.insertOne({ ...fresh });
      return fresh;
    }

    const idx = this.data.sessions.findIndex((s) =>
      uid !== '0'
        ? s.robloxUserId === uid && s.scriptId === input.scriptId
        : s.deviceHash === input.deviceHash && s.scriptId === input.scriptId
    );
    if (idx !== -1) {
      const prev = this.data.sessions[idx];
      const next: PlayerSessionEntry = {
        ...prev,
        robloxUserId: uid,
        username: input.username,
        displayName: input.displayName,
        rawId: input.rawId,
        scriptTitle: input.scriptTitle,
        gameName: input.gameName,
        placeId: input.placeId,
        jobId: input.jobId,
        executor: input.executor,
        devicePreview: input.devicePreview,
        deviceHash: input.deviceHash,
        keyId: input.keyId ?? null,
        keyPreview: input.keyPreview ?? null,
        runsCount: (prev.runsCount || 0) + 1,
        lastSeenAt: now,
        status: 'active',
        forceKick: false,
        kickReason: null,
      };
      this.data.sessions[idx] = next;
      this.saveToDisk(this.data);
      return next;
    }

    const fresh: PlayerSessionEntry = {
      id: `ses_${crypto.randomBytes(6).toString('hex')}`,
      robloxUserId: uid,
      username: input.username,
      displayName: input.displayName,
      scriptId: input.scriptId,
      rawId: input.rawId,
      scriptTitle: input.scriptTitle,
      gameName: input.gameName,
      placeId: input.placeId,
      jobId: input.jobId,
      executor: input.executor,
      devicePreview: input.devicePreview,
      deviceHash: input.deviceHash,
      keyId: input.keyId ?? null,
      keyPreview: input.keyPreview ?? null,
      runsCount: 1,
      firstSeenAt: now,
      lastSeenAt: now,
      status: 'active',
      forceKick: false,
      kickReason: null,
    };
    this.data.sessions.unshift(fresh);
    if (this.data.sessions.length > MAX_RETAINED_SESSIONS) {
      this.data.sessions = this.data.sessions.slice(0, MAX_RETAINED_SESSIONS);
    }
    this.saveToDisk(this.data);
    return fresh;
  }

  async getPlayerSessions(limit = 200): Promise<PlayerSessionEntry[]> {
    const safeLimit = Math.min(Math.max(1, Math.floor(limit)), MAX_RETAINED_SESSIONS);
    const now = Date.now();
    const rawList = this.sessionsCol
      ? (
          await this.sessionsCol
            .find({})
            .sort({ lastSeenAt: -1 })
            .limit(safeLimit)
            .toArray()
        ).map((d) => stripMongoId(d))
      : [...this.data.sessions]
          .sort((a, b) => b.lastSeenAt.localeCompare(a.lastSeenAt))
          .slice(0, safeLimit);

    return rawList.map((s) => {
      if (s.status === 'active' && !s.forceKick && !isPlayerSessionOnline(s, now)) {
        return { ...s, status: 'offline' as const };
      }
      return s;
    });
  }

  async getPlayerSessionById(sessionId: string): Promise<PlayerSessionEntry | null> {
    const cleanId = String(sessionId || '').trim();
    if (this.sessionsCol) {
      const doc = await this.sessionsCol.findOne({ id: cleanId });
      return doc ? stripMongoId(doc) : null;
    }
    return this.data.sessions.find((s) => s.id === cleanId) || null;
  }

  async kickPlayerSession(
    sessionId: string,
    reason?: string
  ): Promise<PlayerSessionEntry | null> {
    const cleanId = String(sessionId || '').trim();
    const cleanReason =
      String(reason || '').trim().slice(0, 120) || 'Session stopped by admin.';
    if (this.sessionsCol) {
      const updated = await this.sessionsCol.findOneAndUpdate(
        { id: cleanId },
        { $set: { forceKick: true, kickReason: cleanReason } },
        { returnDocument: 'after' }
      );
      return updated ? stripMongoId(updated) : null;
    }
    const idx = this.data.sessions.findIndex((s) => s.id === cleanId);
    if (idx === -1) return null;
    this.data.sessions[idx] = {
      ...this.data.sessions[idx],
      forceKick: true,
      kickReason: cleanReason,
    };
    this.saveToDisk(this.data);
    return this.data.sessions[idx];
  }

  async kickAllSessionsForScript(
    scriptId: string,
    reason?: string
  ): Promise<PlayerSessionEntry[]> {
    const cleanScriptId = String(scriptId || '').trim();
    const cleanReason =
      String(reason || '').trim().slice(0, 120) ||
      'تم إيقاف السكربت وطرد جميع الجلسات فوراً (طوارئ).';
    const nowMs = Date.now();
    const cutoffIso = new Date(nowMs - 60_000).toISOString();

    if (this.sessionsCol) {
      const activeDocs = await this.sessionsCol
        .find({
          scriptId: cleanScriptId,
          status: 'active',
          lastSeenAt: { $gte: cutoffIso },
        })
        .toArray();
      if (activeDocs.length === 0) return [];
      const ids = activeDocs.map((d) => d.id);
      await this.sessionsCol.updateMany(
        { id: { $in: ids } },
        { $set: { forceKick: true, kickReason: cleanReason } }
      );
      return activeDocs.map((d) => ({
        ...stripMongoId(d),
        forceKick: true,
        kickReason: cleanReason,
      }));
    }

    const affected: PlayerSessionEntry[] = [];
    for (const s of this.data.sessions) {
      if (
        s.scriptId === cleanScriptId &&
        s.status === 'active' &&
        s.lastSeenAt >= cutoffIso
      ) {
        s.forceKick = true;
        s.kickReason = cleanReason;
        affected.push({ ...s });
      }
    }
    if (affected.length > 0) {
      this.saveToDisk(this.data);
    }
    return affected;
  }

  async deletePlayerSession(sessionId: string): Promise<boolean> {
    const cleanId = String(sessionId || '').trim();
    if (this.sessionsCol) {
      const res = await this.sessionsCol.deleteOne({ id: cleanId });
      return res.deletedCount > 0;
    }
    const idx = this.data.sessions.findIndex((s) => s.id === cleanId);
    if (idx === -1) return false;
    this.data.sessions.splice(idx, 1);
    this.saveToDisk(this.data);
    return true;
  }

  async getAllBans(): Promise<BannedPlayerEntry[]> {
    if (this.bansCol) {
      const docs = await this.bansCol.find({}).sort({ createdAt: -1 }).toArray();
      return docs.map((d) => stripMongoId(d));
    }
    return [...this.data.bans].sort((a, b) => b.createdAt.localeCompare(a.createdAt));
  }

  async isPlayerBanned(
    robloxUserId: string,
    deviceHash: string,
    scriptId: string
  ): Promise<{ banned: boolean; reason?: string; banId?: string }> {
    const uid = String(robloxUserId || '').trim();
    const cleanHash = String(deviceHash || '').trim();
    const scopeFilter = { $in: ['all', scriptId] };

    if (this.bansCol) {
      const orClauses: Record<string, unknown>[] = [];
      if (uid && uid !== '0') orClauses.push({ robloxUserId: uid });
      if (cleanHash) orClauses.push({ deviceHash: cleanHash });
      if (orClauses.length === 0) return { banned: false };

      const match = await this.bansCol.findOne({
        scriptId: scopeFilter,
        $or: orClauses,
      });
      if (match) {
        return { banned: true, reason: match.reason, banId: match.id };
      }
      return { banned: false };
    }

    const match = this.data.bans.find(
      (b) =>
        (b.scriptId === 'all' || b.scriptId === scriptId) &&
        ((uid && uid !== '0' && b.robloxUserId === uid) ||
          (cleanHash && b.deviceHash === cleanHash))
    );
    if (match) {
      return { banned: true, reason: match.reason, banId: match.id };
    }
    return { banned: false };
  }

  async banPlayer(input: {
    robloxUserId: string;
    username: string;
    displayName: string;
    deviceHash?: string | null;
    devicePreview?: string | null;
    scriptId: string;
    reason: string;
    bannedByDiscordId: string;
  }): Promise<BannedPlayerEntry> {
    const uid = String(input.robloxUserId || '').trim();
    const cleanReason =
      String(input.reason || '').trim().slice(0, 140) ||
      'Banned from Haven Team scripts.';
    const cleanScope = input.scriptId || 'all';

    // Avoid duplicate active ban for the same user & scope
    const existingBans = await this.getAllBans();
    const duplicate = existingBans.find(
      (b) =>
        b.scriptId === cleanScope &&
        ((uid && uid !== '0' && b.robloxUserId === uid) ||
          (input.deviceHash && b.deviceHash === input.deviceHash))
    );
    if (duplicate) {
      return duplicate;
    }

    const entry: BannedPlayerEntry = {
      id: `ban_${crypto.randomBytes(6).toString('hex')}`,
      robloxUserId: uid,
      username: input.username || (uid ? `User_${uid}` : 'Unknown'),
      displayName: input.displayName || input.username || (uid ? `User_${uid}` : 'Unknown'),
      deviceHash: input.deviceHash || null,
      devicePreview: input.devicePreview || null,
      scriptId: cleanScope,
      reason: cleanReason,
      bannedByDiscordId: input.bannedByDiscordId,
      createdAt: new Date().toISOString(),
    };

    if (this.bansCol) {
      await this.bansCol.insertOne({ ...entry });
    } else {
      this.data.bans.unshift(entry);
    }

    // Immediately flag any matching sessions for live kick
    if (this.sessionsCol) {
      const orClauses: Record<string, unknown>[] = [];
      if (uid && uid !== '0') orClauses.push({ robloxUserId: uid });
      if (input.deviceHash) orClauses.push({ deviceHash: input.deviceHash });
      if (orClauses.length > 0) {
        const scopeQuery = cleanScope === 'all' ? {} : { scriptId: cleanScope };
        await this.sessionsCol.updateMany(
          { ...scopeQuery, $or: orClauses },
          { $set: { status: 'banned', forceKick: true, kickReason: cleanReason } }
        );
      }
    } else {
      for (const s of this.data.sessions) {
        const scopeMatch = cleanScope === 'all' || s.scriptId === cleanScope;
        const identityMatch =
          (uid && uid !== '0' && s.robloxUserId === uid) ||
          (input.deviceHash && s.deviceHash === input.deviceHash);
        if (scopeMatch && identityMatch) {
          s.status = 'banned';
          s.forceKick = true;
          s.kickReason = cleanReason;
        }
      }
      this.saveToDisk(this.data);
    }

    return entry;
  }

  async unbanPlayer(banId: string): Promise<boolean> {
    const cleanId = String(banId || '').trim();
    let target: BannedPlayerEntry | null = null;

    if (this.bansCol) {
      const existing = await this.bansCol.findOne({ id: cleanId });
      if (!existing) return false;
      target = stripMongoId(existing);
      await this.bansCol.deleteOne({ id: cleanId });
    } else {
      const idx = this.data.bans.findIndex((b) => b.id === cleanId);
      if (idx === -1) return false;
      target = this.data.bans[idx];
      this.data.bans.splice(idx, 1);
    }

    if (target) {
      if (this.sessionsCol) {
        const orClauses: Record<string, unknown>[] = [];
        if (target.robloxUserId && target.robloxUserId !== '0') {
          orClauses.push({ robloxUserId: target.robloxUserId });
        }
        if (target.deviceHash) orClauses.push({ deviceHash: target.deviceHash });
        if (orClauses.length > 0) {
          await this.sessionsCol.updateMany(
            { status: 'banned', $or: orClauses },
            { $set: { status: 'offline', forceKick: false, kickReason: null } }
          );
        }
      } else {
        for (const s of this.data.sessions) {
          const match =
            (target.robloxUserId &&
              target.robloxUserId !== '0' &&
              s.robloxUserId === target.robloxUserId) ||
            (target.deviceHash && s.deviceHash === target.deviceHash);
          if (match && s.status === 'banned') {
            s.status = 'offline';
            s.forceKick = false;
            s.kickReason = null;
          }
        }
        this.saveToDisk(this.data);
      }
    }

    return true;
  }

  // =========================================================================
  // SUSPICIOUS EXTRACTION / TAMPER MONITORING
  // =========================================================================

  async recordSuspiciousActivity(input: {
    robloxUserId: string;
    username: string;
    displayName: string;
    scriptId: string;
    rawId: string;
    scriptTitle: string;
    gameName: string;
    placeId: string;
    jobId: string;
    executor: string;
    devicePreview?: string;
    deviceHash?: string | null;
    reason: string;
    sessionId?: string | null;
  }): Promise<{ entry: SuspiciousPlayerEntry; updatedSession: PlayerSessionEntry | null }> {
    const nowIso = new Date().toISOString();
    const uid = String(input.robloxUserId || '0').trim() || '0';
    const cleanUsername = String(input.username || '').trim().slice(0, 48) || (uid !== '0' ? `User_${uid}` : 'Unknown');
    const cleanDisplay = String(input.displayName || '').trim().slice(0, 48) || cleanUsername;
    const cleanReason = String(input.reason || '').trim().slice(0, 140) || 'Extraction attempt detected';
    const cleanDevicePreview = String(input.devicePreview || '').trim().slice(0, 32) || 'Unknown';

    let entry: SuspiciousPlayerEntry;

    if (this.suspiciousCol) {
      const matchFilter: Record<string, unknown> =
        uid !== '0'
          ? { robloxUserId: uid, scriptId: input.scriptId }
          : input.deviceHash
          ? { deviceHash: input.deviceHash, scriptId: input.scriptId }
          : { id: '__never__' };

      const existing = await this.suspiciousCol.findOne(matchFilter);
      if (existing) {
        const nextCount = (existing.attemptsCount || 1) + 1;
        entry = {
          ...stripMongoId(existing),
          username: cleanUsername || existing.username,
          displayName: cleanDisplay || existing.displayName,
          scriptTitle: input.scriptTitle || existing.scriptTitle,
          gameName: input.gameName || existing.gameName,
          placeId: input.placeId && input.placeId !== '0' ? input.placeId : existing.placeId,
          jobId: input.jobId || existing.jobId,
          executor: input.executor || existing.executor,
          devicePreview: cleanDevicePreview !== 'Unknown' ? cleanDevicePreview : existing.devicePreview,
          deviceHash: input.deviceHash || existing.deviceHash || null,
          reason: cleanReason,
          attemptsCount: nextCount,
          lastDetectedAt: nowIso,
        };
        await this.suspiciousCol.updateOne({ id: existing.id }, { $set: entry });
      } else {
        entry = {
          id: `sus_${crypto.randomBytes(6).toString('hex')}`,
          robloxUserId: uid,
          username: cleanUsername,
          displayName: cleanDisplay,
          scriptId: input.scriptId,
          rawId: input.rawId,
          scriptTitle: input.scriptTitle,
          gameName: input.gameName,
          placeId: input.placeId || '0',
          jobId: input.jobId || '',
          executor: input.executor || 'Roblox Executor',
          devicePreview: cleanDevicePreview,
          deviceHash: input.deviceHash || null,
          reason: cleanReason,
          attemptsCount: 1,
          firstDetectedAt: nowIso,
          lastDetectedAt: nowIso,
        };
        await this.suspiciousCol.insertOne({ ...entry });

        const count = await this.suspiciousCol.countDocuments();
        if (count > MAX_RETAINED_SUSPICIOUS) {
          const oldest = await this.suspiciousCol
            .find({}, { projection: { _id: 1 } })
            .sort({ lastDetectedAt: -1 })
            .skip(MAX_RETAINED_SUSPICIOUS)
            .toArray();
          if (oldest.length > 0) {
            await this.suspiciousCol.deleteMany({
              _id: { $in: oldest.map((d) => d._id) },
            });
          }
        }
      }
    } else {
      const existing = this.data.suspicious.find(
        (s) =>
          s.scriptId === input.scriptId &&
          ((uid !== '0' && s.robloxUserId === uid) ||
            (Boolean(input.deviceHash) && s.deviceHash === input.deviceHash))
      );
      if (existing) {
        existing.username = cleanUsername || existing.username;
        existing.displayName = cleanDisplay || existing.displayName;
        existing.scriptTitle = input.scriptTitle || existing.scriptTitle;
        existing.gameName = input.gameName || existing.gameName;
        if (input.placeId && input.placeId !== '0') existing.placeId = input.placeId;
        if (input.jobId) existing.jobId = input.jobId;
        existing.executor = input.executor || existing.executor;
        if (cleanDevicePreview !== 'Unknown') existing.devicePreview = cleanDevicePreview;
        if (input.deviceHash) existing.deviceHash = input.deviceHash;
        existing.reason = cleanReason;
        existing.attemptsCount = (existing.attemptsCount || 1) + 1;
        existing.lastDetectedAt = nowIso;
        entry = { ...existing };
      } else {
        entry = {
          id: `sus_${crypto.randomBytes(6).toString('hex')}`,
          robloxUserId: uid,
          username: cleanUsername,
          displayName: cleanDisplay,
          scriptId: input.scriptId,
          rawId: input.rawId,
          scriptTitle: input.scriptTitle,
          gameName: input.gameName,
          placeId: input.placeId || '0',
          jobId: input.jobId || '',
          executor: input.executor || 'Roblox Executor',
          devicePreview: cleanDevicePreview,
          deviceHash: input.deviceHash || null,
          reason: cleanReason,
          attemptsCount: 1,
          firstDetectedAt: nowIso,
          lastDetectedAt: nowIso,
        };
        this.data.suspicious.unshift(entry);
        if (this.data.suspicious.length > MAX_RETAINED_SUSPICIOUS) {
          this.data.suspicious = this.data.suspicious.slice(0, MAX_RETAINED_SUSPICIOUS);
        }
      }
      this.saveToDisk(this.data);
    }

    // Mark any matching live player session as suspicious + forceKick
    let updatedSession: PlayerSessionEntry | null = null;
    if (input.sessionId) {
      const existingSession = await this.getPlayerSessionById(input.sessionId);
      if (existingSession) {
        const patch: Partial<PlayerSessionEntry> = {
          status: 'suspicious',
          forceKick: false,
          kickReason: 'تم طردك بسبب محاولة استخراج السكربت',
          lastSeenAt: nowIso,
        };
        updatedSession = { ...existingSession, ...patch };
        if (this.sessionsCol) {
          await this.sessionsCol.updateOne({ id: existingSession.id }, { $set: patch });
        } else {
          const local = this.data.sessions.find((s) => s.id === existingSession.id);
          if (local) {
            Object.assign(local, patch);
            updatedSession = { ...local };
            this.saveToDisk(this.data);
          }
        }
      }
    }

    return { entry, updatedSession };
  }

  async getSuspiciousPlayers(limit = 200): Promise<SuspiciousPlayerEntry[]> {
    const safeLimit = Math.max(1, Math.min(MAX_RETAINED_SUSPICIOUS, Math.floor(limit)));
    if (this.suspiciousCol) {
      const docs = await this.suspiciousCol
        .find({})
        .sort({ lastDetectedAt: -1 })
        .limit(safeLimit)
        .toArray();
      return docs.map((d) => stripMongoId(d));
    }
    return [...this.data.suspicious]
      .sort((a, b) => b.lastDetectedAt.localeCompare(a.lastDetectedAt))
      .slice(0, safeLimit);
  }

  async deleteSuspiciousPlayer(id: string): Promise<boolean> {
    const cleanId = String(id || '').trim();
    if (this.suspiciousCol) {
      const res = await this.suspiciousCol.deleteOne({ id: cleanId });
      return res.deletedCount > 0;
    }
    const idx = this.data.suspicious.findIndex((s) => s.id === cleanId);
    if (idx === -1) return false;
    this.data.suspicious.splice(idx, 1);
    this.saveToDisk(this.data);
    return true;
  }

  async clearSuspiciousPlayers(): Promise<number> {
    if (this.suspiciousCol) {
      const res = await this.suspiciousCol.deleteMany({});
      return res.deletedCount || 0;
    }
    const count = this.data.suspicious.length;
    this.data.suspicious = [];
    this.saveToDisk(this.data);
    return count;
  }

  /**
   * Live heartbeat processor for BOTH keyless and keyed scripts:
   * - Updates player online presence & current PlaceId/JobId
   * - Immediately delivers admin Kick / Stop Session commands
   * - Immediately enforces player/device Bans
   * - Immediately enforces Script disable or Key revocation
   */
  async processSessionHeartbeat(input: {
    sessionId: string;
    scriptId: string;
    keyId: string | null;
    hwidHash: string;
    robloxUserId: string;
    placeId?: string;
    jobId?: string;
    rejoin?: boolean;
    username?: string;
    displayName?: string;
    liveRobloxUserId?: string;
    executor?: string;
  }): Promise<{
    action: 'ok' | 'kick' | 'revoke';
    reason?: string;
    session?: PlayerSessionEntry | null;
  }> {
    const rawScript = this.scriptsCol
      ? await this.scriptsCol.findOne({ id: input.scriptId })
      : this.data.scripts.find((s) => s.id === input.scriptId);
    if (!rawScript || rawScript.visibility === 'disabled') {
      return { action: 'revoke', reason: 'Script disabled' };
    }

    const effectiveUid =
      input.liveRobloxUserId && /^\d{1,20}$/.test(input.liveRobloxUserId) && input.liveRobloxUserId !== '0'
        ? input.liveRobloxUserId
        : input.robloxUserId;

    const banCheck = await this.isPlayerBanned(
      effectiveUid,
      input.hwidHash,
      input.scriptId
    );
    if (banCheck.banned) {
      return {
        action: 'kick',
        reason: banCheck.reason || 'Banned from Haven Team scripts.',
      };
    }

    const session = await this.getPlayerSessionById(input.sessionId);
    if (session?.forceKick) {
      const reason = session.kickReason || 'Session stopped by admin.';
      const nowIso = new Date().toISOString();
      let updatedSession: PlayerSessionEntry = {
        ...session,
        forceKick: false,
        status: 'kicked',
        lastSeenAt: nowIso,
      };
      if (this.sessionsCol) {
        await this.sessionsCol.updateOne(
          { id: session.id },
          {
            $set: {
              forceKick: false,
              status: 'kicked',
              lastSeenAt: nowIso,
            },
          }
        );
      } else {
        const local = this.data.sessions.find((s) => s.id === session.id);
        if (local) {
          local.forceKick = false;
          local.status = 'kicked';
          local.lastSeenAt = nowIso;
          updatedSession = { ...local };
          this.saveToDisk(this.data);
        }
      }
      return { action: 'kick', reason, session: updatedSession };
    }

    if (input.keyId) {
      const keyValid = await this.checkKeyStillValid(
        input.keyId,
        input.scriptId,
        input.hwidHash
      );
      if (!keyValid.valid) {
        const nowIso = new Date().toISOString();
        let updatedSession: PlayerSessionEntry | null = session
          ? { ...session, status: 'kicked', lastSeenAt: nowIso }
          : null;
        if (session) {
          if (this.sessionsCol) {
            await this.sessionsCol.updateOne(
              { id: session.id },
              { $set: { status: 'kicked', lastSeenAt: nowIso } }
            );
          } else {
            const local = this.data.sessions.find((s) => s.id === session.id);
            if (local) {
              local.status = 'kicked';
              local.lastSeenAt = nowIso;
              updatedSession = { ...local };
              this.saveToDisk(this.data);
            }
          }
        }
        return {
          action: 'revoke',
          reason: keyValid.reason || 'Key disabled',
          session: updatedSession,
        };
      }
    }

    // Update live online presence + current map/server (and recover session on auto-rejoin!)
    const nowIso = new Date().toISOString();
    const patch: Partial<PlayerSessionEntry> = {
      lastSeenAt: nowIso,
      status: 'active',
    };
    if (input.placeId && /^\d{1,20}$/.test(input.placeId) && input.placeId !== '0') {
      patch.placeId = input.placeId;
    }
    if (input.jobId && input.jobId.length <= 64) {
      patch.jobId = input.jobId;
    }
    if (effectiveUid && effectiveUid !== '0' && (!session || session.robloxUserId === '0')) {
      patch.robloxUserId = effectiveUid;
    }
    if (input.username && (!session || session.username === 'Unknown' || input.rejoin)) {
      patch.username = input.username;
    }
    if (input.displayName && (!session || session.displayName === 'Unknown' || input.rejoin)) {
      patch.displayName = input.displayName;
    }
    if (input.executor && input.rejoin) {
      patch.executor = input.executor;
    }

    let updatedSession: PlayerSessionEntry | null = null;
    if (session) {
      const nextRunsCount = input.rejoin ? (session.runsCount || 0) + 1 : session.runsCount;
      patch.runsCount = nextRunsCount;
      updatedSession = { ...session, ...patch };
      if (this.sessionsCol) {
        await this.sessionsCol.updateOne({ id: session.id }, { $set: patch });
      } else {
        const local = this.data.sessions.find((s) => s.id === session.id);
        if (local) {
          Object.assign(local, patch);
          updatedSession = { ...local };
          this.saveToDisk(this.data);
        }
      }
    } else if (input.rejoin) {
      // Session record was cleared earlier, recreate immediately so rejoin auto-exec is ALWAYS visible!
      const recreated: PlayerSessionEntry = {
        id: input.sessionId,
        robloxUserId: effectiveUid || '0',
        username: input.username || (effectiveUid !== '0' ? `User_${effectiveUid}` : 'Unknown'),
        displayName: input.displayName || input.username || (effectiveUid !== '0' ? `User_${effectiveUid}` : 'Unknown'),
        scriptId: rawScript.id,
        rawId: rawScript.rawId,
        scriptTitle: rawScript.title,
        gameName: rawScript.gameName,
        placeId: input.placeId || '0',
        jobId: input.jobId || '',
        executor: input.executor || 'Roblox Executor',
        devicePreview: `HWD-${input.hwidHash.slice(0, 8).toUpperCase()}`,
        deviceHash: input.hwidHash,
        keyId: input.keyId,
        keyPreview: null,
        runsCount: 1,
        firstSeenAt: nowIso,
        lastSeenAt: nowIso,
        status: 'active',
        forceKick: false,
        kickReason: null,
      };
      if (this.sessionsCol) {
        await this.sessionsCol.insertOne({ ...recreated });
      } else {
        this.data.sessions.unshift(recreated);
        if (this.data.sessions.length > MAX_RETAINED_SESSIONS) {
          this.data.sessions = this.data.sessions.slice(0, MAX_RETAINED_SESSIONS);
        }
        this.saveToDisk(this.data);
      }
      updatedSession = recreated;
    }

    return { action: 'ok', session: updatedSession };
  }

  async getAnnouncement(): Promise<PlatformAnnouncement> {
    if (this.settingsCol) {
      const doc = await this.settingsCol.findOne({ key: 'announcement' });
      if (doc?.value) {
        return normalizeAnnouncement(doc.value);
      }
      return { ...DEFAULT_ANNOUNCEMENT };
    }
    return normalizeAnnouncement(this.data.announcement);
  }

  async saveAnnouncement(
    input: Omit<PlatformAnnouncement, 'id' | 'updatedAt'>
  ): Promise<PlatformAnnouncement> {
    const current = await this.getAnnouncement();
    const contentChanged =
      current.tone !== input.tone ||
      current.messageAr !== input.messageAr ||
      current.messageEn !== input.messageEn ||
      (current.linkLabelAr || '') !== (input.linkLabelAr || '') ||
      (current.linkLabelEn || '') !== (input.linkLabelEn || '') ||
      (current.linkUrl || '') !== (input.linkUrl || '') ||
      (!current.enabled && input.enabled);

    const next: PlatformAnnouncement = normalizeAnnouncement({
      ...input,
      id: contentChanged
        ? `ann_${crypto.randomBytes(5).toString('hex')}`
        : current.id,
      updatedAt: new Date().toISOString(),
    });

    if (this.settingsCol) {
      await this.settingsCol.updateOne(
        { key: 'announcement' },
        { $set: { key: 'announcement', value: next } },
        { upsert: true }
      );
      return next;
    }

    this.data.announcement = next;
    this.saveToDisk(this.data);
    return next;
  }
}

export const havenStore = new HavenStore();
