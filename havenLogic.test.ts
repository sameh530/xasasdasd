import test from 'node:test';
import assert from 'node:assert/strict';
import {
  buildLoadstring,
  buildRawPath,
  buildRawUrl,
  buildRobloxJoinProtocolUrl,
  buildRobloxProfileUrl,
  buildRobloxTeleportLua,
  computeExtendedKeyExpiry,
  computePausedKeyPatch,
  computeScriptStats,
  DEFAULT_ANNOUNCEMENT,
  detectClientType,
  extractUniqueGames,
  filterScripts,
  isAdminDiscordId,
  isPlayerSessionOnline,
  isSafeAnnouncementUrl,
  isSafeHttpImageUrl,
  maskAccessKeyPreview,
  normalizeAnnouncement,
  normalizeDiscordIdInput,
  parseEnvAdminIds,
  parsePlaceIds,
  sanitizeExecutorName,
  sanitizePlayerDisplay,
  sanitizeSlug,
  shouldShowAnnouncement,
  sortScripts,
  validateCustomAccessKey,
  validateDiscordId,
  validateRawId,
  validateRobloxUserId,
  validateSlug,
  type ScriptItem,
} from './havenLogic.ts';

test('validateSlug accepts valid slugs and rejects traversal or invalid characters', () => {
  assert.equal(validateSlug('blox-fruits-v2').valid, true);
  assert.equal(validateSlug('../etc/passwd').valid, false);
  assert.equal(validateSlug('Bad_Slug').valid, false);
  assert.equal(validateSlug('ab').valid, false);
  assert.equal(validateSlug('admin').valid, false);
  assert.equal(validateSlug('double--dash').valid, false);
});

test('validateRawId accepts 8-16 hex IDs and rejects invalid values', () => {
  assert.equal(validateRawId('a9f4c21e'), true);
  assert.equal(validateRawId('1234567890abcdef'), true);
  assert.equal(validateRawId('short'), false);
  assert.equal(validateRawId('../hacked'), false);
});

test('sanitizeSlug normalizes input and strips .lua extension', () => {
  assert.equal(sanitizeSlug('  Blox Fruits V2.lua '), 'blox-fruits-v2');
  assert.equal(sanitizeSlug('---My_Script!!!---'), 'my-script');
});

test('validateDiscordId accepts 17-20 digit Snowflakes and rejects invalid IDs', () => {
  assert.equal(validateDiscordId('104829384719283712').valid, true);
  assert.equal(validateDiscordId('98765432109876543210').valid, true);
  assert.equal(validateDiscordId('12345').valid, false);
  assert.equal(validateDiscordId('10482938471928371a').valid, false);
  assert.equal(validateDiscordId('').valid, false);
});

test('normalizeDiscordIdInput strips BiDi marks, spaces, mentions, and converts Arabic-Indic digits', () => {
  assert.equal(normalizeDiscordIdInput('  104829384719283712  '), '104829384719283712');
  assert.equal(normalizeDiscordIdInput('<@!104829384719283712>'), '104829384719283712');
  assert.equal(normalizeDiscordIdInput('<@104829384719283712>'), '104829384719283712');
  assert.equal(normalizeDiscordIdInput('\u200F104829384719283712\u200E'), '104829384719283712');
  assert.equal(normalizeDiscordIdInput('١٠٤٨٢٩٣٨٤٧١٩٢٨٣٧١٢'), '104829384719283712');
  assert.equal(validateDiscordId('<@!١٠٤٨٢٩٣٨٤٧١٩٢٨٣٧١٢>').valid, true);
  assert.equal(validateDiscordId('<@!١٠٤٨٢٩٣٨٤٧١٩٢٨٣٧١٢>').normalized, '104829384719283712');
});

test('buildRawUrl and buildLoadstring produce unique per-script protected loader links', () => {
  const origin = 'https://haven.example.run.app///';
  assert.equal(buildRawPath('blox-fruits', 'a9f4c21e'), '/loader/a9f4c21e/blox-fruits.lua');
  assert.equal(
    buildRawUrl(origin, 'blox-fruits', 'a9f4c21e'),
    'https://haven.example.run.app/loader/a9f4c21e/blox-fruits.lua'
  );
  assert.equal(
    buildLoadstring(origin, 'blox-fruits.lua', 'a9f4c21e'),
    'loadstring(game:HttpGet("https://haven.example.run.app/loader/a9f4c21e/blox-fruits.lua", true))()'
  );
  assert.equal(
    buildLoadstring(origin, 'blox-fruits.lua', 'a9f4c21e', 'keyed', 'HV-1111-2222-3333'),
    'script_key="HV-1111-2222-3333"\nloadstring(game:HttpGet("https://haven.example.run.app/loader/a9f4c21e/blox-fruits.lua", true))()'
  );
  const urlA = buildRawUrl(origin, 'script-one', '1111aaaa');
  const urlB = buildRawUrl(origin, 'script-two', '2222bbbb');
  assert.notEqual(urlA, urlB);
});

test('parseEnvAdminIds and isAdminDiscordId enforce Snowflake allowlist', () => {
  const envIds = parseEnvAdminIds('104829384719283712, invalid-id, 294810293847561029');
  assert.deepEqual(envIds, ['104829384719283712', '294810293847561029']);

  const stored = [{ discordId: '384719283746519283' }];
  assert.equal(isAdminDiscordId('104829384719283712', envIds, stored), true);
  assert.equal(isAdminDiscordId('384719283746519283', envIds, stored), true);
  assert.equal(isAdminDiscordId('999999999999999999', envIds, stored), false);
  assert.equal(isAdminDiscordId('not-a-snowflake', envIds, stored), false);
});

test('computeScriptStats returns all zeros when store starts empty', () => {
  const emptyStats = computeScriptStats([]);
  assert.deepEqual(emptyStats, {
    totalScripts: 0,
    activeScripts: 0,
    publicScripts: 0,
    totalHits: 0,
  });
});

test('filterScripts and sortScripts work accurately across modes', () => {
  const sample: ScriptItem[] = [
    {
      id: '1',
      rawId: 'a1b2c3d4',
      slug: 'speed-engine',
      title: 'محرك السرعة',
      titleEn: 'Speed Engine',
      gameName: 'Universal',
      category: 'universal',
      version: '1.0',
      status: 'active',
      visibility: 'public',
      protectionMode: 'shield',
      description: 'أدوات عامة',
      descriptionEn: 'General movement tools',
      coverKey: 'universal',
      code: '',
      hits: 15,
      createdByDiscordId: '104829384719283712',
      createdAt: '2026-11-01T00:00:00Z',
      updatedAt: '2026-11-20T00:00:00Z',
    },
    {
      id: '2',
      rawId: 'e5f60718',
      slug: 'blox-fruits-sea',
      title: 'أتمتة بلوكس فروت',
      titleEn: 'Blox Fruits Auto Farm',
      gameName: 'Blox Fruits',
      category: 'farming',
      version: '2.1',
      status: 'updating',
      visibility: 'public',
      protectionMode: 'keyed',
      description: 'تلفيل تلقائي وبحث عن الفواكه',
      descriptionEn: 'Auto leveling and fruit finder',
      coverKey: 'archipelago',
      code: '',
      hits: 85,
      createdByDiscordId: '104829384719283712',
      createdAt: '2026-11-02T00:00:00Z',
      updatedAt: '2026-11-20T00:00:00Z',
    },
  ];

  assert.equal(filterScripts(sample, { query: 'blox fruits', category: 'all', status: 'all' }).length, 1);
  assert.equal(filterScripts(sample, { query: '', gameName: 'Blox Fruits', status: 'all' }).length, 1);
  assert.equal(filterScripts(sample, { query: '', gameName: 'blox fruits', status: 'all' }).length, 1);
  assert.equal(filterScripts(sample, { query: 'a1b2c3d4', category: 'all', status: 'all' }).length, 1);
  assert.equal(filterScripts(sample, { query: '', category: 'universal', status: 'all' }).length, 1);
  assert.equal(filterScripts(sample, { query: '', category: 'all', status: 'updating' }).length, 1);
  assert.equal(computeScriptStats(sample).totalHits, 100);

  const games = extractUniqueGames(sample);
  assert.equal(games.length, 2);
  assert.ok(games.some((g) => g.gameName === 'Blox Fruits' && g.count === 1));

  assert.equal(sortScripts(sample, 'popular')[0].id, '2');
  assert.equal(sortScripts(sample, 'newest')[0].id, '2');
  assert.equal(sortScripts(sample, 'active')[0].id, '1');
});

test('isSafeHttpImageUrl allows empty or public https URLs and rejects javascript, http, private IPs, and credentials', () => {
  assert.equal(isSafeHttpImageUrl(''), true);
  assert.equal(isSafeHttpImageUrl('https://cdn.example.com/cover.png'), true);
  assert.equal(isSafeHttpImageUrl('http://insecure.example.com/a.png'), false);
  assert.equal(isSafeHttpImageUrl('javascript:alert(1)'), false);
  assert.equal(isSafeHttpImageUrl('https://127.0.0.1/internal.png'), false);
  assert.equal(isSafeHttpImageUrl('https://localhost/internal.png'), false);
  assert.equal(isSafeHttpImageUrl('https://169.254.169.254/latest/meta-data/'), false);
  assert.equal(isSafeHttpImageUrl('https://10.0.0.5/a.png'), false);
  assert.equal(isSafeHttpImageUrl('https://192.168.1.1/a.png'), false);
  assert.equal(isSafeHttpImageUrl('https://user:pass@cdn.example.com/a.png'), false);
});

test('detectClientType classifies Roblox executors vs browsers', () => {
  assert.equal(detectClientType('Roblox/WinInet'), 'Roblox Executor');
  assert.equal(detectClientType('Mozilla/5.0 Chrome/120.0'), 'Browser');
  assert.equal(detectClientType('curl/8.4.0'), 'CLI / Script');
});

test('parsePlaceIds extracts unique valid Roblox Place IDs and ignores invalid tokens', () => {
  assert.deepEqual(parsePlaceIds('2753915549, 4442272183, 2753915549, abc, 12, 7449423635'), [
    '2753915549',
    '4442272183',
    '7449423635',
  ]);
  assert.deepEqual(parsePlaceIds(''), []);
  assert.deepEqual(parsePlaceIds(undefined), []);
});

test('isSafeAnnouncementUrl allows anchors and public https URLs while rejecting unsafe schemes', () => {
  assert.equal(isSafeAnnouncementUrl(''), true);
  assert.equal(isSafeAnnouncementUrl('#catalog'), true);
  assert.equal(isSafeAnnouncementUrl('https://status.example.com/updates'), true);
  assert.equal(isSafeAnnouncementUrl('javascript:alert(1)'), false);
  assert.equal(isSafeAnnouncementUrl('http://insecure.example.com'), false);
  assert.equal(isSafeAnnouncementUrl('https://127.0.0.1/admin'), false);
  assert.equal(isSafeAnnouncementUrl('#bad space'), false);
});

test('shouldShowAnnouncement respects enabled state, dismissed revision id, and non-empty message', () => {
  assert.equal(shouldShowAnnouncement(DEFAULT_ANNOUNCEMENT, null, 'ar'), true);
  assert.equal(shouldShowAnnouncement(DEFAULT_ANNOUNCEMENT, DEFAULT_ANNOUNCEMENT.id, 'ar'), false);
  assert.equal(shouldShowAnnouncement(DEFAULT_ANNOUNCEMENT, 'ann_older_id', 'en'), true);
  assert.equal(
    shouldShowAnnouncement({ ...DEFAULT_ANNOUNCEMENT, enabled: false }, null, 'ar'),
    false
  );
  assert.equal(
    shouldShowAnnouncement(
      { ...DEFAULT_ANNOUNCEMENT, messageAr: '   ', messageEn: '' },
      null,
      'ar'
    ),
    false
  );
});

test('normalizeAnnouncement sanitizes unsafe URLs and invalid tones', () => {
  const cleaned = normalizeAnnouncement({
    id: 'ann_custom',
    enabled: true,
    tone: 'invalid' as unknown as 'update',
    messageAr: 'صيانة مجدولة لمدة 15 دقيقة',
    messageEn: 'Scheduled 15-minute maintenance',
    linkUrl: 'javascript:alert(1)',
  });
  assert.equal(cleaned.tone, 'update');
  assert.equal(cleaned.linkUrl, undefined);
  assert.equal(cleaned.id, 'ann_custom');
});

test('validateRobloxUserId, sanitizePlayerDisplay, and isPlayerSessionOnline enforce live player logic', () => {
  assert.equal(validateRobloxUserId('123456789'), true);
  assert.equal(validateRobloxUserId('1'), true);
  assert.equal(validateRobloxUserId('abc123'), false);
  assert.equal(validateRobloxUserId(''), false);

  assert.equal(sanitizePlayerDisplay('  Player\x00Name\nOne  ', 16), 'PlayerNameOne');
  assert.equal(sanitizePlayerDisplay(null), '');

  const now = 10_000_000;
  assert.equal(
    isPlayerSessionOnline(
      { status: 'active', lastSeenAt: new Date(now - 10_000).toISOString(), forceKick: false },
      now
    ),
    true
  );
  assert.equal(
    isPlayerSessionOnline(
      { status: 'active', lastSeenAt: new Date(now - 45_000).toISOString(), forceKick: false },
      now
    ),
    false
  );
  assert.equal(
    isPlayerSessionOnline(
      { status: 'active', lastSeenAt: new Date(now - 5_000).toISOString(), forceKick: true },
      now
    ),
    false
  );
  assert.equal(
    isPlayerSessionOnline(
      { status: 'banned', lastSeenAt: new Date(now - 5_000).toISOString(), forceKick: false },
      now
    ),
    false
  );
});

test('validateCustomAccessKey and maskAccessKeyPreview enforce safe custom keys', () => {
  assert.deepEqual(validateCustomAccessKey(''), { valid: true, normalized: '' });
  assert.deepEqual(validateCustomAccessKey('  haven-vip_2026.1 '), {
    valid: true,
    normalized: 'HAVEN-VIP_2026.1',
  });
  assert.deepEqual(validateCustomAccessKey('vip'), { valid: true, normalized: 'VIP' });
  assert.equal(validateCustomAccessKey('ab').valid, false);
  assert.equal(validateCustomAccessKey('-starts-dash').valid, false);
  assert.equal(validateCustomAccessKey('BAD SPACE').valid, false);
  assert.equal(validateCustomAccessKey('INJECT"QUOTE').valid, false);
  assert.equal(validateCustomAccessKey('$ne').valid, false);
  assert.equal(validateCustomAccessKey('A'.repeat(65)).valid, false);

  assert.equal(maskAccessKeyPreview('HAVEN-VIP-2026'), 'HAVEN••••026');
  assert.equal(maskAccessKeyPreview('VIP26'), 'VI••••6');
  assert.equal(maskAccessKeyPreview('VIP'), 'V••••');
  assert.equal(maskAccessKeyPreview(''), null);
});

test('sanitizeExecutorName keeps real executor names and strips generic placeholders', () => {
  assert.equal(sanitizeExecutorName('Delta'), 'Delta');
  assert.equal(sanitizeExecutorName('  Wave   2.0  '), 'Wave 2.0');
  assert.equal(sanitizeExecutorName('Roblox Executor'), '');
  assert.equal(sanitizeExecutorName('roblox exploit'), '');
  assert.equal(sanitizeExecutorName('unknown'), '');
  assert.equal(sanitizeExecutorName('Solara<script>'), 'Solarascript');
});

test('buildRobloxProfileUrl, buildRobloxJoinProtocolUrl, and buildRobloxTeleportLua validate inputs safely', () => {
  assert.equal(
    buildRobloxProfileUrl('1543895202'),
    'https://www.roblox.com/users/1543895202/profile'
  );
  assert.equal(buildRobloxProfileUrl('0'), null);
  assert.equal(buildRobloxProfileUrl('bad-id'), null);

  assert.equal(
    buildRobloxJoinProtocolUrl('142823291', 'abc12345-6789-4def-9012-abcdef123456'),
    'roblox://experiences/start?placeId=142823291&gameInstanceId=abc12345-6789-4def-9012-abcdef123456'
  );
  assert.equal(buildRobloxJoinProtocolUrl('0', 'abc12345-6789'), null);
  assert.equal(buildRobloxJoinProtocolUrl('142823291', 'short'), null);
  assert.equal(buildRobloxJoinProtocolUrl('142823291', 'bad"quote12345'), null);

  assert.equal(
    buildRobloxTeleportLua('142823291', 'abc12345-6789-4def-9012-abcdef123456'),
    'game:GetService("TeleportService"):TeleportToPlaceInstance(142823291, "abc12345-6789-4def-9012-abcdef123456", game:GetService("Players").LocalPlayer)'
  );
  assert.equal(buildRobloxTeleportLua('142823291', 'bad";pwn()'), null);
});

test('computePausedKeyPatch freezes and restores remaining key duration accurately', () => {
  const dayMs = 24 * 60 * 60 * 1000;
  const t0 = 1_700_000_000_000;
  const expiresAt = new Date(t0 + 10 * dayMs).toISOString();

  // Pause 3 days in -> 7 days frozen
  const pausedPatch = computePausedKeyPatch(
    { paused: false, expiresAt, pausedRemainingMs: null },
    t0 + 3 * dayMs
  );
  assert.equal(pausedPatch.paused, true);
  assert.equal(pausedPatch.pausedRemainingMs, 7 * dayMs);

  // Resume 20 days later -> restored to 7 days from resume time
  const resumeTime = t0 + 23 * dayMs;
  const resumedPatch = computePausedKeyPatch(pausedPatch, resumeTime);
  assert.equal(resumedPatch.paused, false);
  assert.equal(resumedPatch.pausedRemainingMs, null);
  assert.equal(resumedPatch.expiresAt, new Date(resumeTime + 7 * dayMs).toISOString());
});

test('computeExtendedKeyExpiry extends active, expired, lifetime, and paused keys cleanly', () => {
  const dayMs = 24 * 60 * 60 * 1000;
  const now = 1_800_000_000_000;

  // Active key with 5d left + 7d = 12d
  const activeExt = computeExtendedKeyExpiry(
    new Date(now + 5 * dayMs).toISOString(),
    false,
    null,
    7,
    now
  );
  assert.equal(activeExt.expiresAt, new Date(now + 12 * dayMs).toISOString());

  // Expired key + 30d = 30d from now
  const expiredExt = computeExtendedKeyExpiry(
    new Date(now - 2 * dayMs).toISOString(),
    false,
    null,
    30,
    now
  );
  assert.equal(expiredExt.expiresAt, new Date(now + 30 * dayMs).toISOString());

  // Paused key with 4d frozen + 7d = 11d frozen
  const pausedExt = computeExtendedKeyExpiry(
    new Date(now + 4 * dayMs).toISOString(),
    true,
    4 * dayMs,
    7,
    now
  );
  assert.equal(pausedExt.pausedRemainingMs, 11 * dayMs);
  assert.equal(pausedExt.expiresAt, new Date(now + 11 * dayMs).toISOString());
});



