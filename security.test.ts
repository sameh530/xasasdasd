import crypto from 'node:crypto';
import test from 'node:test';
import assert from 'node:assert/strict';
import {
  createOAuthState,
  createSessionToken,
  generatePkcePair,
  getDiscordApiBases,
  isOwnerKeyConfigured,
  peekOAuthState,
  resolveUserRole,
  revokeSessionToken,
  verifyDiscordIdToken,
  verifyOAuthState,
  verifyOwnerAccessKey,
  verifySessionToken,
  type DiscordJwk,
} from './auth.ts';
import {
  containsNoSqlOperators,
  isAllowedRedirectUri,
  isSafeHostHeader,
  redactConnectionUri,
  SlidingWindowRateLimiter,
  validateScriptId,
} from './security.ts';

test('containsNoSqlOperators blocks MongoDB operator, prototype pollution, and >12-level depth bypasses', () => {
  assert.equal(containsNoSqlOperators({ title: 'Safe', slug: 'blox-fruits' }), false);
  assert.equal(containsNoSqlOperators({ slug: { $ne: '' } }), true);
  assert.equal(containsNoSqlOperators({ nested: [{ $gt: 0 }] }), true);
  assert.equal(containsNoSqlOperators({ 'user.role': 'owner' }), true);
  assert.equal(containsNoSqlOperators(JSON.parse('{"__proto__":{"isAdmin":true}}')), true);

  // Deeply nested (>12 levels) object must fail-closed to prevent depth bypass
  let deep: Record<string, unknown> = { $ne: null };
  for (let i = 0; i < 15; i++) {
    deep = { a: deep };
  }
  assert.equal(containsNoSqlOperators(deep), true);
});

test('SlidingWindowRateLimiter enforces request limits and resets after window', () => {
  const limiter = new SlidingWindowRateLimiter(10_000, 3);
  const t0 = 1_000_000;

  assert.equal(limiter.check('ip:1', t0).allowed, true);
  assert.equal(limiter.check('ip:1', t0 + 100).allowed, true);
  assert.equal(limiter.check('ip:1', t0 + 200).allowed, true);

  const blocked = limiter.check('ip:1', t0 + 300);
  assert.equal(blocked.allowed, false);
  assert.equal(blocked.remaining, 0);
  assert.ok(blocked.retryAfterSeconds >= 1);

  // Different IP is unaffected
  assert.equal(limiter.check('ip:2', t0 + 300).allowed, true);

  // After window expires, IP is allowed again
  assert.equal(limiter.check('ip:1', t0 + 10_001).allowed, true);
});

test('isAllowedRedirectUri strictly enforces expected origin and callback path', () => {
  const base = 'https://ais-dev-example.run.app';
  assert.equal(
    isAllowedRedirectUri('https://ais-dev-example.run.app/auth/discord/callback', base),
    true
  );
  assert.equal(
    isAllowedRedirectUri('https://ais-dev-example.run.app/auth/discord/callback/', base),
    true
  );
  assert.equal(
    isAllowedRedirectUri('https://evil.attacker.com/auth/discord/callback', base),
    false
  );
  assert.equal(
    isAllowedRedirectUri('https://ais-dev-example.run.app/api/admin/scripts', base),
    false
  );
  assert.equal(isAllowedRedirectUri('javascript:alert(1)', base), false);
});

test('verifyOAuthState enforces single-use nonce and rejects replays or tampering', () => {
  const state = createOAuthState('https://ais-dev-example.run.app/auth/discord/callback');

  const first = verifyOAuthState(state);
  assert.equal(first.valid, true);
  assert.equal(first.redirectUri, 'https://ais-dev-example.run.app/auth/discord/callback');

  // Replay of the exact same state must be rejected
  const replay = verifyOAuthState(state);
  assert.equal(replay.valid, false);

  // Tampered signature must be rejected
  const tampered = `${state.slice(0, -1)}${state.endsWith('a') ? 'b' : 'a'}`;
  assert.equal(verifyOAuthState(tampered).valid, false);
});

test('verifySessionToken rejects tampered tokens and non-Snowflake IDs', () => {
  const validToken = createSessionToken({
    discordId: '104829384719283712',
    username: 'owner',
    displayName: 'Owner',
    avatarUrl: null,
    authMethod: 'discord',
  });
  const verified = verifySessionToken(validToken);
  assert.ok(verified);
  assert.equal(verified?.discordId, '104829384719283712');

  // Tampered token fails verification
  const tampered = `${validToken.slice(0, -2)}xx`;
  assert.equal(verifySessionToken(tampered), null);

  // Invalid Snowflake ID fails verification even if signed
  const badIdToken = createSessionToken({
    discordId: 'not-a-snowflake',
    username: 'bad',
    displayName: 'Bad',
    avatarUrl: null,
    authMethod: 'discord',
  });
  assert.equal(verifySessionToken(badIdToken), null);
});

test('redactConnectionUri masks MongoDB username and password before logging', () => {
  const sample = 'mongodb+srv://sample_user:s3cr3tP4ss@cluster0.example.mongodb.net/?w=majority';
  const redacted = redactConnectionUri(sample);
  assert.equal(redacted.includes('s3cr3tP4ss'), false);
  assert.equal(redacted.includes('sample_user'), false);
  assert.equal(
    redacted,
    'mongodb+srv://***:***@cluster0.example.mongodb.net/?w=majority'
  );
});

test('validateScriptId enforces strict scr_ hex format', () => {
  assert.equal(validateScriptId('scr_a1b2c3d4e5f6'), true);
  assert.equal(validateScriptId('scr_short'), false);
  assert.equal(validateScriptId('{"$ne":""}'), false);
  assert.equal(validateScriptId('../etc/passwd'), false);
});

test('isSafeHostHeader blocks Host Header Injection and Lua breakouts', () => {
  assert.equal(isSafeHostHeader('havenhub.qzz.io'), true);
  assert.equal(isSafeHostHeader('localhost:3000'), true);
  assert.equal(isSafeHostHeader('ais-dev-example.europe-west2.run.app'), true);
  assert.equal(isSafeHostHeader('evil.com/x"; load("pwn") --'), false);
  assert.equal(isSafeHostHeader('evil.com\r\nX-Injected: 1'), false);
  assert.equal(isSafeHostHeader('user:pass@evil.com'), false);
  assert.equal(isSafeHostHeader(''), false);
});

test('revokeSessionToken immediately invalidates a signed session token', () => {
  const token = createSessionToken({
    discordId: '104829384719283712',
    username: 'owner',
    displayName: 'Owner',
    avatarUrl: null,
    authMethod: 'discord',
  });
  assert.ok(verifySessionToken(token));
  assert.equal(revokeSessionToken(token), true);
  assert.equal(verifySessionToken(token), null);
});

test('verifyOwnerAccessKey enforces min length and constant-time equality', () => {
  assert.equal(isOwnerKeyConfigured('short'), false);
  assert.equal(isOwnerKeyConfigured('HavenOwnerKey2026!'), true);
  assert.equal(verifyOwnerAccessKey('short', 'short'), false);
  assert.equal(verifyOwnerAccessKey('wrong-key-value-123', 'HavenOwnerKey2026!'), false);
  assert.equal(verifyOwnerAccessKey('HavenOwnerKey2026!', 'HavenOwnerKey2026!'), true);
});

test('getDiscordApiBases accepts HTTPS proxy URL and rejects insecure HTTP URLs', () => {
  const custom = getDiscordApiBases('https://discord-proxy.example.workers.dev/api/v10/');
  assert.equal(custom[0], 'https://discord-proxy.example.workers.dev/api/v10');
  assert.equal(custom[1], 'https://discord.com/api/v10');

  const insecure = getDiscordApiBases('http://evil.example.com/api/v10');
  assert.equal(insecure[0], 'https://discord.com/api/v10');
});

test('generatePkcePair produces valid S256 code_challenge matching code_verifier', () => {
  const { codeVerifier, codeChallenge } = generatePkcePair();
  assert.ok(codeVerifier.length >= 43);
  const expected = crypto
    .createHash('sha256')
    .update(codeVerifier)
    .digest('base64')
    .replace(/\+/g, '-')
    .replace(/\//g, '_')
    .replace(/=+$/g, '');
  assert.equal(codeChallenge, expected);
});

test('peekOAuthState inspects signed state without consuming it before verifyOAuthState', () => {
  const state = createOAuthState('https://app.example/auth/discord/callback', 'nonce-abc');
  const peeked = peekOAuthState(state);
  assert.equal(peeked.valid, true);
  assert.equal(peeked.oidcNonce, 'nonce-abc');

  const consumed = verifyOAuthState(state);
  assert.equal(consumed.valid, true);
  assert.equal(consumed.oidcNonce, 'nonce-abc');

  assert.equal(peekOAuthState(state).valid, false);
});

test('verifyDiscordIdToken validates RS256 signature, claims, nonce, and blocks tampering or replay', async () => {
  const { publicKey, privateKey } = crypto.generateKeyPairSync('rsa', {
    modulusLength: 2048,
  });
  const exportedJwk = publicKey.export({ format: 'jwk' }) as DiscordJwk;
  const kid = 'test-discord-kid-1';
  const jwks: DiscordJwk[] = [{ ...exportedJwk, kid, alg: 'RS256', use: 'sig' }];

  const b64u = (v: unknown) =>
    Buffer.from(JSON.stringify(v))
      .toString('base64')
      .replace(/\+/g, '-')
      .replace(/\//g, '_')
      .replace(/=+$/g, '');

  const signJwt = (header: Record<string, unknown>, payload: Record<string, unknown>) => {
    const h = b64u(header);
    const p = b64u(payload);
    const sig = crypto
      .sign('RSA-SHA256', Buffer.from(`${h}.${p}`, 'utf8'), privateKey)
      .toString('base64')
      .replace(/\+/g, '-')
      .replace(/\//g, '_')
      .replace(/=+$/g, '');
    return `${h}.${p}.${sig}`;
  };

  const now = Math.floor(Date.now() / 1000);
  const validToken = signJwt(
    { alg: 'RS256', typ: 'JWT', kid },
    {
      iss: 'https://discord.com',
      sub: '1484214266797887700',
      aud: '1488296215203549407',
      exp: now + 300,
      iat: now,
      nonce: 'expected-nonce-123',
      preferred_username: 'haven_owner',
    }
  );

  const verified = await verifyDiscordIdToken(
    validToken,
    '1488296215203549407',
    'expected-nonce-123',
    { username: 'spoofed_ignored_when_in_jwt', global_name: 'Haven Admin', avatar: 'a_abc123' },
    jwks
  );
  assert.equal(verified.id, '1484214266797887700');
  assert.equal(verified.username, 'haven_owner');
  assert.equal(verified.avatar, 'a_abc123');

  // Replaying the same id_token must fail
  await assert.rejects(
    verifyDiscordIdToken(validToken, '1488296215203549407', 'expected-nonce-123', undefined, jwks)
  );

  // Wrong audience must fail
  const wrongAud = signJwt(
    { alg: 'RS256', typ: 'JWT', kid },
    {
      iss: 'https://discord.com',
      sub: '1484214266797887700',
      aud: '999999999999999999',
      exp: now + 300,
      iat: now,
      nonce: 'n2',
    }
  );
  await assert.rejects(
    verifyDiscordIdToken(wrongAud, '1488296215203549407', 'n2', undefined, jwks)
  );

  // Wrong nonce must fail
  const wrongNonce = signJwt(
    { alg: 'RS256', typ: 'JWT', kid },
    {
      iss: 'https://discord.com',
      sub: '1484214266797887700',
      aud: '1488296215203549407',
      exp: now + 300,
      iat: now,
      nonce: 'tampered-nonce',
    }
  );
  await assert.rejects(
    verifyDiscordIdToken(wrongNonce, '1488296215203549407', 'real-nonce', undefined, jwks)
  );

  // A nonce is mandatory whenever the authorization request supplied one.
  const missingNonce = signJwt(
    { alg: 'RS256', typ: 'JWT', kid },
    {
      iss: 'https://discord.com',
      sub: '1484214266797887700',
      aud: '1488296215203549407',
      exp: now + 300,
      iat: now,
    }
  );
  await assert.rejects(
    verifyDiscordIdToken(missingNonce, '1488296215203549407', 'expected-nonce', undefined, jwks)
  );

  // alg: none attack must fail
  const algNone = `${b64u({ alg: 'none', typ: 'JWT', kid })}.${b64u({
    iss: 'https://discord.com',
    sub: '1484214266797887700',
    aud: '1488296215203549407',
    exp: now + 300,
    iat: now,
  })}.`;
  await assert.rejects(
    verifyDiscordIdToken(algNone, '1488296215203549407', undefined, undefined, jwks)
  );
});

test('resolveUserRole grants admin and owner access across env and panel entries with normalization', () => {
  const envAdmins = ['104829384719283712'];
  const panelAdmins = [
    { discordId: ' 222222222222222222\u200F', role: 'admin' as const },
    { discordId: '333333333333333333', role: 'owner' as const },
  ];

  assert.deepEqual(resolveUserRole('104829384719283712', envAdmins, panelAdmins), {
    isAdmin: true,
    role: 'owner',
  });
  assert.deepEqual(resolveUserRole('222222222222222222', envAdmins, panelAdmins), {
    isAdmin: true,
    role: 'admin',
  });
  assert.deepEqual(resolveUserRole('333333333333333333', envAdmins, panelAdmins), {
    isAdmin: true,
    role: 'owner',
  });
  assert.deepEqual(resolveUserRole('444444444444444444', envAdmins, panelAdmins), {
    isAdmin: false,
    role: 'member',
  });
  assert.deepEqual(resolveUserRole('not-a-snowflake', envAdmins, panelAdmins), {
    isAdmin: false,
    role: 'member',
  });
});
