import test from 'node:test';
import assert from 'node:assert/strict';
import { parseSseBuffer } from './adminStream.ts';

test('parseSseBuffer parses multiple events, ignores ping comments, and retains trailing partial frames', () => {
  const chunk1 =
    ': ping\n\n' +
    'event: session:upsert\n' +
    'data: {"session":{"id":"ses_112233445566","username":"Alex"}}\n\n' +
    'event: log:created\n' +
    'data: {"log":{"id":"log_1122334455","statusCode":200';

  const first = parseSseBuffer(chunk1);
  assert.equal(first.messages.length, 1);
  assert.equal(first.messages[0].event, 'session:upsert');
  assert.deepEqual(first.messages[0].data, {
    session: { id: 'ses_112233445566', username: 'Alex' },
  });
  assert.ok(first.rest.includes('event: log:created'));

  const second = parseSseBuffer(`${first.rest}}}\n\n`);
  assert.equal(second.messages.length, 1);
  assert.equal(second.messages[0].event, 'log:created');
  assert.deepEqual(second.messages[0].data, {
    log: { id: 'log_1122334455', statusCode: 200 },
  });
  assert.equal(second.rest, '');
});

test('parseSseBuffer handles CRLF line endings and auth:revoked frames cleanly', () => {
  const chunk =
    'event: auth:revoked\r\n' +
    'data: {"reason":"Admin privileges revoked."}\r\n\r\n';
  const parsed = parseSseBuffer(chunk);
  assert.equal(parsed.messages.length, 1);
  assert.equal(parsed.messages[0].event, 'auth:revoked');
  assert.deepEqual(parsed.messages[0].data, {
    reason: 'Admin privileges revoked.',
  });
});
