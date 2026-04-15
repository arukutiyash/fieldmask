const fieldmask = require('../src/index');

let passed = 0;
let failed = 0;

function test(name, fn) {
  try {
    fn();
    console.log(`  ✓ ${name}`);
    passed++;
  } catch (e) {
    console.log(`  ✗ ${name}`);
    console.log(`    ${e.message}`);
    failed++;
  }
}

function assert(actual, expected, msg) {
  const a = JSON.stringify(actual);
  const b = JSON.stringify(expected);
  if (a !== b) throw new Error(`${msg || ''}\n    got:      ${a}\n    expected: ${b}`);
}

console.log('\nfieldmask tests\n');

// --- auto detection ---
console.log('auto detection');

test('masks password field', () => {
  const result = fieldmask({ name: 'John', password: 'secret123' }).auto().value();
  assert(result.password, '****');
  assert(result.name, 'John');
});

test('masks token field', () => {
  const result = fieldmask({ userId: 1, token: 'abc123xyz' }).auto().value();
  assert(result.token, '****');
  assert(result.userId, 1);
});

test('masks api_key with underscore variant', () => {
  const result = fieldmask({ api_key: 'sk-abc123' }).auto().value();
  assert(result.api_key, '****');
});

test('masks credit card field', () => {
  const result = fieldmask({ card: '4111111111111111' }).auto().value();
  assert(result.card, '****');
});

test('preserves non-sensitive fields', () => {
  const result = fieldmask({ email: 'a@b.com', username: 'john', age: 30 }).auto().value();
  assert(result.email, 'a@b.com');
  assert(result.username, 'john');
  assert(result.age, 30);
});

// --- nested objects ---
console.log('\nnested objects');

test('masks nested sensitive fields', () => {
  const result = fieldmask({
    user: { name: 'John', password: 'secret' },
    meta: { token: 'abc' }
  }).auto().value();
  assert(result.user.password, '****');
  assert(result.meta.token, '****');
  assert(result.user.name, 'John');
});

test('masks deeply nested fields', () => {
  const result = fieldmask({
    a: { b: { c: { password: 'deep' } } }
  }).auto().value();
  assert(result.a.b.c.password, '****');
});

test('handles arrays of objects', () => {
  const result = fieldmask({
    users: [
      { name: 'Alice', password: 'pass1' },
      { name: 'Bob', password: 'pass2' }
    ]
  }).auto().value();
  assert(result.users[0].password, '****');
  assert(result.users[1].password, '****');
  assert(result.users[0].name, 'Alice');
});

// --- .only() ---
console.log('\n.only()');

test('masks only specified keys', () => {
  const result = fieldmask({ name: 'John', email: 'a@b.com', password: 'secret' })
    .only(['email']).value();
  assert(result.email, '****');
  assert(result.name, 'John');
  assert(result.password, 'secret'); // not in only list
});

// --- .add() ---
console.log('\n.add()');

test('adds custom keys to sensitive list', () => {
  const result = fieldmask({ employeeId: 'E123', name: 'John' })
    .auto().add(['employeeId']).value();
  assert(result.employeeId, '****');
  assert(result.name, 'John');
});

// --- .skip() ---
console.log('\n.skip()');

test('skips specified keys even if sensitive-looking', () => {
  const result = fieldmask({ token_count: 42, token: 'abc' })
    .auto().skip(['token_count']).value();
  assert(result.token, '****');
  assert(result.token_count, 42);
});

// --- .mask() ---
console.log('\n.mask()');

test('uses custom mask string', () => {
  const result = fieldmask({ password: 'secret' }).auto().mask('[REDACTED]').value();
  assert(result.password, '[REDACTED]');
});

// --- .showLast() ---
console.log('\n.showLast()');

test('shows last N characters', () => {
  const result = fieldmask({ card: '4111111111111234' }).auto().showLast(4).value();
  assert(result.card, '****1234');
});

test('shows last 4 of token', () => {
  const result = fieldmask({ token: 'abcdefghij' }).auto().showLast(4).value();
  assert(result.token, '****ghij');
});

// --- static helpers ---
console.log('\nstatic helpers');

test('fieldmask.auto(obj) works', () => {
  const result = fieldmask.auto({ password: 'x', name: 'y' });
  assert(result.password, '****');
  assert(result.name, 'y');
});

test('fieldmask.only(obj, keys) works', () => {
  const result = fieldmask.only({ email: 'a@b.com', name: 'John' }, ['email']);
  assert(result.email, '****');
  assert(result.name, 'John');
});

// --- edge cases ---
console.log('\nedge cases');

test('handles null values gracefully', () => {
  const result = fieldmask({ password: null, name: 'John' }).auto().value();
  assert(result.password, null);
  assert(result.name, 'John');
});

test('handles undefined values gracefully', () => {
  const result = fieldmask({ password: undefined }).auto().value();
  assert(result.password, undefined);
});

test('handles empty object', () => {
  const result = fieldmask({}).auto().value();
  assert(result, {});
});

test('handles numeric sensitive values', () => {
  const result = fieldmask({ pin: 1234 }).auto().value();
  assert(result.pin, '****');
});

test('toJSON() returns valid JSON string', () => {
  const json = fieldmask({ password: 'x', name: 'John' }).auto().toJSON();
  const parsed = JSON.parse(json);
  assert(parsed.password, '****');
  assert(parsed.name, 'John');
});

test('case-insensitive key matching', () => {
  const result = fieldmask({ PASSWORD: 'x', Token: 'y' }).auto().value();
  assert(result.PASSWORD, '****');
  assert(result.Token, '****');
});

// --- summary ---
console.log(`\n${passed + failed} tests: ${passed} passed, ${failed} failed`);
if (failed > 0) process.exit(1);