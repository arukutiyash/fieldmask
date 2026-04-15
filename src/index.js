'use strict';

const DEFAULT_SENSITIVE_KEYS = [
  'password', 'passwd', 'pass', 'pwd',
  'secret', 'secrets',
  'token', 'accesstoken', 'access_token', 'refreshtoken', 'refresh_token', 'authtoken', 'auth_token', 'apitoken', 'api_token',
  'apikey', 'api_key', 'apiSecret', 'api_secret',
  'authorization', 'auth',
  'ssn', 'sin', 'nationalid', 'national_id',
  'card', 'cardnumber', 'card_number', 'ccnumber', 'cc_number', 'creditcard', 'credit_card',
  'cvv', 'cvc', 'cvv2',
  'pin',
  'privatekey', 'private_key', 'privkey',
  'certificate', 'cert',
  'otp', 'totp',
  'session', 'sessionid', 'session_id',
  'cookie',
  'signature',
  'dob', 'dateofbirth', 'date_of_birth', 'birthdate', 'birth_date',
  'bankaccount', 'bank_account', 'accountnumber', 'account_number', 'routing', 'routingnumber', 'routing_number',
  'salary', 'income', 'earnings',
  'phonenumber', 'phone_number',
  'address', 'streetaddress', 'street_address',
  'passport', 'passportnumber', 'passport_number',
  'license', 'licensenumber', 'license_number', 'driverlicense', 'driver_license',
];

const DEFAULT_MASK = '****';

function normalizeKey(key) {
  return key.toLowerCase().replace(/[-_\s]/g, '');
}

function isSensitiveKey(key, sensitiveKeys) {
  const normalized = normalizeKey(key);
  return sensitiveKeys.some(sk => normalizeKey(sk) === normalized);
}

function maskValue(value, mask, showLast) {
  if (value === null || value === undefined) return value;

  const str = String(value);

  if (showLast && str.length > showLast) {
    return mask + str.slice(-showLast);
  }

  return mask;
}

function deepMask(obj, sensitiveKeys, mask, showLast, visited = new WeakSet()) {
  if (obj === null || obj === undefined) return obj;
  if (typeof obj !== 'object') return obj;

  // Prevent circular reference infinite loops
  if (visited.has(obj)) return '[Circular]';
  visited.add(obj);

  if (Array.isArray(obj)) {
    return obj.map(item => deepMask(item, sensitiveKeys, mask, showLast, visited));
  }

  const result = {};
  for (const [key, value] of Object.entries(obj)) {
    if (isSensitiveKey(key, sensitiveKeys)) {
      result[key] = maskValue(value, mask, showLast);
    } else if (value !== null && typeof value === 'object') {
      result[key] = deepMask(value, sensitiveKeys, mask, showLast, visited);
    } else {
      result[key] = value;
    }
  }

  return result;
}

/**
 * fieldmask — mask sensitive fields in any object
 *
 * @param {object} obj - The object to mask
 * @returns {FieldMaskBuilder} - Chainable builder
 */
function fieldmask(obj) {
  return new FieldMaskBuilder(obj);
}

class FieldMaskBuilder {
  constructor(obj) {
    this._obj = obj;
    this._sensitiveKeys = [...DEFAULT_SENSITIVE_KEYS];
    this._mask = DEFAULT_MASK;
    this._showLast = null;
    this._useAuto = false;
    this._onlyKeys = null;
    this._skipKeys = [];
  }

  /**
   * Auto-detect sensitive keys using the built-in list
   * fieldmask(obj).auto()
   */
  auto() {
    this._useAuto = true;
    return this;
  }

  /**
   * Mask only specific keys (overrides auto detection)
   * fieldmask(obj).only(['email', 'phone'])
   */
  only(keys) {
    if (!Array.isArray(keys)) throw new TypeError('only() expects an array of keys');
    this._onlyKeys = keys;
    return this;
  }

  /**
   * Add extra keys to the sensitive list
   * fieldmask(obj).add(['internalCode', 'employeeId'])
   */
  add(keys) {
    if (!Array.isArray(keys)) throw new TypeError('add() expects an array of keys');
    this._sensitiveKeys = [...this._sensitiveKeys, ...keys];
    return this;
  }

  /**
   * Skip these keys even if they look sensitive
   * fieldmask(obj).skip(['token_count'])
   */
  skip(keys) {
    if (!Array.isArray(keys)) throw new TypeError('skip() expects an array of keys');
    this._skipKeys = keys;
    return this;
  }

  /**
   * Custom mask string
   * fieldmask(obj).mask('[REDACTED]')
   */
  mask(str) {
    this._mask = str;
    return this;
  }

  /**
   * Show last N characters of the value (useful for card numbers, tokens)
   * fieldmask(obj).showLast(4)  → "****1234"
   */
  showLast(n) {
    if (typeof n !== 'number' || n < 1) throw new TypeError('showLast() expects a positive number');
    this._showLast = n;
    return this;
  }

  /**
   * Execute and return the masked object
   */
  value() {
    const effectiveKeys = this._onlyKeys
      ? this._onlyKeys
      : this._sensitiveKeys.filter(k => !this._skipKeys.some(sk => normalizeKey(sk) === normalizeKey(k)));

    return deepMask(this._obj, effectiveKeys, this._mask, this._showLast);
  }

  /**
   * Return masked JSON string
   */
  toJSON() {
    return JSON.stringify(this.value());
  }

  /**
   * Allow implicit conversion — console.log(fieldmask(obj)) works
   */
  toObject() {
    return this.value();
  }
}

// Static helpers on the main function
fieldmask.auto = (obj) => fieldmask(obj).auto().value();
fieldmask.only = (obj, keys) => fieldmask(obj).only(keys).value();
fieldmask.defaults = DEFAULT_SENSITIVE_KEYS;

module.exports = fieldmask;
module.exports.fieldmask = fieldmask;
module.exports.default = fieldmask;