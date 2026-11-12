const assert = require('node:assert/strict');
const {otp} = require('./identity-recovery.cjs');
// RFC 6238 SHA-1 vector at 59 seconds, reduced to the fixture's six digits.
assert.equal(otp('12345678901234567890', 1), '287082');
assert.equal(otp('GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ', 1, true), '287082');
console.log('Identity browser OTP reference vectors passed');
