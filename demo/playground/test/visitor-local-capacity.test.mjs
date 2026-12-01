import assert from 'node:assert/strict';
import test from 'node:test';
import { createLocalSessionCapacity } from '../src/visitor-local-capacity.mjs';

test('reservations consume the local cap until they are released', () => {
  let active = 0;
  const capacity = createLocalSessionCapacity({ max: 2, countActive: () => active });

  const first = capacity.reserve();
  const second = capacity.reserve();
  assert.ok(first && second);
  assert.equal(capacity.used(), 2);
  assert.equal(capacity.reserve(), null);

  second.release();
  second.release();
  assert.equal(capacity.used(), 1);

  active += 1;
  assert.equal(capacity.used(), 2);
  assert.equal(capacity.reserve(), null);
  first.release();
  assert.equal(capacity.used(), 1);
  assert.ok(capacity.reserve());
});

test('live runtimes count against the cap next to in-flight reservations', () => {
  let runtimes = 0;
  const capacity = createLocalSessionCapacity({ max: 3, countActive: () => runtimes });
  const slot = capacity.reserve();
  runtimes += 1;
  slot.release();

  assert.equal(capacity.used(), 1);
  assert.ok(capacity.reserve());
  assert.ok(capacity.reserve());
  assert.equal(capacity.reserve(), null);
});

test('a non-positive or fractional cap is rejected at construction', () => {
  for (const max of [0, -1, 1.5, Number.NaN]) {
    assert.throws(() => createLocalSessionCapacity({ max, countActive: () => 0 }), RangeError);
  }
  assert.throws(() => createLocalSessionCapacity({ max: 1 }), TypeError);
});
