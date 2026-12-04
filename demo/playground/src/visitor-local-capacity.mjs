/**
 * Bound the memory a replica holds in SDK runtimes. The global cap lives in
 * PostgreSQL and is shared by every replica; this one is process-local and
 * counts live runtimes plus logins that already reserved a slot but have not
 * created their runtime yet.
 */
export function createLocalSessionCapacity({ max, countActive }) {
  if (!Number.isSafeInteger(max) || max < 1) throw new RangeError('max must be a positive safe integer');
  if (typeof countActive !== 'function') throw new TypeError('countActive must be a function');

  let reserved = 0;

  function used() {
    return countActive() + reserved;
  }

  function reserve() {
    if (used() >= max) return null;
    reserved += 1;
    let released = false;
    return {
      release() {
        if (released) return;
        released = true;
        reserved -= 1;
      },
    };
  }

  return {
    reserve,
    used,
    max,
  };
}
