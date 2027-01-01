const I128_MAX = (1n << 127n) - 1n;
const I128_MIN = -(1n << 127n);
export const U64_MAX = (1n << 64n) - 1n;

export function integer(value, field, min = I128_MIN, max = I128_MAX) {
  if (typeof value === "number" && !Number.isSafeInteger(value)) {
    throw new RangeError(field + " must be a safe integer. Use bigint or a decimal string for large values.");
  }
  if (typeof value !== "number" && typeof value !== "bigint" &&
      !(typeof value === "string" && /^-?[0-9]+$/.test(value))) {
    throw new TypeError(field + " must be an integer in base 10");
  }
  const n = BigInt(value);
  if (n < min || n > max) throw new RangeError(field + " is outside the contract range");
  return n;
}
