import assert from "node:assert/strict";
import { createHash, createHmac } from "node:crypto";
import { describe, it } from "node:test";
import { hmac, md5, sha1, sha256, toSigned, utf8 } from "./digest.ts";

const inputs = ["", "abc", "The quick brown fox jumps over the lazy dog", "ü€😀".repeat(40), "x".repeat(55), "y".repeat(64), "z".repeat(1000)];
const hex = (bytes: Uint8Array) => Buffer.from(bytes).toString("hex");

describe("digests match node:crypto", () => {
  for (const [name, fn] of [["sha256", sha256], ["sha1", sha1], ["md5", md5]] as const) {
    it(name, () => {
      for (const input of inputs) {
        assert.equal(hex(fn(utf8(input))), createHash(name).update(input).digest("hex"), `${name}(${input.slice(0, 20)})`);
      }
    });
    it(`hmac-${name}`, () => {
      for (const key of ["k", "secret-key", "K".repeat(100)]) {
        for (const input of inputs) {
          assert.equal(hex(hmac(fn, utf8(key), utf8(input))), createHmac(name, key).update(input).digest("hex"));
        }
      }
    });
  }

  it("returns Java-style signed bytes", () => {
    assert.deepEqual(toSigned(Uint8Array.from([0, 127, 128, 255])), [0, 127, -128, -1]);
  });
});
