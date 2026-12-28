/**
 * Seed-held keys for the test custody providers: composite signing keys
 * (`"composite-signing"`, spec 09 §9.5) and MLKEM1024-P384 HPKE keys
 * (`"hpke-mlkem1024-p384"`, ADR-073 decision 7).
 *
 * No platform key store runs either algorithm, so a host stores each key's
 * 32-byte seed (spec §17.8) and answers through the SDK's host helpers:
 * `compositePublicKey` and `signWithCompositeSeed`, `mlkem1024p384PublicKey`
 * and `mlkem1024p384Decapsulate`. These classes do the same.
 *
 * §25 Vector 158 below pins the composite key derivation the helpers run.
 */

import * as crypto from "node:crypto";

import { KeyNotFoundError } from "../src/errors";
import {
  compositePublicKey,
  mlkem1024p384Decapsulate,
  mlkem1024p384PublicKey,
  signWithCompositeSeed,
} from "../src/scp";

/** §25 Vector 158: the 32-byte seed 0x00..0x1f. */
export const COMPOSITE_VECTOR_SEED =
  "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f";
/** §25 Vector 158: SHA-256 of the seed's 2,689-byte composite public key. */
export const COMPOSITE_VECTOR_PUBLIC_SHA256 =
  "58fb00a1fd829a41cfe58ec7cb0c622a1eb6d7a20e3821f00854713d7a6e6baa";
/** The composite public key's length (spec 09 §9.5). */
export const COMPOSITE_PUBLIC_KEY_LEN = 2689;
/** The composite signature field's length (spec 09 §9.5). */
export const COMPOSITE_SIGNATURE_LEN = 4732;

/** 32-byte seeds by key id; a destroyed seed is zero-filled. */
class SeedKeys {
  #seeds = new Map<string, Uint8Array>();

  /** Mints a fresh random seed under `keyId`. */
  generate(keyId: string): void {
    this.#seeds.set(keyId, new Uint8Array(crypto.randomBytes(32)));
  }

  has(keyId: string): boolean {
    return this.#seeds.has(keyId);
  }

  /** Overwrites the seed of `keyId` in place, as a test pins a vector seed. */
  setSeed(keyId: string, seed: Uint8Array): void {
    this.seed(keyId).set(seed);
  }

  delete(keyId: string): void {
    this.#seeds.get(keyId)?.fill(0);
    this.#seeds.delete(keyId);
  }

  /** The seed of `keyId`; key-not-found when none is held. */
  protected seed(keyId: string): Uint8Array {
    const seed = this.#seeds.get(keyId);
    if (seed === undefined) throw new KeyNotFoundError(`unknown key id: ${keyId}`);
    return seed;
  }
}

/** Composite signing keys held as seeds. */
export class CompositeKeys extends SeedKeys {
  /** The 2,689-byte composite public key. */
  publicKey(keyId: string): Uint8Array {
    return compositePublicKey(this.seed(keyId));
  }

  /** The 4,732-byte signature field over the whole `message` under `context`. */
  sign(keyId: string, message: Uint8Array, context: string): Uint8Array {
    return signWithCompositeSeed(this.seed(keyId), message, context);
  }
}

/** MLKEM1024-P384 HPKE keys held as seeds. */
export class MlKemKeys extends SeedKeys {
  /** The 1,665-byte public key. */
  publicKey(keyId: string): Uint8Array {
    return mlkem1024p384PublicKey(this.seed(keyId));
  }

  /** The 32-byte KEM shared secret of the 1,665-byte `enc`. */
  decapsulate(keyId: string, enc: Uint8Array): Uint8Array {
    return mlkem1024p384Decapsulate(this.seed(keyId), enc);
  }
}
