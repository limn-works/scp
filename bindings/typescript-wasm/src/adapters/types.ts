/**
 * The three platform-port interfaces the in-browser wasm client injects
 * (ADR-057 component 3). Each mirrors, VERBATIM, a `#[wasm_bindgen] extern "C"`
 * contract in `crates/scp-client-wasm/src/{socket,custody,storage}.rs`. They are
 * first-class exports so a Deno / Cloudflare Workers / `ws` / edge embedder can
 * supply its own implementation instead of the browser-default adapters — the
 * "no silent security defaults; the embedder injects the ports" model (D1/D4).
 *
 * Every method is SYNCHRONOUS: the wasm driver calls these ports inline under
 * `&mut self` and cannot await. The durable-store adapters bridge async backends
 * behind a synchronous in-memory mirror (see {@link JsStorage}).
 *
 * Fail-closed is the contract: a method that cannot honor its call MUST THROW
 * (surfaced as a typed `[SCP-…]` error at the client boundary), never return a
 * silent stand-in that masks the failure.
 */

/**
 * Outbound relay socket — the driver's `RelaySink`
 * (`crates/scp-client-wasm/src/socket.rs`, `JsSocket`).
 *
 * Outbound only: the driver never reads through it. Inbound relay frames flow
 * the other way, JS-pumped into `handleRelayFrame`. The browser default is
 * {@link WebSocketRelaySocket}.
 */
export interface JsSocket {
  /**
   * Writes one serialized relay `ClientMessage` frame to the socket.
   *
   * MUST throw if the frame cannot be enqueued (the socket is not OPEN, a
   * buffering fault). A thrown exception surfaces as `[SCP-TRANS-5005]` at the
   * client boundary; it MUST NOT silently drop the frame.
   */
  send(frame: Uint8Array): void;
}

/**
 * The embedder's port to the browser's node sockets, which the node-list
 * refresh opens (`09-security-model.md` §9.6.3, "The fetch";
 * `crates/scp-client-wasm/src/node_list.rs`, `JsNodeSocketPort`).
 *
 * The embedder hands every frame the socket opened under `socket` receives
 * to `handleNodeFrame(socket, frame)` — never to `handleRelayFrame` — and
 * reports its end through `nodeSocketEnded(socket)`. The browser default
 * is {@link WebSocketNodeSocketPort}.
 */
export interface JsNodeSocketPort {
  /**
   * Opens a socket to `url` under the id `socket` and returns its send half,
   * which MAY buffer frames sent before the socket opens. Throws when it
   * opens no socket.
   */
  open(url: string, socket: bigint): JsSocket;
  /** Closes the socket opened under `socket`; no end is reported for it. */
  close(socket: bigint): void;
}

/**
 * The type of a custody key: `"ed25519"`, `"composite-signing"` (the
 * composite ML-DSA-87 + ECDSA P-384 signing key of spec 09 §9.5) or
 * `"hpke-mlkem1024-p384"` (the MLKEM1024-P384 HPKE KEM, ADR-073 decision 7).
 * The same strings as the native SDK's `CustodyKeyType`; the browser never
 * mints a `"composite-key-event"` key through `generateKeypair`.
 */
export type CustodyKeyType = "ed25519" | "composite-signing" | "hpke-mlkem1024-p384";

/**
 * On-device key custody — the driver's `Signer`
 * (`crates/scp-client-wasm/src/custody.rs`, `JsKeyCustody`), backed by WebCrypto.
 *
 * In this slice only {@link JsKeyCustody.did} has a driver call site (the bound
 * DID becomes the participant identity). `sign` / `getPublicKey` /
 * `generateKeypair` / `destroyKey` / `decapsulate` are the typed
 * custody SEAM the MLS-signing-key→WebCrypto move and the move of the browser's
 * HPKE seals to MLKEM1024-P384 consume next; they are declared so an embedder
 * satisfies the whole contract, but no driver call site exists yet (the MLS key
 * still lives in `scp-mls`, per the Rust module docs). An
 * `"hpke-mlkem1024-p384"` key is the one key type the browser custody holds
 * today: its 32-byte seed under the store `17-persistence-and-storage.md`
 * §17.8 names for the browser, a non-extractable WebCrypto AES-256-GCM key in
 * IndexedDB. The browser's composite MLS signing key is a `LeafSigner` that
 * `scp-mls` holds in wasm linear memory, so no composite seed reaches this
 * custody. WebCrypto and IndexedDB are asynchronous, so the methods that
 * reach that store return a `Promise`. The browser default is
 * {@link WebCryptoCustody}.
 *
 * This seam's shape is not the native host contract (`KeyCustodyProvider` in
 * the native SDK): {@link JsKeyCustody.getPublicKey} returns bare bytes with no
 * key type or role, and {@link JsKeyCustody.generateKeypair} takes no role. The
 * slice that wires a caller changes this seam to the native contract and routes
 * every call through the shared `scp_ffi_common::callback_custody` flows, so an
 * embedder written against this shape changes with it.
 */
export interface JsKeyCustody {
  /**
   * The participant's DID string (e.g. `did:dht:z6Mk…`). MUST throw if the
   * custody object has no bound identity (fail-closed — no anonymous default).
   */
  did(): string;

  /**
   * Signs `data` with the key identified by `keyId`, returning the signature
   * bytes. The private key never leaves the custody backend.
   *
   * An `"ed25519"` key signs `data` itself and returns the 64-byte signature.
   * The native bridges pass a host's signature through the shared
   * `scp_ffi_common::callback_custody` flow, which verifies it strictly under
   * the key's public key. This browser seam has no Rust caller yet and checks
   * nothing: a result is not verified until the slice that wires a caller
   * routes it through that flow. A `"composite-signing"` key signs through the
   * native contract's `signComposite`, which this seam does not declare: the
   * browser's composite signing key lives in `scp-mls`, so the slice that
   * moves it into custody adds that method. {@link WebCryptoCustody} leaves
   * this method failing closed.
   *
   * SEAM: no driver call site in this slice.
   */
  sign(keyId: string, data: Uint8Array): Uint8Array;

  /**
   * Raw public key bytes for `keyId`: 32 bytes for `"ed25519"`, the 2,689-byte
   * composite encoding for `"composite-signing"`, and the 1,665-byte KEM
   * encoding for `"hpke-mlkem1024-p384"`. Rejects with key-not-found (`SCP-CRYPTO-4006`)
   * if `keyId` names no key. SEAM.
   */
  getPublicKey(keyId: string): Promise<Uint8Array>;

  /**
   * Generates a keypair of type `keyType` (`"ed25519"`, `"composite-signing"`
   * for the composite signing key, or `"hpke-mlkem1024-p384"` for the
   * MLKEM1024-P384 KEM) and resolves to its opaque `keyId`. SEAM.
   */
  generateKeypair(keyType: CustodyKeyType): Promise<string>;

  /** Destroys the key identified by `keyId`, zeroing its material. Idempotent. SEAM. */
  destroyKey(keyId: string): Promise<void>;

  /**
   * Resolves to the 32-byte KEM shared secret of `enc` under the
   * `"hpke-mlkem1024-p384"` key `keyId` (ADR-073 decision 7). `enc` is the
   * 1,665-byte encapsulation; a malformed one rejects with `SCP-CRYPTO-4076`
   * before any key is read.
   * A key of another type rejects with `SCP-CRYPTO-4060`, and an unknown or
   * destroyed key with `SCP-CRYPTO-4006`. SEAM.
   */
  decapsulate(keyId: string, enc: Uint8Array): Promise<Uint8Array>;
}

/**
 * Key/value storage — the driver's `Storage`
 * (`crates/scp-client-wasm/src/storage.rs`, `JsStorage`).
 *
 * SYNCHRONOUS by contract, but a browser's durable store (IndexedDB) is async.
 * The mandated pattern: preload the `scp-client/*` keyspace into an in-memory
 * `Map` on init, serve get/set/delete/listKeys synchronously from it, and
 * write-behind each mutation to the durable store in FIFO order (a
 * crash-safety obligation — join/close ordering). A durable-write fault surfaces
 * on a LATER call as a throw (`[SCP-STORAGE-8010]`). The browser defaults are
 * {@link IndexedDbStorage} (durable) and {@link InMemoryStorage} (ephemeral).
 *
 * Every value arrives with its revision, the SHA-256 of its bytes, which the
 * driver computes; the store keeps it beside the value and never hashes. The
 * driver writes and deletes each record a later value supersedes (a context's
 * snapshot, its read marks, its pending join, the node-list state) through
 * {@link JsStorage.putIf}, which lands only over the revision the driver last
 * read or wrote.
 *
 * ## One holder per store (`17-persistence-and-storage.md` §17.6)
 *
 * Every adapter MUST admit one holder at a time through {@link JsStorage.claim},
 * counting every holder that can reach its data: another client over the same
 * object, and, for data that outlives the object, every other tab, worker and
 * page over the same data. The driver claims the store when a client is built
 * and builds none while `claim` answers `false`. This is the only rule that
 * keeps two holders from each releasing output derived from one single-use
 * state (a sender-key generation, an MLS message key, a KeyPackage private
 * key): the facade answers a write before a durable store confirms it, so a
 * conditional write cannot tell a holder in time that another holder moved
 * the state. {@link IndexedDbStorage} meets the rule with an exclusive Web
 * Locks lock named after its database, taken at open; {@link InMemoryStorage}'s
 * data is the object itself. {@link checkJsStorageConformance} checks an
 * adapter against both rules with two holders.
 */
export interface JsStorage {
  /**
   * The value under `key`, or `undefined` if genuinely absent. MUST THROW on a
   * backend access fault — a fault is NOT "absent" (`undefined`); swallowing it
   * as absence would silently drop durable state and defeat fail-closed restore.
   */
  get(key: string): Uint8Array | undefined;

  /**
   * Stores `value` and its `revision` under `key`, replacing any existing value.
   * Throws on fault/quota.
   */
  set(key: string, value: Uint8Array, revision: Uint8Array): void;

  /**
   * Stores `value` and its `revision` under `key`, or deletes the key where both
   * are `undefined`, only while the revision kept beside the key's value equals
   * `expected`, or the key is absent where `expected` is `undefined`, and
   * returns whether it did; a refusal changes nothing. It answers from the data
   * the store's one holder sees. A store whose durable copy another holder
   * could reach MUST compare again in the durable transaction that writes the
   * value, and fail closed on a durable refusal as on a durable-write fault.
   * Throws on fault/quota.
   */
  putIf(
    key: string,
    expected: Uint8Array | undefined,
    value: Uint8Array | undefined,
    revision: Uint8Array | undefined,
  ): boolean;

  /**
   * Takes the store for one holder and returns `true`, or returns `false` while
   * another holder holds it (see the interface doc). Throws when the store
   * cannot be reached.
   */
  claim(): boolean;

  /**
   * Gives back the hold {@link claim} took, so a later claim can take the store.
   * Never throws; releasing a store nobody holds changes nothing.
   */
  release(): void;

  /** Removes the value and the revision under `key`. Idempotent. Throws on fault. */
  delete(key: string): void;

  /** Every key starting with `prefix`, in unspecified order. Throws on fault. */
  listKeys(prefix: string): string[];
}
