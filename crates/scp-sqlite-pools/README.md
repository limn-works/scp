# scp-sqlite-pools

Opens SQLCipher connections for SCP (Shared Context Protocol) with SQLite's
lookaside pool, page-cache bulk block, and page-cache buffer all off (§17.6 of the persistence
spec, SQLCipher configuration; §9.15 of the security-model spec, freed heap
memory).

`PRAGMA cipher_memory_security = ON` makes SQLCipher wipe each block its
allocator frees. The lookaside pool and the page cache's bulk block reuse their
slots without freeing them, so the pragma never wipes a key, statement text, a
bound value, or a decrypted page they hold. Every open turns both off before
the connection's first statement:

- When SQLite starts, it reads a page count from its global page-cache
  configuration, and each page cache it creates afterwards allocates a bulk
  block of that many pages unless the count is 0. Before the first open in
  the process opens any connection, the crate calls
  `sqlite3_config(SQLITE_CONFIG_PAGECACHE, NULL, 0, 0)` once, which sets the
  count to 0 and configures no page-cache buffer, and records the result.
  SQLite accepts the call only before it starts and returns `SQLITE_MISUSE`
  after, so, while no code starts SQLite on another thread during the call,
  `SQLITE_OK` shows that SQLite will start with no bulk block, whatever
  options compiled it. Every open reads the record first and fails
  with `PoolsError::SqliteStartedFirst` unless it is `SQLITE_OK`, so code
  that starts the same copy of SQLite before the first open makes every open
  in the process fail. `configure_page_cache()` makes the same call for a
  host that opens its own connections on the same copy of SQLite. The crate
  keeps one record: the result of that call (spec §17.6).
- After opening, it calls
  `sqlite3_db_config(db, SQLITE_DBCONFIG_LOOKASIDE, NULL, 0, 0)` and fails
  unless that returns `SQLITE_OK`.

`open(OpenConfig { fence, location, at_rest })` is the only way SCP's Rust
crates open a SQLCipher connection. `location` is `Location::File(path)` or
`Location::Memory`, and `at_rest` is `AtRest::Keyed(&[u8; 32])` or
`AtRest::Unkeyed`. Each SQLCipher store constructor in `scp-platform` and
`scp-transport` calls it and maps `PoolsError` into its own storage error.
The connections that the Android and Swift SDKs open in host code do not go
through this crate.

`open` runs `PRAGMA cipher_memory_security = ON` alone and reads it back,
failing with `PoolsError::MemorySecurityOff` unless it returns `1`. It does
this before the `PRAGMA key` statement of a keyed connection, and before any
statement that reads a page on a connection with no key. SQLCipher wipes only
blocks freed after the pragma takes effect, so a refusal after the key
statement would come after SQLite had freed the key's hex text unwiped. A
plain SQLite returns no row, so the readback also shows SQLCipher is the
linked engine. A keyed open then reads one page, so a wrong key fails with
`PoolsError::Key` inside `open`.

The `ConnectionFence` in `OpenConfig` tracks every connection opened under
it, and fences them when the process exits (spec §17.6, Connections at
Process Exit):
- It sets the fence's `exiting` flag. From then on, every open and every
  `GuardedConnection::lock` under the fence fails with
  `PoolsError::ProcessExiting` without running SQLCipher code, and a
  connection that drops or closes leaks instead of closing.
- It waits `EXIT_GRACE` for opens in flight and for each connection's lock.
- It interrupts every statement still running, and waits until `EXIT_LIMIT`
  in total.
- If a lock is still held then, it ends the process with `_exit(70)`.

SQLCipher's and libcrypto's exit teardown therefore never runs under a live
statement. On Linux, Android and Apple, `ConnectionFence::new` registers the
fence's exit handler with `__cxa_atexit`. An executable's `main` returns
`run_executable`, which builds the Tokio runtime and the fence, passes the
fence to the body, and fences it after the runtime has shut down. Windows
registers no handler, so there only the fence `run_executable` built is
fenced. A library that a host process loads, such as an SDK bridge,
constructs its fence with `ConnectionFence::new`. A fence enters its fenced
state only when the process is ending, because a fenced store's connections
leak and their keys stay in memory while the process continues.

A page-cache buffer that a process hands SQLite with
`sqlite3_config(SQLITE_CONFIG_PAGECACHE, ...)` before it starts reuses its
slots the same way. The configuration call above configures no buffer and so
discards a buffer configured before it; a buffer reaches SQLite only through
code that reconfigures SQLite after that call. Before it opens the caller's connection, every open runs
one page-writing statement on a throwaway in-memory connection whose page
size is 512 bytes, SQLite's smallest, closes it,
reads the `SQLITE_STATUS_PAGECACHE_USED` high-water mark with
`sqlite3_status64`, and fails with `PoolsError::PageCacheBufferUsed` unless it
is 0. The check precedes the caller's open because opening a connection already
checks a buffer slot out for the pager's scratch space, and its first statement
reads the database's pages into slots. SQLite asks a buffer only for blocks
of at least one page of the asking connection's page size, so the probe's
512-byte scratch page fits any slot that could serve any connection; a buffer
whose slots are smaller than 512 bytes passes and never holds a page. The throwaway connection is the one
SQLCipher connection exempt from these requirements and from the pragma: it
opens no database SCP stores data in and holds no data.

These checks and the readback read SQLite's state, so they hold only while no
code in the same process reconfigures SQLite, by any call. Its forms include
configuring a page count other than 0 with `SQLITE_CONFIG_PAGECACHE` after
the crate's configuration call, before SQLite starts or after
`sqlite3_shutdown`, after which every page cache allocates a bulk block
although the record is `SQLITE_OK`; installing a custom page cache with `SQLITE_CONFIG_PCACHE2` before SQLite
starts, which cannot be read back; replacing the allocator with
`SQLITE_CONFIG_MALLOC` after `sqlite3_shutdown`, after which freed blocks go
unwiped while the readback still returns `1`; resetting the
`SQLITE_STATUS_PAGECACHE_USED` high-water mark; and installing a page-cache
buffer or custom page cache after `sqlite3_shutdown`, between an open's
page-cache buffer check and its connection.

A second limit, of the recorded configuration result alone, is code in the
same process that starts SQLite on another thread while the configuration
call runs. SQLite reads the page count during its startup and marks itself
started only at the end of it, and `sqlite3_config` takes no lock, so a call
that lands in between returns `SQLITE_OK` and every page cache still
allocates a bulk block. Every open in this crate makes the call inside one
`OnceLock` and waits for it, so only code that starts the same copy of SQLite
without the call, such as a Swift host application's own SQLite calls, can be
that other thread.

`lookaside_use` reports a connection's
lookaside use, which is zero for a connection this crate opened.

This crate is one of the exceptions to the workspace-wide ban on unsafe code
that `.docs/standards/rust.md` §Safety Rules lists: its root sets
`#![deny(unsafe_code)]`, and the only unsafe blocks are its calls into SQLite's
C API, each with a `// SAFETY:` comment.
