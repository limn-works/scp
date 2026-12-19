# Cite a searchable name, never a line number

## What happened

The first draft of §27 of the attestations spec, `.docs/specs/27-attestations.md`, cited
source files and sibling artifacts 304 times, and every citation took the form
`` `path:NNN` ``. Nine days after that draft merged, 85 of its 227 distinct anchors named a
line holding different content than the line the author read: 66 of 150 unique
`crates/**.rs` anchors and 19 of 77 unique `.docs/**` anchors. One anchor for a five-field
struct declaration landed on a line inside a doc-comment example. One anchor supporting a
claim about a `ViolationStore` requirement landed on a blank line.

A later rewrite of §27 deleted the file paths from those citations and kept some of the line
numbers. The result read "the `scp-mls` crate and `:1654`": a line number with no file to
count it in. The same rewrite kept `` `.docs/planning-sessions/planning-session-02.md:637` ``,
and the quoted sentence sat at line 646 of that file.

## Why a line number decays

A line number records where a target sat in one file at one commit. Every insertion above
that line moves the target, and nothing in the repository re-points the citation when the
target moves. The citation keeps its confident form while it names the wrong line, so a
reader who follows it reads the wrong content and cannot tell that the citation broke.

An absent citation tells a reader to search. A broken citation tells a reader that the claim
rests on the text at that line, and the reader then judges the claim against the wrong
evidence.

A citation that decays this way turns a Consolidated statement, one that quotes a cited
artifact, into an assertion nobody can check. `AGENTS.md` calls text that appears grounded in
an artifact while it diverges from that artifact phantom provenance.

## The rule

Cite a name a reader can search for, and name the file that holds it:

- a symbol: `` `ScpCustodyViolationAttestation` in the `scp-protocol` crate ``
- a heading or a section number: `` §9.7.1 of the security spec (`.docs/specs/09-security-model.md`) ``
- a constant, a domain separator, or any other literal the target declares
- a verbatim quotation of the sentence the claim rests on, when the target carries no name

Never append `:NNN` to a path, and never write `#L123`. When the target carries no name,
quote it. A quotation survives every edit that leaves the quoted text unchanged, and an edit
that changes the quoted text is the edit a reader needs to notice.

`AGENTS.md` forbids a commit hash in a durable artifact, and a line number fails for the same
reason. Both encode a repository state that the next merge invalidates, and neither shows a
reader that it went stale.

## Evidence a reader can check

Pick any `` `path:NNN` `` citation in a durable artifact that merged some weeks ago, open the
file it names at the tip of `main`, and check whether line NNN still holds the content the
citation's sentence describes.
