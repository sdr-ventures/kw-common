#!/usr/bin/env python3
r"""Fail the build if any tracked file contains internal identifying information.

⚠️ RAW STRING, deliberately. This docstring quotes regexes and Windows paths, so `\U` (in
`\Users`), `\b`, `\w` and friends appear in it as text. Without the `r` prefix Python reads them
as escapes: `\Users` is a truncated `\UXXXXXXXX` and is a hard SyntaxError that stops the guard
from importing at all, and `\b` silently becomes a literal backspace character in the text.

WHY THIS EXISTS
    An internal IP, an appdata pool path or a personal address committed anywhere is PERMANENT:
    removing it in a later commit does not remove it, because it stays in the history and in
    whatever already mirrored the repo. Cleaning it up afterwards costs a full history rewrite
    and a force-push across every clone. This guard is what stops it coming back.

    ⛔ WHICH REPOSITORIES ARE PUBLIC — the answer here has now been wrong TWICE, in opposite
    directions, and both errors are the kind that get a guard switched off.

    The first generalized "public" across the whole fleet, including the images built from it.
    The second over-corrected: it said `unraid-templates` was the ONLY public repository. That
    was true when it was written and is not true now — `kw-common`, the repository this module
    ships from, is public as well, and it is the one that PUBLISHES this file to anyone who
    installs the library. Every other repository in the fleet is private (some of the GHCR
    *packages* are public too).

    (Neither false sentence is reproduced here. A correction that quotes the claim it is
    refuting leaves the claim greppable in the file, so the next reader — and any test asserting
    it is gone — finds it either way.)

    ⚠️ THE SIBLING REPOSITORIES ARE NOT NAMED ANYWHERE IN THIS FILE, and that is a rule rather
    than an omission. This module is inside the published wheel; an enumeration of the private
    repositories in it would be readable by anyone who installs the library. So the provenance
    comments below cite an issue as `consumer#NN` — the NUMBER is enough to find the discussion
    from inside the fleet, and the repository it belongs to is not disclosed outside it.

    ⚠️ Why a docstring error is worth this much space: this file is the fleet's shared guard, and
    a blanket claim of publicness is precisely the premise someone reasons FROM when they want to
    relax it — "this one is private, so the check does not really apply here". It does apply. A
    private repo is not a secret store: it is readable by every collaborator and every token with
    `repo` scope, it gets cloned onto laptops and CI runners, and making it public later — or
    forking it, or extracting it — publishes the whole history at once. The guard's value does
    not come from the repository's visibility, and stating a reason that only holds for public
    repositories hands the next reader an argument for ignoring it everywhere else.

⭐ THIS GUARD MATCHES SHAPES, NOT VALUES — AND THAT IS DELIBERATE.
    Every pattern below describes a CLASS of value (an RFC1918 address, a `/mnt/<pool>` path, a
    `.lan` host, a freemail address, a UUID). Not one of them names a real host, a real domain,
    a real address or a real person.

    The reason is that a denylist of REAL LITERALS cannot live in a public repo. Written out
    here, the codenames and the infra domain would be readable on GitHub code search forever —
    the guard would BE the leak, republishing in one greppable place exactly what it exists to
    remove. Worse, this is the one file a scan skips — it recognises its own source, see
    `_is_self` — so it could never catch itself doing it. Encoding the list (base64) was tried
    and is not a fix: it defeats a grep, but the values are still shipped, still decodable in one
    line, and still there.

    ⚠️ SO THIS GUARD IS NOT THE WHOLE CONTROL, AND MUST NOT BE TREATED AS ONE. It catches the
    shapes. The REAL-LITERAL check — the one that knows the actual host codenames, the actual
    infra domain and the operator's name — lives OUTSIDE every repo, in the project working
    directory, and is run against the staged tree before every push. A value that is real but
    shape-less (a bare codename such as a machine's pet name, with no domain or address around
    it) is invisible HERE and is caught THERE. Both layers are required; neither is sufficient.

WHAT COUNTS HERE
    RFC1918 and CGNAT addresses, unique-local and link-local IPv6 addresses, `*.ts.net` tailnet
    names, `.lan`/`.local` and RFC 8375 `.home.arpa` host names, Unraid `/mnt/<pool>` paths,
    freemail personal addresses, Windows profile paths, and bare UUIDs (Cloudflare Access policy
    ids, tenant ids and app ids all take that shape, and all identify the estate). Documentation
    ranges (RFC 5737, and RFC 3849's `2001:db8::/32` for IPv6) and `example.com`/`.example` are the
    ALLOWED way to write an address or a host in a doc, a comment, or a test.

    ⛔ A FINDING NAMES THE SHAPE, THE FILE AND THE LINE — NEVER THE MATCHED VALUE. Printing it would
    republish the value in every CI log, and a public repository's CI log is as public as its code.
    Every printed string also passes through `_ascii`, which redacts any shape left in a path, a
    revision range or the repository root.

    ⚠️ EVERY EXAMPLE IN THIS FILE IS SYNTHETIC — `.invalid` hosts (RFC 2606), out-of-range
    octets and reserved documentation ranges exercise the same patterns and leak nothing.

AUTO-RUN FILES
    Every scan also refuses, by path and whole content: `.github/setup.js`; a start-up hook in a
    Claude or Gemini settings file; a Cursor rule; a VS Code task that runs on folder open; a
    `uses:` of `deploy-pipeline-action`. One file is allowed by path and sha256 (`allow_files`).
    What it does not see is listed in docs/ADOPTION.md.

KNOWN LIMITS (state them; do not pretend to coverage)
    Line-based and literal: a value split across lines (implicit string concatenation, a YAML
    folded scalar) or encoded (base64, percent-encoding) is not detected. The guard raises the
    cost of an accidental leak; it is not a control against a determined one.

    Shape-based, per the note above: it cannot see a real value that has no recognisable shape.

    ⚠️ THE SPECIFIC GAPS, listed because three separate pattern comments said "stated in KNOWN
    LIMITS" while this section did not in fact state them. A cross-reference to a promise nobody
    kept is the same claim-inflation the guard exists to keep out:
      * `.lan`/`.local` with a TRAILING DOT (`the agent lives at host-a.lan.`, or the absolute-DNS
        `http://host-a.lan./mcp`) is NOT matched. The obvious repair `(?![\w-]|\.[\w-])` was tried
        and REVERTED: it false-fires on `settings.local.*`, `config.local.${ENV}` and `.gitignore`
        globs, which are ordinary clean lines. `<label>.local.` at a sentence end and
        `<label>.lan.` at a sentence end are the same string shape and no regex separates them,
        so this takes the fail-quiet side deliberately. Do not "fix" it.
      * A `.gitignore` glob ending immediately after the label — `*config.local*` — DOES fire, a
        real false positive (consumer#237). Rejecting a following `*` was tried and reverted: the
        Markdown emphasis `**<host>.lan**` and `*<host>.local*` is the same string, and that is a
        real host. Allow the literal in `.leakguard.json`. Pinned by a test.
      * IPv6 is matched for the two PRIVATE ranges only — unique-local `fc00::/7` and link-local
        `fe80::/10`, each as a full eight-group address or a `::`-elided one. Deprecated site-local
        `fec0::/10`, an IPv4-mapped tail (`::ffff:<v4>`, whose v4 half the IPv4 patterns judge on
        its own) and global unicast are not; a global address is the project-side guard's job, as
        a custom pool name is. The range bases written AS ranges (`fd00::/8`) are allowed.
        Two private spellings are MISSED, because the left bound that keeps the pattern off longer
        hex-and-colon runs cannot tell a `<word>:` prefix from one more hextet: an address straight
        after a colon (`--add-host db:<ula>`, SPF `ip6:<ula>`), and a six-hextet form ending in an
        embedded IPv4 (`<ula-prefix>:1:2:3:4:5:<v4>`, whose v4 half is judged alone).
      * THE TREE SCAN READS THE WORKTREE — except for a file with a `working-tree-encoding`
        attribute whose checkout is NUL-bearing, where it reads the INDEX blob (#31), so an
        unstaged edit to such a file is seen only once it is added. Otherwise that is still true
        — but it is no longer a GAP,
        because it is no longer the only thing the commit-time layer runs. `git add cfg.txt` while
        it holds a leak, then overwrite cfg.txt with a clean version and do not re-stage: the tree
        scan is honestly clean and the index — and so the commit — still carries the leak (issue
        #33). `--staged` is the scan that answers the index's question, and a consuming
        repository's `pre-commit` hook runs both. The two shapes tried and REMOVED before it stay
        recorded so they are not
        re-attempted: reading each staged blob made the hook take 78 s on a 1000-file worktree,
        and one `cat-file --batch` DESYNCHRONISED on a gitlink — `:<path>` on a submodule returns
        a COMMIT object whose body the parser must skip — mis-attributing one file's content to
        another and exiting 0 on a staged leak it never read. `--staged` is neither: it is
        `git diff --cached --unified=0` through the existing, well-tested `parse_diff`.
        ⚠️ WHAT REMAINS, stated rather than claimed away: `--staged` sees what the commit ADDS
        relative to HEAD. A leak already present in HEAD is not "staged" and is not reported by
        it — that is the tree scan's question, which is why both still run.
      * ⭐ WHAT A `SKIP_SUFFIXES` NAME BUYS, CLOSED to a narrower residual (#26, #27; consumer#98
        raised the original shape). The name is a HINT the content has to corroborate, and a NUL
        byte in git's own 8000-byte window is no longer enough corroboration on its own — it must
        ALSO fail a strict UTF-8 decode, because a NUL is itself a legal UTF-8 codepoint:
          (a) [#26, CLOSED to a narrower case] A NUL IN THE FIRST 8000 BYTES used to skip the
              whole file, in every scan, however much plain text followed — `deploy-notes.pdf` =
              `b"\x00\nsecret host <cgnat-addr> lives here\n..."` scanned clean in every mode
              while the identical bytes in `deploy.conf` were refused. That payload decodes as
              valid UTF-8 (the NUL is one), which is exactly what let a NAME earn a silent pass
              for it. The silent skip is now trusted only when the bytes ALSO fail a strict UTF-8
              decode — genuine binary noise (arbitrary high bytes, as a real PNG/ZIP/etc. is)
              still does; content that is valid UTF-8 despite the NUL falls through to (b)'s
              treatment instead. RESIDUAL, stated rather than implied: a leak straddling one
              INVALID UTF-8 byte (not the NUL itself) alongside an early NUL still corroborates
              the binary claim and is still skipped in silence — narrower than the original hole
              by a wide margin (it needs a non-ASCII, non-UTF-8 byte in the same file as the NUL,
              not just the NUL), but not zero. Closing it fully means either reading every asset's
              decodable runs (a false-red risk on files an operator cannot edit) or reporting
              every binary as "not cleared" (a red on every repository with an icon in it); both
              are their own behaviour change, so this one is stated rather than guessed at.
          (b) [#27, CLOSED] A NUL LATER (or an early NUL that falls through (a)'s strict-decode
              check) leaves the file scanned, with every LINE carrying a NUL BLANKED unread — a
              value sharing a line with a NUL is still cleared, unchanged. What closed: ALL THREE
              scans now disclose it the same way. The tree scan always said how many lines went
              unread ("PARTLY read"); the range and `--staged` scans used to blank the same line
              and say nothing, because a NUL-bearing added line and a path git refused outright
              shared one `unscannable` list with no way to tell them apart. `ParsedDiff` now
              carries them separately (`unscannable` vs. `partial`), and both scans print their
              own "PARTLY read" block — the SAME split `_reading` already applied for the tree
              scan (a hinted path's dropped line is disclosed, not silent; a NON-hinted path's is
              still fail-closed, per #242).
        A UTF-16 `.pdf` now falls under (b), not (a): UTF-16 of ASCII carries a NUL at byte 1
        inside the window, but every byte is under 0x80, so it decodes as valid UTF-8 (the same
        fact #242 is about) and (a)'s strict-decode check no longer trusts the name for it — it
        is blanked and disclosed like any other NUL-bearing content instead of skipped whole.
      * A CUSTOM Unraid pool name (`/mnt/tank`, `/mnt/nvme`) has no shape here — the pool list is
        a fixed set of stock names. Widening to `/mnt/[\w-]+/` would fire on ordinary container
        paths. Custom names are the project-side guard's job.
      * `@me.com` / `@mac.com` are deliberately absent from the freemail alternation: `me`
        collides with too much ordinary text.
      * Windows: UNC (`\\<host>\<share>`), drive-RELATIVE (`\Users\<name>`) and percent-encoded
        (`C:%5CUsers%5C…`) spellings are not matched. See the pattern comment for why each would
        cost more in false positives than it closes.

    `--range` reads each commit's diff against its FIRST parent. For an ordinary commit that is
    exactly "what this commit added". For a merge it is "everything the merged side brought in",
    which is redundant when those commits are themselves in the range and is the safe direction
    to be wrong in — a guard may re-scan, it may not skip. What it does NOT see is a value that
    was never added as a whole line by any commit in the range (the same line-based limit as
    above), or history OUTSIDE the range you hand it.

WHY --range EXISTS (the working-tree scan is not enough)
    Scanning the working tree answers "is the leak here NOW". Pushing publishes HISTORY. A value
    committed in one commit and deleted in the next is absent from the tree, passes the tree
    scan, and is still permanently readable at the earlier commit once the branch is on the
    remote — which is the expensive case this whole file exists to prevent. So the tree scan and
    the range scan answer two different questions and BOTH are run: the tree scan on every
    commit, the range scan on everything about to reach the remote.

    ⚠️ AND THE TREE SCAN IS BLIND TO A BRAND-NEW FILE. It reads `git ls-files`, which lists
    TRACKED files only, so a file not yet in the index is not scanned at all — it is not a hit,
    it is not "unreadable", it is simply absent from the run that prints "no internal info
    found". That is how a synthetic internal hostname once reached a public remote: the guard
    ran BEFORE `git add`, reported clean on a tree that did not yet contain the new file, and
    the very next commit published it. Two consequences, both load-bearing:
      1. ALWAYS run the tree scan AFTER `git add`, never before. The pre-commit hook is on the
         right side of that line by construction; a human running it by hand is not.
      2. The range scan does not care either way — it reads what each COMMIT added, and a new
         file's first commit adds every one of its lines. It is the layer that actually closes
         this, which is why it runs on the push path and in CI rather than only locally.

WHAT A SCAN LOOKS AT (five surfaces, not one)
    A push publishes a commit OBJECT, and every field of it is permanent. The scans read:
      * FILE CONTENT — the tracked worktree, the index, and the lines each commit adds;
      * FILE PATHS — a leak in a filename or a directory name is published on every file listing
        and in every clone, and was read by nothing at all until consumer#20;
      * COMMIT IDENTITY — author and committer name/email;
      * COMMIT MESSAGES — subject and body, rendered on every commit page (consumer#21 / #39);
      * ANNOTATED TAGS the push NAMES — the whole tag OBJECT, which carries the tag's name, its
        tagger and its message together. Scoped by the REF being pushed, not by what its commit
        reaches: a tag cut at an already-pushed commit is the ordinary release gesture and covers
        zero new commits, while a purely local scratch tag must not block a branch push that never
        sends it.
        ⚠️ A LIGHTWEIGHT tag has no object, so a leak that exists only as a ref NAME — a
        lightweight tag, or a branch called after a host — is read by NO layer. That is issue #49,
        and it is a deliberate revert rather than an omission; `refs_being_published` carries the
        reasoning and the three designs that failed.
    Three of the last four can be removed only by rewriting history, which is why they belong on
    the same push-path gate as a leaked line rather than in a checklist. A TAG is the exception —
    it is a ref, and `git tag -d` plus `git push --delete` clears it — but it is still published,
    and catching it before it goes out is still cheaper than after.

USAGE
    kw-leak-guard                      # scan tracked files, exit 1 on a hit
    kw-leak-guard --selftest           # prove the SHIPPED patterns still bite
    kw-leak-guard --staged             # scan the INDEX - what a commit would record
    kw-leak-guard --range origin/main..HEAD    # scan the COMMITS a push would publish
    kw-leak-guard --config <path>      # allowances from somewhere other than <repo>/.leakguard.json

    `python -m kw_common.leakguard ...` is identical and equally supported.

    As a pre-commit + pre-push hook: `kw-leak-guard --install-hooks` writes both into the
    repository's git directory (see the hooks section near the end of this file), and refuses
    while `core.hooksPath` is set to any value, empty included, so git does not run hooks from
    this repository's git directory. A hooks path inside the working tree is also a hook a
    checkout can remove (#17).

IF IT FIRES ON SOMETHING LEGITIMATE
    Add the exact literal to `allow_literals` in the SCANNED REPOSITORY's `.leakguard.json`, with
    the `why` the format requires. The file must be TRACKED — an untracked one is refused,
    precisely so that an allowance cannot govern a scan while being invisible to review.

    ⚠️ NOT by editing this file. It arrives from an installed package: an edit here is reverted by
    the next `pip install --upgrade`, and a repository that edits its installed copy has forked the
    guard, which is the failure the package exists to prevent. The allowances used to be a tail
    hand-edited into the bottom of this file, and that is exactly why seven copies of it drifted.

    Do not loosen a pattern, and do not look for a per-file skip: there is none to configure, and
    this file's whole value is that it cannot be satisfied by looking away. A configuration that
    stops any of this guard's own deny cases being caught — on any of the three surfaces — is
    REFUSED rather than applied.
"""

from __future__ import annotations

import bisect
import functools
import hashlib
import itertools
import json
import os
import re
import subprocess
import sys
import unicodedata
from collections.abc import Callable
from pathlib import Path
from typing import NamedTuple

# ⭐ THE PUBLIC SURFACE, and it is a semver contract now that this module ships in a package.
# Grouped by concern rather than alphabetised, because the grouping is the map: a consumer needs
# the CLI, or the configuration, or the scan.
#
# ⚠️ "NOT LISTED" MEANS "NOT PROMISED", NOT "PRIVATE". Plenty of public names are deliberately
# absent — `parse_diff`, `scan_added`, `commit_identity`, `scan_tags`, `staged_diff`, `parse_args`,
# `ParsedDiff` and the rest are the engine's internals, importable but free to change without a
# major bump. An earlier version of this comment said everything outside the list was `_`-prefixed,
# which was simply untrue.
#
# ⛔ `ALLOW_LITERALS` IS DELIBERATELY NOT EXPORTED. `apply_config` REBINDS it, so
# `from kw_common.leakguard import ALLOW_LITERALS` captures a snapshot that stops tracking the
# module the moment any scan configures itself — an exported name that cannot behave the way an
# importer would expect. Read the live value off the module (`leakguard.ALLOW_LITERALS`), or
# better, hold the `GuardConfig` you applied. `PATH_EXEMPT` is not exported either: it is an
# engine constant that only an edit to this file changes.
__all__ = [
    # the command line
    "main", "cli", "USAGE", "UsageError",
    # the configuration a repository injects
    "CONFIG_FILENAME", "GuardConfig", "DEFAULT_CONFIG", "ConfigError",
    "find_config", "load_config", "resolve_config", "parse_config", "apply_config",
    # the scan
    "PATTERNS", "compile_patterns", "compile_for", "scan_text", "scan_path", "scan_range",
    "selftest", "tracked_files", "repo_root",
    # the data a scan is shaped by
    "ALLOW_SPANS", "SKIP_SUFFIXES",
]

# --------------------------------------------------------------------------- the denylist
# SHAPES ONLY. See the module docstring: a real literal in this list would make this file the
# leak. Every entry MUST have at least one deny case in `_MUST_FAIL` and at least one near-miss
# in `_MUST_PASS` — a shape that looks like it and must NOT fire. What `selftest` actually
# enforces: it fails on a pattern with no deny case (nothing would then prove the pattern still
# bites), and it fails on any `_MUST_PASS` sample that trips (which is how a pattern widened
# until it matches ordinary text gets caught). It CANNOT check that a given pattern has a
# near-miss, because `_MUST_PASS` is a flat list with no pattern labels — that half is
# convention, and it is the half that catches widening, so add it with the pattern, not later.
PATTERNS: list[tuple[str, str]] = [
    # RFC1918. Left-bounded so a decimal doesn't trip it; the right bound must still reject a
    # 5th octet while ALLOWING a sentence-final period — `the host is <addr>.` is the most
    # natural way to write one in prose, and was invisible to an earlier `(?![\w.])`.
    ("private IPv4 (RFC1918)",
     (r"(?<![\w.])(?:10\.\d{1,3}\.\d{1,3}\.\d{1,3}"
      r"|192\.168\.\d{1,3}\.\d{1,3}"
      r"|172\.(?:1[6-9]|2\d|3[01])\.\d{1,3}\.\d{1,3})(?![\w]|\.\d)")),
    # Carrier-grade NAT 100.64.0.0/10 — the range Tailscale assigns from.
    ("cgnat address",
     r"(?<![\w.])100\.(?:6[4-9]|[7-9]\d|1[01]\d|12[0-7])\.\d{1,3}\.\d{1,3}(?![\w]|\.\d)"),
    # ⭐ THE IPv6 HALF OF THE TWO RANGES ABOVE (consumer#245): unique-local `fc00::/7` (the range a
    # home network and Tailscale's IPv6 addressing both draw from) and link-local `fe80::/10`
    # (whose EUI-64 tail is derived from a NIC's MAC). Global unicast is not a private shape and is
    # not matched; `2001:db8::/32` (RFC 3849) is the documented way to write an IPv6 example, the
    # same role RFC 5737 plays for IPv4.
    #
    # ⚠️ PRECISE BY GRAMMAR, NOT BY A LOOSE HEX-AND-COLON RUN. Hex-and-colon text is everywhere — a
    # timestamp, a MAC address (`fd:12:34:…`, two-digit groups), a `sha256:` digest, a YAML
    # `key: value` — so the first group must be a full FOUR-digit `fcXX`/`fdXX`/`fe8X`-`febX`, and
    # the address must be either all eight groups or carry the `::` elision. Bounded on `\w` and
    # `:` both sides, so it cannot start or stop inside a longer hex/colon run, and every
    # repetition is fixed-width, so it is linear (the backtracking test runs over it like every
    # other pattern). A zone index (`%eth0`) and a URL's `[…]`/`/48` sit outside the bound.
    ("private IPv6 (ULA / link-local)",
     r"(?<![\w:])(?:f[cd][0-9a-f]{2}|fe[89ab][0-9a-f])"
     r"(?:(?::[0-9a-f]{1,4}){7}"
     r"|(?::[0-9a-f]{1,4}){0,6}::(?:[0-9a-f]{1,4}(?::[0-9a-f]{1,4}){0,5})?)(?![\w:])"),
    # ⚠️ Left-bounded, and with `(?<![\w-])` specifically — NOT `(?<![\w.-])`.
    # `\b[\w-]+\.` was an instance of the unbounded-leading-class defect this file has been bitten
    # by three times: `-` is in the class but is not a word character, so `\b` held at every
    # hyphen, giving one restart per position. Measured on hyphenated input: 0.12/0.48/1.96/7.27 s
    # at 4k/8k/16k/32k. Not theoretical — base64url is exactly `[\w-]`, and a 128 KB token line
    # made a real `git push` take 2m06s. Bounded, the same input takes 0.0015 s.
    # Including `.` in the lookbehind would be the obvious copy-paste and it BREAKS the pattern:
    # a match must be able to start right after a dot, or `foo.bar.ts.net` stops being caught.
    ("tailnet name", r"(?<![\w-])[\w-]+\.ts\.net\b"),
    # Private/LAN search domains. The trailing `(?![\w.-])` is LOAD-BEARING and is not the `\b`
    # the other patterns use: `\b` matches before a `.`, so `[\w-]+\.local\b` fires on
    # `settings.local.json` / `config.local.yml` / `.claude/settings.local.json`, which exist in
    # ordinary repos and would redden CI on a file that leaks nothing. Requiring that NO further
    # label follows keeps the hostname reading (`http://nas-a.lan/`, `ping printer.local`) and
    # drops the filename one.
    #
    # ⚠️ `.internal` IS DELIBERATELY NOT IN THIS LIST, and re-adding it is a regression. ICANN
    # reserved `.internal` in 2024 precisely so it could be used freely, which made it the
    # conventional way to spell a SYNTHETIC host in a fixture — `db.internal` in a test config is
    # a placeholder, not an estate. Denying it produced a false positive on exactly that, and a
    # guard that fires on the approved placeholder convention is a guard people switch off. There
    # is a `_MUST_PASS` case pinning this. If an estate ever genuinely adopts `.internal`, it
    # belongs in the project-side real-literal guard, not here.
    #
    # ⛔ `*` IS NOT IN THE RIGHT BOUND; adding it was tried and REVERTED (consumer#237). It silenced
    # the `.gitignore` glob `*config.local*` — and equally the Markdown emphasis `*printer-b.local*`
    # and `**nas-a.lan**`, a real host in a README or a table cell. A glob and emphasis are the same
    # string, and content is the ONLY surface that catches a `.local` host, so the glob stays a
    # stated false positive (KNOWN LIMITS) with `allow_literals` as its remedy.
    ("private lan domain", r"(?<![\w-])[\w-]+\.(?:lan|local)(?![\w.-])"),
    # ⭐ RFC 8375's `home.arpa` (consumer#245) — the standards-track spelling of what `.lan` is by
    # convention, and what a home router hands out as its search domain. A LABEL must precede it,
    # so prose naming the zone itself (`RFC 8375 reserves home.arpa`) does not fire. The right
    # bound allows a following dot for the reason the path/message `.lan` bound does: no filename
    # convention ends in `.home.arpa`, so a sentence-final `<host>.home.arpa.` is a host.
    ("home network domain (RFC 8375)", r"(?<![\w-])[\w-]+\.home\.arpa(?![\w-])"),
    # Unraid share/pool roots. The PATH is what identifies an estate's storage layout; the bare
    # words are ordinary technical English (`__pycache__`, `--not --remotes`) and matching those
    # produced false failures, so this is anchored to `/mnt/`.
    #
    # ⚠️ A FIXED LIST OF STOCK NAMES, NOT `/mnt/<pool>`. `disk\d+` is here because
    # `/mnt/disk1`…`/mnt/diskN` are the canonical Unraid ARRAY mounts and the plural `disks` did
    # not cover them — a one-character-off gap that let the most ordinary array path through. A
    # CUSTOM pool name (`/mnt/tank`, `/mnt/nvme`) still has no shape here and is the project-side
    # guard's job; that limit is stated in KNOWN LIMITS rather than papered over by widening this
    # to `/mnt/[\w-]+/`, which would fire on ordinary container paths.
    ("unraid pool path", r"/mnt/(?:apps|user|cache|remotes|disks|disk\d+)\b"),
    # A personal address on a consumer mail provider. Shape, not a specific mailbox — the
    # operator's own address is a literal and lives in the project-side guard, not here.
    #
    # ⚠️ `proton(?:mail)?` and the legacy Microsoft/Google domains are NOT decoration. The old
    # alternation named `proton` and required a `.` straight after it, so `@protonmail.com` —
    # Proton's original and still-dominant domain — did NOT match while `@proton.me` did. Same
    # shape for Outlook: `@live.com` and `@msn.com` are the same mailboxes under older names, and
    # `@googlemail.com` is `@gmail.com`. A provider NAMED in the list whose main domain walks
    # through is a bug, not a scoping choice. `@me.com`/`@mac.com` are deliberately NOT here —
    # `me` collides with too much ordinary text — and that gap is stated in KNOWN LIMITS.
    # ⚠️ LEFT-BOUNDED with `(?<![\w.+-])`. Without it `[\w.+-]+@` can start at every position in a
    # run of word characters and rescan to the end of the line, so the cost is quadratic in line
    # length: measured at 0.10/0.41/1.62/6.34 s for 4k/8k/16k/32k characters, a clean 4x per
    # doubling. Bounded, 64k takes 0.005 s. The two forms are equivalent, not merely close: over
    # 60 014 strings they agreed on match/no-match in every case — the bound only pins where a
    # match may START, and any match that exists has a leftmost start that no `[\w.+-]` precedes.
    ("personal mail address",
     r"(?<![\w.+-])[\w.+-]+@(?:gmail|googlemail|outlook|live|msn|hotmail|yahoo|icloud"
     r"|proton(?:mail)?|aol)\."),
    # Any UUID. Cloudflare Access policy ids look like this, and so do tenant/app ids — all of
    # which identify the estate. A legitimate one (a fixture, a migration revision) is meant to
    # be added to the repository's `.leakguard.json` `allow_literals` deliberately — the injected
    # form of ALLOW_LITERALS — rather than waved through by a looser pattern.
    # ⚠️ Bounded on the HEX CLASS, not with `\b` and not with `(?<![\w-])`. `_` is a word
    # character, so `\b` does NOT hold after it and `app_id_11111111-2222-...` walked straight
    # through — `<KEY>_<uuid>` is an ordinary config idiom and was the likeliest way for one of
    # these to be written. `(?<![\w-])` is the opposite error: it is STRICTER than `\b` and
    # rejects that same case. What the bound actually needs to prevent is a UUID being read out
    # of a longer HEX run (a git sha, a hash), so exclude hex on both sides and nothing else.
    ("uuid (access policy / tenant id)",
     r"(?<![0-9a-f])[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}(?![0-9a-f])"),
    # A Windows profile path. The IDENTIFYING part is the account name in the third segment —
    # `C:\Users\<name>\…` names the operator, and an AppData path under it names their machine
    # layout as surely as `/mnt/user/…` names the array.
    #
    # ⛔ ANCHORED TO `Users`, NOT TO A DRIVE LETTER. `[A-Za-z]:\…` on its own fires on every
    # ordinary Windows path an instruction can contain — `C:\dev\<repo>`, `C:\Program Files\…`,
    # `D:\data\export.csv` — none of which identifies anybody. A guard that reddens on the
    # command it is telling you to run is one that gets switched off.
    #
    # ⚠️ THE PLACEHOLDER FORMS MUST PASS, and they do so structurally rather than by exception:
    # `<you>` and `%USERNAME%` contain characters outside `[\w.-]`, so the account-name segment
    # simply fails to match. The four Windows built-in profiles are excluded explicitly because
    # they ARE spelled with ordinary word characters and name no one.
    #
    # ⚠️ `(?:\\{1,2}|/)` because a path written INSIDE a string literal is escaped —
    # `"C:\\Users\\operator"` in JSON or Python source is the same leak as the bare form, and a
    # single-character separator class misses every one of them.
    #
    # ⚠️ THREE PREFIXES, not one. The same profile path is written three ways on this platform and
    # only the first was matched at first: the WSL view `/mnt/c/Users/<name>/…` (which also slips
    # `unraid pool path`, whose pool list is fixed) and the environment-variable form
    # `%SystemDrive%\Users\<name>` are the same leak in different clothes.
    #
    # ⚠️ `[\\/]+` FOR THE SEPARATOR — one class, both characters, any run length. This was got
    # wrong TWICE in the same place, each repair closing only the half in front of it:
    #   1. `\\{1,2}` capped backslashes at two, so `C:\\\Users\\\operator` (a JSON string inside a
    #      shell string) walked through.
    #   2. `(?:\\+|/)` fixed exactly that and left the forward-slash side at ONE, and forbade
    #      mixing — so `C://Users/operator`, `/mnt/c//Users/operator` and
    #      `file:///C://Users//operator` all walked through instead.
    # A separator is a RUN of either character; writing it as one class is the form that has no
    # remaining half. (Doubled slashes are not exotic: they come from naive path joining and from
    # `file://` URLs.)
    #
    # KNOWN LIMITS, stated rather than half-covered (all three are also in the module docstring):
    #   * a UNC path (`\\<host>\<share>`) names a host and is NOT matched. Its shape — two
    #     backslashes, a label, a backslash — is also an ordinary regex fragment (`"\\w\\d"`), so
    #     matching it false-fires on source code, and a false-red costs more than the gap.
    #   * the drive-RELATIVE form (`\Users\<name>`) is not matched, for the same reason: with no
    #     prefix to anchor on it fires inside ordinary escaped text.
    #   * percent-encoded separators (`C:%5CUsers%5Coperator`) are not matched — the same
    #     encoding limit the docstring already declares for base64 and percent-encoding.
    #
    # ⚠️ `runneradmin` IS IN THE EXCLUSION LIST FOR THE SAME REASON THE FOUR BUILT-INS ARE: it is
    # the GitHub-hosted Windows runner's account, it names nobody, and it turns up in ordinary CI
    # output — a workflow log, a stack trace, a commit message describing a CI fix. Once commit
    # MESSAGES became a scanned surface it produced a false red on exactly that
    # ("ci: fix path handling for C:\\Users\\runneradmin\\AppData\\Local\\Temp"), which is a red
    # nobody can clear without rewriting an already-reviewed commit. Same class as the built-ins,
    # same carve-out, one more spelling.
    #
    # ⚠️ `Administrator` IS THE FIFTH BUILT-IN, and it was missing (#11). It is the canonical
    # Windows Server account, it names no person, and it appears in ordinary operating
    # instructions and runbooks — the same class as `runneradmin`, added for the same reason. The
    # bound `(?![\w.-])` keeps it exact: `Administrator2` and `Administrators` are not built-ins
    # and still fire, which `_MUST_FAIL` pins.
    ("windows profile path",
     r"(?<![\w])(?:[A-Za-z]:|/mnt/[a-z]|%\w+%)[\\/]+Users[\\/]+"
     r"(?!(?:Public|Default|Default User|All Users|runneradmin|Administrator)(?![\w.-]))[\w.-]+"),
]

# ⭐⭐ THE DENYLIST ABOVE IS WRITTEN FOR FILE CONTENT, AND TWO OF THE FIVE SURFACES ARE NOT CONTENT.
# A repo-relative PATH and a free-prose COMMIT MESSAGE have different grammar from a line of code,
# and three of the patterns rely on bounds that only hold in the grammar they were written for.
# Applied verbatim they reddened trees that leak nothing — measured, all of these:
#
#   * `zshrc.local`, `vimrc.local`, `gitconfig.local`, `tmux.conf.local`, `Makefile.local`,
#     `packages/app.local/` — the standard machine-local-override convention. `private lan domain`
#     rejects a following LABEL (`settings.local.json` passes) but a `/` or end-of-string satisfies
#     its bound, which is exactly what a segment-terminal `.local` filename is. A dotfiles repo
#     became permanently red, and `git commit` was refused.
#   * `db/migrations/<uuid>.sql`, `test/fixtures/<uuid>.json`, `cassettes/<uuid>.yml` — a UUID
#     FILENAME is a naming convention. The pattern exists for a Cloudflare policy or tenant id,
#     which is a value written INSIDE a file, and the content scan still catches it there.
#   * `docs/mnt/user/notes.md` — a repo-relative path can never BE an absolute pool path. The
#     pattern can only match one directory deep, where it means a doc or fixture tree, not an
#     estate's storage layout.
#   * a commit message naming `config.local`, one citing `printer.local` as an mDNS example, one
#     quoting a fixture UUID. Worse than an ordinary false red: a message cannot be edited without
#     rewriting history, and a push is blocked over commits the pusher did not write.
#
# So each surface gets an explicit, documented override set. `None` REMOVES a pattern from that
# surface; a string REPLACES its regex. Nothing is loosened for file content, which is the surface
# the bounds were designed for and where they are correct.
#
# ⛔ THIS IS NOT A BLANKET SKIP, and the difference matters: every removal below is a pattern whose
# SHAPE cannot occur meaningfully on that surface, never a decision to look away from a place a
# leak can hide. The `.lan` half of `private lan domain` is KEPT on both surfaces, because
# `<host>.lan` has no filename convention behind it and is the exact shape the path scan exists
# for (`docs/<host>.lan/`, `<host>.lan.conf`).
_LAN_ONLY = r"(?<![\w-])[\w-]+\.lan(?![\w-])"

# ⭐ THE RIGHT BOUND IS `(?![\w-])`, DELIBERATELY WIDER THAN THE CONTENT PATTERN'S `(?![\w.-])`.
# Content must reject a following dot so `settings.local.json` passes; with `.local` gone there is
# nothing left for a following dot to protect, so allowing one CLOSES two cases the content
# pattern is documented to miss: the filename `<host>.lan.conf`, and the sentence-final
# `deployed from <host>.lan.` in a commit message.
PATH_PATTERN_OVERRIDES: dict[str, str | None] = {
    "private lan domain": _LAN_ONLY,
    "unraid pool path": None,
    "uuid (access policy / tenant id)": None,
}
# ⛔ AND THE POOL PATH IS LEFT-BOUNDED ON THIS SURFACE. The content pattern needs only a LEADING
# SLASH, which any nested repo-relative path supplies — so a commit message that merely NAMED one
# of the paths `_MUST_PASS_PATHS` blesses ("docs: add docs/mnt/user/notes.md") blocked the push,
# while the file and its filename both passed. That is the same defect corrected on the path
# surface, one dict down. Requiring that nothing path-like precede `/mnt/` keeps the real case —
# "moved appdata to /mnt/user/appdata/svc" — and drops the mention of a repo path.
# ⚠️ THE BOUND REJECTS `[\w.-]`, AND DELIBERATELY NOT `/`. Excluding `/` as well looked tidier and
# cost a real catch: `file:///mnt/user/...` and a bare `//mnt/user/...` are ABSOLUTE pool paths, and
# the character before them is a slash. What the bound is actually for is a path SEGMENT
# continuation — `docs/mnt/user/notes.md`, where the preceding character is a word character.
# (`host/mnt/user/...` is genuinely indistinguishable from `docs/mnt/user/...` and stays missed;
# that ambiguity is irreducible in text and is stated rather than papered over.)
_ABS_POOL_PATH = r"(?<![\w.-])/mnt/(?:apps|user|cache|remotes|disks|disk\d+)\b"

MESSAGE_PATTERN_OVERRIDES: dict[str, str | None] = {
    "private lan domain": _LAN_ONLY,
    "unraid pool path": _ABS_POOL_PATH,
    "uuid (access policy / tenant id)": None,
}

# ⚠️ WHAT THE OVERRIDES REMOVE, STATED IN FULL — because this file's own KNOWN LIMITS block exists
# precisely because three pattern comments once said "stated in KNOWN LIMITS" while that section
# did not in fact state them. Beyond the two whole patterns dropped from paths, `_LAN_ONLY` drops
# a THIRD thing on BOTH new surfaces: the `.local` half of `private lan domain`. So a genuine mDNS
# host — `printer-b.local` — is NOT caught in a filename, a directory name, a commit message or a
# tag. That is deliberate and it is not separable: `zshrc.local` and `printer-b.local` are the same
# string shape, and the corpora require the first to pass. It is caught in file CONTENT, which is
# where such a host is actually configured. Do not read the surviving LABEL as coverage.

# ⭐⭐ `ALLOW_LITERALS` BELOW IS THE ENTIRE CONFIGURATION SURFACE, AND IT DEFAULTS TO EMPTY.
#
# It used to be a hand-edited TAIL that each repository carried its own version of, which is
# exactly what made the guard un-shareable: a whole-file copy from upstream clobbered the tail,
# so every port either lost a repository's allowances or preserved them by hand and drifted. Now
# the engine ships in a package and the allowances are INJECTED from the SCANNED repository —
# see `resolve_config` and `CONFIG_FILENAME` further down.
#
# ⛔ THE DEFAULT ALLOWS NOTHING, AND THAT DIRECTION IS DELIBERATE. A repository with no config
# file gets the strictest possible scan, so a missing, misnamed or unreadable config can only
# ever make the guard louder. The opposite default — "ship the fleet's own allowances" — would
# mean an installed library silently permitting values in a repository that never asked for
# them, and a consumer would have to EDIT INSTALLED CODE to tighten it back up, which is the
# fork this package exists to prevent.

# Per-PATH exemptions for a single pattern, as (pattern label, path regex).
#
# ⛔⛔ AN ENGINE CONSTANT, NOT CONFIGURATION — a repository CANNOT set this. It was briefly
# settable from `.leakguard.json` and two different attempts to bound the regex were both
# fail-open, one round apart; `GuardConfig` records them. Changing it now takes an edit to this
# file, which is a reviewed change rather than a line of data.
#
# EMPTY HERE, AND THAT IS THE EXPECTED STATE for a shape-based denylist: every pattern above
# describes a value that has no business appearing anywhere in an ordinary repository, including
# in build output. The mechanism exists because the engine is shared with the project-side
# real-literal guard, which DOES need one — a scan for the operator's given name false-positives
# on the home-directory path baked into `__pycache__` bytecode. Keeping one engine and moving
# that difference into its own copy's data is what stops the two drifting into disagreeing about
# what a repository contains.
#
# ⚠️ This is a per-PATTERN, per-PATH carve-out and never a blanket file skip. A whole-file skip
# here would recreate the "satisfied by looking away" hole the docstring forbids, invisibly, for
# every consumer at once.
PATH_EXEMPT: tuple[tuple[str, str], ...] = ()

# Literals that LOOK like a hit but are allowed. Keep each one justified — the config format
# REQUIRES the justification, so "keep each one justified" is enforced rather than requested.
#
# ⚠️ Against THIS pattern set an allow-literal is INERT: the denylist here is shapes only, and
# no shape matches an owner path or a project name. It is live machinery for the project-side
# real-literal guard, which shares this engine and whose patterns a functional URL genuinely
# does trip. Stated so nobody reads an empty default as evidence the mechanism is unused, and
# so nobody reads a populated config as evidence it is exercised.
ALLOW_LITERALS: tuple[str, ...] = ()
# Auto-run files a repository wants, each as (path, sha256 of its content). See `apply_config`.
ALLOW_FILES: frozenset[tuple[str, str]] = frozenset()

# The documented ways to write an address or a host. A span here SUPPRESSES A HIT IT CONTAINS
# (see `scan_text`); it never deletes text and it never skips the line. Skipping the line meant
# one `.env.example` mention could hide a real leak sitting beside it, and `.example` matches
# `.env.example`, which appears in every repo's docs.
#
# ⛔ NO SPAN MAY CONSUME ANYTHING TO ITS LEFT. A span's only power is to suppress a hit it
# CONTAINS, so any text a span can grow over is text it can grant amnesty to. This entire file
# is the second half of a fix; the first half is `scan_text` no longer deleting these spans.
#
# THE BUG THIS CLOSES, exactly. The leading-label group `(?:[\w-]+\.)*` in front of
# `example\.(?:com|org|net)` was unbounded, so on `AGENT=<rfc1918-addr>.example.com` the span
# matched the WHOLE host — the address included — and the delete-then-match pass left `AGENT=`
# with nothing to find. Exit 0, "no internal info found". ONE suffix defeated EVERY dotted
# pattern at once: RFC1918, CGNAT, tailnet, UUID and freemail, plus `/mnt/user.example.com` for
# the pool path. Measured on this guard before the fix: 6 of 6 shapes walked through.
#
# ⚠️ TWO REPAIRS THAT LOOK SAFE AND ARE NOT (recorded by the sibling repo that tried both, so
# they are not re-attempted here):
#   1. Keeping the group but capping it — it still walks back over labels, just fewer.
#   2. "ONE label, bounded" (`[\w-]+\.example`) — `[\w-]` INCLUDES the hyphen, and a UUID is
#      hyphen-separated hex, i.e. exactly ONE `[\w-]` run. So `CF_APP=<uuid>.example` was still
#      swallowed, and the UUID pattern is precisely the one that exists for Cloudflare Access
#      policy and tenant ids.
# One DNS label is not one CHARACTER-CLASS run, and that gap is where both bugs lived.
#
# So NO entry carries a leading label at all. `your-domain.example` is permitted by matching the
# `.example` SUFFIX; the label in front is simply not part of the span.
#
# ⚠️ AND THE ALLOWLIST IS NOT INERT. This comment used to say these spans "suppress nothing
# whatsoever (no deny pattern can match INSIDE an RFC5737 address or an `example.*` suffix)" —
# which enumerates two of the three span families and silently omits the third: `.env[.q].local`
# contains a `private lan domain` match BY CONSTRUCTION, and suppression genuinely fires there.
# That false half is exactly what made an unbounded version of that span read as harmless. The
# same sentence appeared in `scan_text`'s docstring and was corrected there first; leaving the
# copy here is how a corrected claim un-corrects itself. Treat the carve-out as live machinery.
#
# `_MUST_FAIL_ADJACENT` pins the class, one case per label, and
# `test_no_permitted_span_overlaps_the_leak_in_any_curated_amnesty_case` asserts the invariant
# behind it — that no permitted span OVERLAPS the leak — over exactly those curated cases. Stated
# that precisely on purpose: it is not a proof over all possible inputs, and a comment claiming
# one would be the kind of unverified strength claim this file exists to keep out.
#
# ⚠️ The host spans are LEFT-BOUNDED, rather than leading with a bare `[\w.-]*` as this file used
# to. An unbounded leading `[\w.-]*` overlaps the `\.` that follows it AND can start at every
# position in a run of word characters, so the cost is quadratic in line length: 2 000 chars
# 0.06 s, 4 000 chars 0.21 s, 8 000 chars 0.84 s, 16 000 chars 3.40 s — a clean 4x per doubling.
# Bounded, 16 000 chars complete in 0.0005 s.
#
# (This paragraph used to add "and anchor each label with `(?:[\w-]+\.)*`", describing an
# "anchored body" that no longer exists anywhere in the file — the leading-label group was
# REMOVED entirely, which is what the block above says. A leftover half-sentence from a
# superseded design reads as a description of the current one; the surviving lesson is the LEFT
# BOUND, not the anchoring.)
#
# ⚠️ THE LEFT BOUND IS WHAT MATTERS, and it is easy to mis-attribute: adding `(?<![\w.-])` to the
# OLD flat body also makes it linear, so a "revert" that keeps the bound looks like evidence that
# the anchoring was pointless. It is not the same form. The rule to carry away is that any
# unbounded leading character class is quadratic.
#
# The anchored body is not match-for-match identical to the flat one: it REPORTS cases the flat
# form swallowed (the `<label>-example.tld` shape) and none in the other direction — so the
# change is strictly FAIL-CLOSED, which is the property that matters for a leak guard.
ALLOW_SPANS: tuple[str, ...] = (
    r"(?<![\w.-])192\.0\.2\.\d{1,3}",         # RFC5737 TEST-NET-1
    r"(?<![\w.-])198\.51\.100\.\d{1,3}",      # RFC5737 TEST-NET-2
    r"(?<![\w.-])203\.0\.113\.\d{1,3}",       # RFC5737 TEST-NET-3
    r"(?<![\w-])example\.(?:com|org|net)\b",  # example.com and friends, the token ITSELF
    r"\.example\b",                           # the `.example` SUFFIX, NOT the label before it
    r"\.env\.example\b",
    # `.env.local` is as universal as `.env.example` and is a FILENAME, not a `.local` host.
    # Without it `cp .env.local .env` is a standing false positive on an ordinary line.
    #
    # ⛔ THE MIDDLE SEGMENT IS AN ENUMERATION, NOT A CHARACTER CLASS — the same lesson as above,
    # learned twice more by the sibling repo that added this span:
    #   * `[\w-]+` here swallowed `.env.<uuid>.local` (hyphen-separated hex is one `[\w-]` run).
    #   * Capping it to `[\w-]{1,20}` fixed only the UUID and left the general case open:
    #     `.env.host-a.local` still hid a real `.local` LAN host, because a hostname label is
    #     SHORT. The cap treated the symptom (36 characters) instead of the property.
    # A dotenv qualifier is one of a small known set, so enumerate it. A qualifier OUTSIDE this
    # list is matched — a visible false positive with a documented escape hatch, which is the
    # right way round for a leak guard.
    # ⛔⛔ THE LEFT BOUND `(?<![\w-])` IS THE WHOLE SAFETY OF THIS ENTRY, and it was MISSING when
    # this span was first ported here. Without it the span starts at a bare `\.`, so it matches
    # the TAIL of a hostname as happily as a filename — and `nas-a.env.local` then contains the
    # `env.local` deny match, which containment duly suppressed. ALL TWELVE qualifier forms were
    # exploitable, the scan exited 0, and it masked a leak in COMMIT IDENTITY too:
    #     AGENT_URL=http://nas-a.env.local:9999/mcp        -> "no internal info found"
    # That is the amnesty class this whole file was rewritten to close, reintroduced in the one
    # span nobody re-checked. A span with no left bound can grow leftward over its neighbour; the
    # rule at the top of this block is not a style note.
    r"(?<![\w-])\.env(?:\.(?:local|development|staging|production|preview|test|dev|prod|ci|qa"
    r"|sandbox))?\.local\b",
    # ⭐ RFC 9562's NIL AND MAX UUIDs (#11) — the reserved placeholder convention for THAT shape,
    # exactly as the RFC 5737 ranges above are for an address and `example.com` is for a host.
    # All-zeroes and all-`f` identify nobody by construction, and they reach real repositories in
    # ordinary ways: a `DEFAULT_TENANT` sentinel, a `.csproj` `ProjectGuid`, a migration's seed
    # row. Bounded on the hex class on both sides, the same bound the deny pattern uses, so the
    # span can contain exactly the deny match and nothing beside it: one digit different
    # (`…-000000000001`) is outside the span and still fires, which `_MUST_FAIL` pins.
    r"(?<![0-9a-f])0{8}-0{4}-0{4}-0{4}-0{12}(?![0-9a-f])",
    r"(?<![0-9a-f])f{8}-f{4}-f{4}-f{4}-f{12}(?![0-9a-f])",
    # ⭐ THE IPv6 RANGE BASES WRITTEN AS RANGES — `fc00::/7`, `fd00::/8`, `fe80::/10` — which is how
    # documentation (this package's own included) names what the IPv6 pattern covers. A range base
    # with a prefix length identifies nobody. Only the all-zero base plus `/<len>`, left-bounded the
    # same way the deny pattern is: `fd00::1`, `fe80::1` and any real `/48` still fire.
    r"(?<![\w:])f(?:c00|d00|e80)::/\d{1,3}(?!\d)",
)

# Text-bearing formats are NEVER skipped — an SVG is XML and carries <title>/<desc>/href, and
# the leak an earlier batch removed was literally an icon URL inside one.
#
# ⭐ THIS IS A HINT ABOUT WHERE NOT TO WASTE A READ, NOT AN EXEMPTION (consumer#22). It was the
# latter, and a file named `deploy-notes.pdf` holding an ordinary ASCII runbook — a LAN host, an
# appdata path and an RFC1918 address, all in plain text — was therefore read by NEITHER scan and
# exited 0. Renaming a text file must not defeat a guard. What each scan does now:
#   * the tree scan asks `_binary_by_content` of the BYTES — git's own question, a NUL in the
#     first 8000 bytes — and only skips if they really are binary by that test;
#   * the range scan scans added lines regardless of suffix — git already refused a text diff for
#     anything it judged binary, which is the SAME test reached from what that scan can see.
# Two scans, one classification, so a file cannot be text to one and an asset to the other.
# What the list still earns, stated per scan rather than rounded up to "both". In the RANGE and
# `--staged` scans it stops a 100 MB `.png` being re-diffed with `--text`, and it stops an ordinary
# image being REPORTED as "unreadable, so not cleared". In the TREE scan it does neither: that scan
# reads every tracked file's bytes before deciding anything, so the suffix only chooses which
# QUESTION is asked of them (`_reading`: the window, then blank the NUL lines; or the #242 NUL
# refusal). Reading an asset in full on every tree scan is a real cost the suffix used to avoid; it
# is a slowdown, not a defect, and batching it is left as its own change rather than smuggled in.
SKIP_SUFFIXES = (".png", ".jpg", ".jpeg", ".ico", ".gif", ".pdf", ".zip", ".gz",
                 ".woff", ".woff2", ".ttf", ".db", ".sqlite")

# ⛔⛔ THERE IS NO `SELF_PATH` CONSTANT ANY MORE, AND ITS REMOVAL IS A SECURITY FIX.
#
# This file carries synthetic deny cases by design and so cannot scan itself; nothing else earns
# that exemption. It used to be spelled as a constant — `scripts/check_no_internal_info.py` —
# which was already known to be wrong in one direction (relocate the guard and the exemption
# lands on an unrelated file at the old path) and was patched by resolving `__file__` RELATIVE TO
# THE SCANNED ROOT, keeping the constant as a fallback.
#
# ⚠️ THE FALLBACK IS THE WHOLE BUG ONCE THE GUARD IS INSTALLED RATHER THAN VENDORED. An installed
# module lives in `site-packages`, which is not inside the repository being scanned, so
# `relative_to(root)` raises and the fallback fires — silently exempting whatever the scanned
# repository happens to keep at `scripts/check_no_internal_info.py`. That path is not a
# hypothetical: it is where every repository in this fleet kept its vendored copy, so the first
# consumer to install this package and delete its old script would have handed a permanent,
# invisible amnesty to any file that later took that name.
#
# So: the exemption follows THE FILE, and when the file is not inside the scanned repository at
# all, the PATH test grants nothing. `_self_rel_path` returns `None` for that case and every
# caller treats `None` as "no file is self"; the only other way a file is recognised is by being
# byte-identical to this module's own source — see `_is_self`.
#
# ⚠️ BOTH SCANS USE THIS, and they must agree. The range scan gets its paths from the
# `diff --git a/X b/X` header, which is already repo-relative and posix-separated — the same
# shape as the tree scan's `path.relative_to(root).as_posix()`. If the two disagreed about which
# single file is exempt, one of them would be lying about its coverage.
#
# ⚠️ A `SELF in name` match — which this file and its siblings used to do — is a different bug in
# the same family: it silently exempts any file whose name merely CONTAINS the guard's,
# `tests/test_check_no_internal_info.py` being the obvious one and
# `scripts/__pycache__/check_no_internal_info.cpython-312.pyc` being the one that actually bit —
# a tracked, binary, literal-bearing copy the scan skipped in silence. A `.pyc` is deliberately
# NOT in SKIP_SUFFIXES so it surfaces as unreadable-and-therefore-not-cleared instead.
#
# ⚠️ The project-side real-literal guard deliberately does NOT skip its own path. Scanning that
# file for real values is the check that keeps the shapes-only promise above honest, and a guard
# that skipped it could not perform that check.

_ALLOW_SPAN_RX = re.compile("|".join(ALLOW_SPANS), re.IGNORECASE)
_PATH_EXEMPT_RX: tuple[tuple[str, re.Pattern[str]], ...] = tuple(
    (label, re.compile(rx)) for label, rx in PATH_EXEMPT)

# ------------------------------------------------------ the configuration a consumer INJECTS

# ⭐⭐ THE FILE IS READ FROM THE REPOSITORY BEING SCANNED, NEVER FROM THE INSTALLED PACKAGE.
#
# That sentence is the whole design. Every repository in this fleet used to carry its own COPY of
# this engine with its allowances edited into the bottom of it, and the copies drifted: a fix made
# once upstream had to be re-ported by hand into each, and a whole-file port clobbered the local
# tail every time. An installed library cannot be edited — an edited install IS a fork, and a
# `pip install --upgrade` silently reverts it — so the allowances have to arrive from outside.
#
# JSON, not TOML: `tomllib` arrived in 3.11 and this package supports 3.10, so TOML would mean a
# third-party dependency for every consumer of every module here. That trade is not worth a
# nicer comment syntax, and the format carries its justifications in a required `why` field
# instead of in comments.
CONFIG_FILENAME = ".leakguard.json"

_CONFIG_EXAMPLE = """{
  "_note": "a key prefixed with `_` is a comment - the only spelling this scanner ignores",
  "allow_literals": [
    {"literal": "github.com/<owner>", "why": "functional: the clone URL of this repository"}
  ]
}"""


class ConfigError(Exception):
    """A configuration file this scanner will not act on.

    Its OWN exception type, separate from `UsageError`, because the two say different things to
    the operator: one means "you typed the command wrong", the other means "the file in your
    repository does not mean what you think it means". Both exit 2 — a scanner that cannot
    establish its own rules must not report on a repository at all.
    """


class GuardConfig(NamedTuple):
    """Everything a repository is allowed to say about how it is scanned: two exact allow-LISTS.

    `allow_literals` suppresses a hit that falls inside an EXACT literal — it cannot remove a
    pattern, widen one, or skip a file. `allow_files` accepts one auto-run file by path and exact
    content; the content rules still read it. Every entry is written down and justified.

    ⛔⛔ `path_exempt` WAS HERE AND WAS WITHDRAWN, and the reason is worth more than the feature.
    It let a repository excuse one named pattern on one path REGEX, and the question "is this
    regex narrow enough" turned out to have no honest answer:

      1. The first design measured the deny corpus with no path at all, so the exemption was never
         exercised by the check that was supposed to bound it. `{"path_regex": "."}` turned a
         pattern off across a whole tree, on the content and path surfaces, in all three scan
         modes, and the configuration was ACCEPTED.
      2. The second measured the corpus at a list of ordinary probe paths. That is a nine-name
         allowlist wearing the word "property": `\\.go$`, `^internal/`, `^terraform/` and twenty
         more were accepted and were total against a real repository, and a negative lookahead
         over the nine names turned a pattern off everywhere in one line. It ALSO refused the
         narrowest legitimate exemption there is — a single file — whenever that file was named
         `README.md` or `Dockerfile`, so it was inverted against its own stated purpose. And an
         accepted regex was unbounded: `^internal/(a+)+b$` did not finish in two minutes, in a
         module whose own rule is that nothing may hang.

    Two designs, both fail-open, one round apart. No acceptance criterion asked for it — what was
    asked for is an allow-LIST — so it is withdrawn rather than repaired a third time. `PATH_EXEMPT`
    remains an ENGINE-level constant, per-pattern and per-path, for the project-side guard that
    shares this engine; what a repository can no longer do is set it from data.
    """

    allow_literals: tuple[str, ...] = ()
    allow_files: tuple[tuple[str, str], ...] = ()     # (path, sha256) of auto-run files


DEFAULT_CONFIG = GuardConfig()


def _entries(raw: object, key: str) -> list[dict[str, object]]:
    """The list of objects under `key`, or an error saying exactly what was wrong with it."""
    if not isinstance(raw, list):
        raise ConfigError(f"{key!r} must be a list of objects, got {type(raw).__name__}")
    out: list[dict[str, object]] = []
    for i, entry in enumerate(raw):
        if not isinstance(entry, dict):
            raise ConfigError(
                f"{key}[{i}] must be an object, got {type(entry).__name__}. Every entry carries "
                f"its own justification:\n{_CONFIG_EXAMPLE}")
        out.append(entry)
    return out


def _field(entry: dict[str, object], key: str, where: str, allowed: tuple[str, ...]) -> str:
    """One required non-empty string field, with unknown keys refused rather than ignored.

    ⛔ AN UNKNOWN KEY IS AN ERROR, not something to skip past. A misspelled `path_rgex` would
    otherwise leave the entry meaning something the author did not write, and a leak guard whose
    configuration can be silently misread is a leak guard whose verdict cannot be trusted. Same
    reasoning as `compile_for` refusing an override that names no pattern.
    """
    unknown = sorted(set(entry) - set(allowed))
    if unknown:
        raise ConfigError(f"{where}: unknown key(s) {unknown}; expected {list(allowed)}")
    value = entry.get(key)
    if not isinstance(value, str) or not value.strip():
        raise ConfigError(f"{where}: {key!r} must be a non-empty string, got {value!r}")
    return value


def parse_config(text: str, where: str) -> GuardConfig:
    """A `GuardConfig` from the TEXT of a config file, validated strictly.

    ⚠️ EVERY REJECTION HERE FAILS THE SCAN. That is the safe direction: a config that cannot be
    understood must never be quietly replaced by "no config", because the difference between
    those two is invisible in the output and the operator would read a pass that was never
    measured against the rules they wrote.
    """
    try:
        raw = json.loads(text)
    except ValueError as exc:
        raise ConfigError(f"{where}: not valid JSON ({exc})") from None
    if not isinstance(raw, dict):
        raise ConfigError(f"{where}: the top level must be an object, got {type(raw).__name__}")
    # ⭐ A LEADING UNDERSCORE IS THE ONLY WAY TO WRITE A COMMENT, and it is deliberately the only
    # ignored spelling. JSON has no comments and this file has to explain itself somewhere, but
    # "ignore anything unrecognised" would swallow `allow_litrals` — a typo that silently drops a
    # repository's entire allow-list while the scan reports a confident pass. No key this scanner
    # reads begins with `_`, so the two cases cannot be confused.
    unknown = sorted(k for k in set(raw) - {"allow_literals", "allow_files"}
                     if not k.startswith("_"))
    if unknown:
        # ⭐ `path_exempt` GETS ITS OWN SENTENCE, because a repository that carried one is not
        # making a typo — it is meeting a withdrawn feature, and "unknown key" would send it
        # looking for a spelling mistake that is not there. See `GuardConfig` for why it went.
        withdrawn = ("\nNote: `path_exempt` was WITHDRAWN. Two designs for bounding its regex were "
                     "both fail-open (see GuardConfig); no acceptance criterion needed it, and it "
                     "is not coming back as data. `PATH_EXEMPT` remains an engine constant."
                     if "path_exempt" in unknown else "")
        raise ConfigError(
            f"{where}: unknown key(s) {unknown}. A key this scanner does not read is far more "
            f"likely to be a typo in one it does than a note to a human, and a silently ignored "
            f"rule is worse than no rule. For a note, prefix the key with `_`:"
            f"{withdrawn}\n{_CONFIG_EXAMPLE}")

    literals: list[str] = []
    for i, entry in enumerate(_entries(raw.get("allow_literals", []), "allow_literals")):
        where_i = f"{where}: allow_literals[{i}]"
        literal = _field(entry, "literal", where_i, ("literal", "why"))
        _field(entry, "why", where_i, ("literal", "why"))
        literals.append(literal)

    files: list[tuple[str, str]] = []
    keys = ("path", "sha256", "why")
    for i, entry in enumerate(_entries(raw.get("allow_files", []), "allow_files")):
        where_i = f"{where}: allow_files[{i}]"
        path, digest, _ = (_field(entry, key, where_i, keys) for key in keys)
        if not re.fullmatch(r"[0-9a-fA-F]{64}", digest):
            raise ConfigError(f"{where_i}: 'sha256' must be 64 hex characters")
        files.append((path, digest.lower()))

    return GuardConfig(tuple(literals), tuple(files))


def find_config(root: Path, explicit: str | None) -> Path | None:
    """The config file NAMED on the command line, validated. `None` when none was named.

    ⛔ AN EXPLICIT `--config` THAT DOES NOT EXIST IS AN ERROR. Falling back to discovery there
    would mean a typo'd path scans under rules the operator did not choose and reports a verdict
    they would read as authoritative.

    ⚠️ DISCOVERY IS NOT HERE ANY MORE — it is `resolve_config`, and it reads the INDEX rather than
    the filesystem. `root` is kept in the signature because a caller has it and a future explicit
    form may want to resolve relative to it; it is unused today, and saying so beats a reader
    wondering what it does.
    """
    if explicit is None:
        return None
    path = Path(explicit)
    if not path.is_file():
        raise ConfigError(f"--config {explicit!r}: no such file")
    return path


def load_config(path: Path | None) -> GuardConfig:
    """Read and validate a config file from the FILESYSTEM; `None` means "no file"."""
    if path is None:
        return DEFAULT_CONFIG
    try:
        text = path.read_text(encoding=_CONFIG_ENCODING)
    except OSError as exc:
        raise ConfigError(f"{path}: cannot be read ({exc})") from None
    except UnicodeDecodeError:
        raise ConfigError(f"{path}: is not UTF-8 text") from None
    return parse_config(text, str(path))


# ⚠️ `utf-8-sig`, NOT `utf-8`. It reads plain UTF-8 identically and additionally strips a BOM —
# which Windows PowerShell 5.1 writes by default from `Out-File`, and Notepad from "Save As
# UTF-8". Without it a semantically perfect config exits 2 on the workstation this fleet is
# operated from, which is a guard reddening correct work: the failure mode that gets a guard
# switched off.
_CONFIG_ENCODING = "utf-8-sig"


def resolve_config(root: Path, explicit: str | None) -> GuardConfig:
    """The configuration this scan runs under: the file NAMED, else the INDEX, else none.

    ⛔⛔ THE DISCOVERED CONFIG IS READ FROM THE INDEX, NOT FROM THE WORKTREE, and that is a change
    of KIND rather than one more patch. The previous version asked git whether the PATH was tracked
    and then read the FILE — two different questions about two different objects. They diverge, and
    a verification agent drove the divergence: `git update-index --skip-worktree .leakguard.json`
    leaves `git status` empty while the worktree copy — allowing a real address — governs every
    scan. A plain unstaged edit does the same with one ` M`.

    Patching that (compare the bytes, then handle `--assume-unchanged`, then …) is the infinite
    regress this module's own rules warn about: when the next round finds the same defect one step
    over, change what is being ASSERTED. So the bytes that govern the scan ARE the bytes in the
    index. There is no gap left to exploit, because there is no second copy: `--skip-worktree`
    cannot help, an unstaged edit has no effect, and "staged but not yet committed" stops being a
    hole and becomes the stated semantics — the index is exactly what a commit would record, which
    is the question `--staged` asks anyway.

    ⚠️ A FILE ON DISK THAT THE INDEX DOES NOT HAVE IS AN ERROR, not silence. Ignoring it would let
    an author write a config, see a clean scan, and believe their allowances applied when nothing
    of the kind happened.

    ⚠️ AND A DIVERGENCE IS ANNOUNCED. If the worktree copy differs from the index copy, the scan
    says which one it used. Reading the index is the safe choice, but a silent one would be its own
    small surprise — the operator edited a file and the guard ignored it.
    """
    named = find_config(root, explicit)
    if named is not None:
        return load_config(named)

    blob = staged_blob(root, CONFIG_FILENAME)
    on_disk = root / CONFIG_FILENAME
    if blob is None:
        if on_disk.is_file():
            # ⚠️ THE MESSAGE NAMES THE OTHER TWO WAYS TO GET HERE, because "the index has no such
            # file" is the common one and not the only one. `git cat-file :<path>` also refuses a
            # path with no STAGE-0 entry — an unmerged file mid-conflict — and the index lookup is
            # case-SENSITIVE while NTFS is not, so a mis-cased name exists on disk, shows up in
            # `git ls-files`, and misses here. All three fail closed; only the diagnosis differed,
            # and sending somebody to `git add` a file they already added is how a fail-closed
            # guard earns a reputation for lying.
            raise ConfigError(
                f"{on_disk} exists but the index has no stage-0 {CONFIG_FILENAME}, so it would "
                f"change what this scan allows while being invisible to everyone reviewing this "
                f"repository. Usually that means it is untracked: `git add {CONFIG_FILENAME}`. It "
                f"can also mean the file is mid-merge (resolve the conflict and stage it), or that "
                f"its name differs in CASE from the index entry, which git matches exactly. Or "
                f"delete it and pass `--config <path>` explicitly.")
        return DEFAULT_CONFIG
    try:
        text = blob.decode(_CONFIG_ENCODING)
    except UnicodeDecodeError:
        raise ConfigError(f"{CONFIG_FILENAME} (in the index): is not UTF-8 text") from None
    # ⚠️ IN A `try`, because this read exists only to print a courtesy note and must never be the
    # thing that ends a scan. It is the one read on this path with nothing to fall back on: a
    # permission problem, or a deletion racing the `is_file()`, would otherwise raise OSError out
    # of `main` as a traceback — against this module's own rule that a guard reports rather than
    # crashes. The index copy governs either way, so failing to read the worktree costs a note.
    try:
        diverged = on_disk.is_file() and _lf(on_disk.read_bytes()) != _lf(blob)
    except OSError:
        diverged = False
    if diverged:
        print(f"note: {CONFIG_FILENAME} differs from the index; this scan used the INDEX copy, "
              f"which is what a commit would record. `git add {CONFIG_FILENAME}` to use your edit.")
    return parse_config(text, f"{CONFIG_FILENAME} (as the index holds it)")


def apply_config(config: GuardConfig) -> None:
    """Install a config as the module's live allowances, and REFUSE one that guts the guard.

    ⛔⛔ THE REFUSAL IS THE POINT, and it is what makes injection safe. A repository could write
    `{"literal": "/mnt/user", ...}` — a real pool root, and a plausible thing to want to allow —
    and silence the pool-path pattern wherever it appears while CI stayed green and said "no
    internal info found". That is precisely the "guard switched off" outcome this module's
    docstring is written against, and moving the allowances into a file the consumer owns would
    otherwise have made it a one-line edit.

    ⚠️ THAT EXAMPLE IS MEASURED, and an earlier version of this docstring used one that is NOT.
    `{"literal": "192.168."}` looks like it would turn RFC1918 off and does nothing at all:
    suppression requires the permitted span to CONTAIN the whole match, and `192.168.` does not
    contain `192.168.77.77`. The config is accepted and the finding still reported. An example
    chosen by intuition rather than run is exactly the claim-inflation this file treats as a
    defect — and it was written after the correct answer had already been measured.

    So every configured allowance is measured against the deny corpus before it takes effect: if
    applying it stops a `_MUST_FAIL` case being caught, the config is rejected and the scan does
    not run. A repository may excuse things the corpus does not cover; it may not excuse the
    corpus itself.

    ⛔⛔ WHAT THIS CHECK IS AND IS NOT, stated flatly because two earlier versions of this
    paragraph overstated it and "cannot be bypassed" is the claim that never survives a round.

    THE CHECK IS CORPUS-SHAPED. It refuses a literal that stops one of the SAMPLES being caught,
    and the corpus is finite: 44 content samples across 10 labels, 9 paths, 8 messages. So
    `"/mnt/user"` is refused because a pool-path sample spells that pool — and `"/mnt/cache"`,
    `"/mnt/disk9"` and `"tailnet-acme.ts.net"` are ACCEPTED, because no sample spells those.
    Measured, all four.

    ⚠️ AND AN ACCEPTED LITERAL IS NOT NARROW. A permitted span suppresses any hit it CONTAINS, and
    the match for `unraid pool path` is exactly `/mnt/<pool>` — so allowing `"/mnt/cache"` silences
    that pool everywhere in the repository, on all three surfaces and in all three scan modes, not
    "one value at a time". The same holds for a tailnet name. An earlier version of this docstring
    said the single wide literal that turns a pattern off across a tree is what this check closes.
    It closes the ones the corpus happens to name. That is a real bound and a useful one — it is
    what makes the obvious off-switches fail loudly — but it is not the property the sentence
    claimed, and a repository author who believed it would draw exactly the wrong conclusion about
    what the format can do.

    So what actually stands between a repository and a self-inflicted blind spot is not this
    check: it is that every entry is an exact literal, written out, carrying a required
    justification, in a file read FROM THE INDEX — which is the visibility the old hand-edited
    engine tail never had. This check is the backstop that catches the careless case, not a proof
    of anything.
    """
    global ALLOW_LITERALS, ALLOW_FILES
    previous = ALLOW_LITERALS
    ALLOW_LITERALS = config.allow_literals
    defeated = _deny_cases_defeated(compile_patterns())
    if defeated:
        ALLOW_LITERALS = previous
        raise ConfigError(
            "this configuration DEFEATS the guard's own deny cases, so it is refused:\n  "
            + "\n  ".join(defeated)
            + "\nAn allowance may excuse a value the corpus does not cover; it may not excuse "
              "the corpus. Narrow the literal until the cases above are caught again.")
    ALLOW_FILES = frozenset(config.allow_files)


def _deny_cases_defeated(compiled: list[tuple[str, re.Pattern[str]]]) -> list[str]:
    """Which of the guard's own deny cases the live allowances stop catching.

    ⛔ ALL THREE SURFACES, because the allowances reach all three. `ALLOW_LITERALS` is applied by
    `_permitted_spans` inside `scan_text`, which the PATH and MESSAGE scans call too — so a check
    that measured only file CONTENT accepted a literal that defeated three of the engine's own
    path and message deny cases at once. Measured: `{"literal": "host-a.lan."}` was accepted, and
    the shipped `--selftest` then failed with two PATH cases and one MESSAGE case uncaught.

    ⚠️ THE CONTENT LOOP PASSES NO `rel_path`, and that is a consequence of withdrawing
    `path_exempt` rather than a return to the bug it once was. `scan_text` consults `_exempt` only
    when a path is given, and `PATH_EXEMPT` is an engine constant again — empty here, changeable
    only by editing the engine, which is a reviewed change — so no CONFIGURED value's effect
    depends on which path a sample is scanned at. An intermediate version ran the corpus at a list
    of "ordinary" probe paths to bound a configured exemption; that list was a nine-name allowlist,
    and `\\.go$` or `^internal/` sailed straight past it. `GuardConfig` records both failed designs.

    ⚠️ THE PATH LOOP DOES PASS ONE, through `scan_path`, so were `PATH_EXEMPT` ever repopulated by
    an engine edit the two loops would measure under different rules. Inert today, and written down
    so the asymmetry is not discovered by whoever repopulates it.

    Empty is the healthy answer.
    """
    defeated = []
    # CONTENT.
    for want_label, sample in list(_MUST_FAIL) + list(_MUST_FAIL_ADJACENT):
        if want_label not in {label for _, label, _ in scan_text(sample, compiled)}:
            defeated.append(f"{want_label}: {sample!r} is no longer caught")
    # PATHS — `scan_path` runs the path override set.
    for want_label, rel in _MUST_FAIL_PATHS:
        if want_label not in {label for label, _ in scan_path(rel)}:
            defeated.append(f"{want_label}: the PATH {rel!r} is no longer caught")
    # MESSAGES — a commit message has no path, so only `ALLOW_LITERALS` can reach it here.
    for want_label, msg in _MUST_FAIL_MESSAGES:
        if want_label not in {label for _, label, _ in scan_text(msg, list(message_patterns()))}:
            defeated.append(f"{want_label}: the MESSAGE {msg!r} is no longer caught")
    return defeated

# EVERY git call this makes is bounded — `tracked_files`, the per-commit diff and the fallback
# re-diff alike. A guard that can hang on the push path is the failure the no-silent-hangs
# directive forbids, and a wedged git is indistinguishable from a slow one. These are local
# operations with no network, so the risk is small but not nil: `git diff` can invoke a
# `.gitattributes` textconv filter that shells out. Generous enough that a large repository is
# never the reason it fires.
_GIT_TIMEOUT_S = 120


@functools.cache
def _self_rel_path(root: Path | None = None) -> str | None:
    """This file's OWN repo-relative path, or `None` when it is not in the scanned repository.

    ⚠️ RESOLVED, NEVER ASSUMED — and `None` is a real answer, not a failure. A constant here made
    the exemption land on whatever sits at that path rather than on this file: copy the guard to
    `tools/check_no_internal_info.py` and run it, and it scanned ITSELF (every synthetic deny case
    above became a finding) while exempting the unrelated file at `scripts/…` — the exemption on
    the one file that does not need it, and gone from the one that does.

    ⛔ AND THE CONSTANT AS A *FALLBACK* WAS WORSE, because it fires exactly when the guard is
    INSTALLED. `site-packages` is not inside the repository being scanned, so `relative_to` raises
    on every run of an installed guard and the fallback exempted whatever the scanned repository
    kept at the old vendored path. Returning `None` means an installed guard exempts NOTHING,
    which is the only safe answer: this file is not in that repository, so no file in it is this
    file.

    `root is None` — a caller with no repository context, which the range scan's helpers used to
    have — is the same answer for the same reason: without a root there is nothing to be relative
    to, and a guess is what created the hole.

    ⚡ CACHED: `_is_self` calls this once per tracked file, and each call makes two
    `Path.resolve()` syscalls — ~1.7 ms per file against ~0.8 us for a compare, so a large
    repository would pay seconds for an answer that cannot change during a run. (This used to name
    `_skipped` as the per-file caller. `_skipped` is not called by the tree scan at all; the
    caching is still right, the named caller was not.)
    """
    if root is None:
        return None
    try:
        return Path(__file__).resolve().relative_to(root.resolve()).as_posix()
    except (ValueError, OSError):
        return None


def _is_self(rel_path: str, root: Path | None = None, data: bytes | None = None) -> bool:
    """Is this the scanner's own source? The ONE file whose CONTENT no scan reads.

    ⛔ THE ONLY UNCONDITIONAL CONTENT EXEMPTION IN THIS FILE, and it is deliberately separate from
    the binary-suffix question now. They used to be one predicate (`_skipped`) answering two very
    different questions: "this file carries synthetic deny cases by design" versus "this file is
    probably an image, so reading it is pointless". The second is a GUESS FROM A FILENAME, and
    treating a guess as an exemption is what let an ASCII leak in a file named `.pdf` walk past
    both scans (consumer#22). One is a fact about a known path; the other is a prediction, and a
    prediction now has to be CHECKED against the bytes — see `_binary_by_content` and `_reading`.

    This exempts the file's CONTENT only. Its PATH is scanned like every other path (`scan_path`):
    renaming this guard to something that names the estate is a leak whatever the file contains.

    ⛔ `None` NEVER MATCHES. `_self_rel_path` returns `None` when this file is not inside the
    scanned repository — the ordinary case for an installed package — and the comparison below
    must therefore be against a real path or against nothing at all. Writing this as
    `rel_path == _self_rel_path(root) or DEFAULT` in any form re-introduces the amnesty the
    constant fallback used to hand out.

    ⭐⭐ `data` IS THE SECOND IDENTITY TEST, AND IT IS AN IDENTITY TEST — not a second exemption.
    An INSTALLED guard is not inside the repository it scans, so the path test cannot fire; but the
    repository that OWNS the engine has the engine's source as an ordinary tracked file, full of
    synthetic deny cases by design. Asking whether that file's BYTES are this module's own bytes
    answers "is this me" without naming a path, so nothing else in any repository can claim it:
    a file would have to be a byte-identical copy of this guard to be skipped, and this guard
    contains no real value. Change one character of it — append a real leak, say — and the bytes
    differ and it is scanned like anything else.

    ⚠️ WHY NOT A CONFIGURED PATH EXEMPTION INSTEAD. That was the first answer, and it was wrong in
    a way worth recording: excusing every pattern on the engine's own path is a whole-file skip
    written in data, so a REAL leak appended to that file passed — the exact blind spot the
    `SELF_PATH` constant used to leave, moved from code into config. An identity test cannot be
    widened by a config, cannot be pointed at another file, and needs nobody to keep it narrow.

    ⚠️ LINE ENDINGS ARE NORMALISED before the comparison. A checkout under `core.autocrlf=true`
    holds the same file with CRLF while an installed copy has LF; without normalisation the guard
    would fail to recognise its own source on exactly one platform, which is the "works on the
    machine that wrote it" class this file has been bitten by before.

    ⚠️ ONLY THE TREE SCAN PASSES `data`, because only the tree scan has the file's bytes. The range
    and staged scans see a diff, so a repository that VENDORS the engine and scans a range with an
    INSTALLED guard would still report its own corpus. That case does not arise here — this
    repository's CI runs an editable install, where the PATH test fires — and it is stated rather
    than left to be discovered.
    """
    self_path = _self_rel_path(root)
    if self_path is not None and rel_path == self_path:
        return True
    if data is None:
        return False
    own = _own_source_bytes()
    return own is not None and (data == own or _lf(data) == _own_source_lf())


def _lf(data: bytes) -> bytes:
    """CRLF-normalised, so "is this my own source" is not a question about the checkout's config."""
    return data.replace(b"\r\n", b"\n")


@functools.cache
def _own_source_lf() -> bytes | None:
    """`_lf` of this module's own bytes, computed once. It was recomputed over ~200 KB for EVERY
    tracked file the tree scan read — measured at 0.3 ms a file, which is a real fraction of a
    scan's time for a question whose answer never changes within a run."""
    own = _own_source_bytes()
    return None if own is None else _lf(own)


@functools.cache
def _own_source_bytes() -> bytes | None:
    """This module's own bytes, or `None` if they cannot be read.

    ⛔ `None` MEANS "EXEMPT NOTHING", like every other unanswerable question in this file. A guard
    that cannot read its own source must not therefore start skipping files.
    """
    try:
        return Path(__file__).resolve().read_bytes()
    except (OSError, NameError):
        return None


def _binary_suffix(rel_path: str) -> bool:
    """Does the NAME claim this is a binary asset? A HINT, never a verdict — see `_reading`."""
    return rel_path.lower().endswith(SKIP_SUFFIXES)


def _skipped(rel_path: str, root: Path | None = None) -> bool:
    """Files neither scan will REPORT AS UNREADABLE: declared binary assets, and this own source.

    ⚠️ WHAT THIS STILL DOES, AND WHAT IT NO LONGER DOES. It still answers "is it pointless to
    complain that this file could not be decoded" — a `.png` git serves as a binary diff, or a
    blob the range scan would otherwise re-diff byte by byte. It is NO LONGER the gate on whether
    CONTENT gets scanned: a skipped suffix whose bytes turn out to be text is now scanned by both
    scans (`_binary_by_content` in the tree scan; `scan_added` no longer filtering added lines by
    suffix). The suffix list stops the guard WASTING a read; it no longer stops it LOOKING at text.

    ⚠️ WHERE IT IS ACTUALLY CALLED, stated because the previous version of this docstring named the
    wrong callers and rested an argument on them. Its call sites are `resolve_unscannable` and
    `scan_added` — the RANGE scan and the `--staged` scan. **The tree scan does not call it at
    all**: it asks `_is_self` and `_binary_suffix` directly, because it holds the bytes and can ask
    the better question. So the read-avoidance above is real in `resolve_unscannable` (where it
    stops a 100 MB `.png` being re-diffed) and is NOT true of the tree scan, which reads every
    tracked file before deciding anything.

    `root` is threaded through the range scan for the same reason the tree scan resolves it: the
    self-exemption has to land on THIS file wherever the guard is run from.
    """
    return _binary_suffix(rel_path) or _is_self(rel_path, root)


# ⛔ 8000, BECAUSE THAT IS GIT'S OWN `buffer_is_binary` WINDOW. Not a tunable: a different number
# here means a file git serves as TEXT is skipped by the tree scan, or the reverse, and the two
# scans stop describing the same repository. What that costs was measured — see
# `_binary_by_content`.
_SNIFF_BYTES = 8000


def _binary_by_content(data: bytes) -> bool:
    """Would GIT call these bytes binary? A NUL byte within the first `_SNIFF_BYTES` — no more.

    ⭐ THIS IS THE HALF THAT MAKES `SKIP_SUFFIXES` SAFE (consumer#22). The suffix list used to be
    trusted outright, so `deploy-notes.pdf` holding an ordinary ASCII runbook — a LAN host, an
    appdata path and an RFC1918 address, all in plain text — was read by neither scan and exited
    0. Renaming a text file must not be a way to defeat a guard.

    ⛔⛔ THE WINDOW IS GIT'S OWN, AND MATCHING IT IS THE WHOLE POINT (consumer PR95, gate rounds 1
    and 3). The first version of this asked "is there a NUL ANYWHERE, or does it fail to decode",
    on the reasoning that a false "binary" verdict only costs a skipped file and so deserves the
    stricter test. Measured, that reasoning is backwards: it put the two scans into exactly the
    disagreement the suffix rule exists to prevent, with the TREE scan on the wrong side —

        late.pdf: 9,000+ bytes of ASCII with a CGNAT address on line 6, then one NUL at the end
        git diff --numstat  ->  text            (git: no NUL in the first 8000 bytes)
        --range / --staged  ->  exit 1, late.pdf:6 named
        tree scan           ->  exit 0, "1 tracked text files scanned", the leak not reported

    The pre-commit layer cleared a worktree with the value sitting in it, and the layer that runs
    most often was the one that missed. So this asks git's question, byte for byte: a file git
    will serve as text is read as text here, and what it then turns out to contain is decided by
    `_reading`, which is where the NUL-past-the-window case is handled rather than here.

    ⚠️ WHAT THIS ALONE DOES NOT CLOSE (#26 narrowed this further — see `_reading`, which asks a
    SECOND question before trusting this one for a hinted name): a NUL in the window is
    corroboration ONLY when the bytes also fail a strict UTF-8 decode. This function alone cannot
    tell `deploy-notes.pdf`'s planted leak (valid UTF-8 despite the NUL) from a real PNG (invalid
    UTF-8) — both return `True` here, on purpose, because THIS is git's own question and nothing
    more. `_reading` is where the two are told apart; a caller that skips a hinted file on this
    result alone, without also checking the strict decode, reopens #26. The residual that
    survives even that second check is written down in KNOWN LIMITS.
    """
    return b"\x00" in data[:_SNIFF_BYTES]


class Reading(NamedTuple):
    """What, if anything, of a file's bytes the tree scan will read.

    ⭐⭐ ONE DECISION FOR BOTH SOURCES OF A TRACKED FILE'S BYTES — the worktree, and the index when
    the worktree copy is gone. Both must answer the same questions in the same order: is the
    name's binary claim corroborated in git's window, does it decode, does it carry a NUL. The
    consumer that first shipped this window paid twice for two paths answering them differently —
    once when its tree scan and range scan disagreed about a `.pdf` past 8000 bytes, and once when
    its worktree read and its staged read disagreed about the same bytes. One function, so they
    cannot drift.

    `text` is what to scan (`None` if nothing); `unreadable` and `partial` are the disclosures the
    caller must print, because a file this could not fully read is one it cannot fully vouch for.
    """

    text: str | None
    unreadable: str | None
    partial: str | None


def _reading(rel: str, raw: bytes, *, absent_from_worktree: bool = False) -> Reading:
    """Decide what of `raw` is scannable, for the tracked file at `rel`. See `Reading`.

    `absent_from_worktree` says the bytes came from the INDEX (`staged_blob`), and every
    disclosure then says so: "wide.txt could not be read" and "wide.txt could not be read FROM THE
    INDEX, and the index is what the commit records" send the operator to different places.
    """
    where = " (absent from the worktree)" if absent_from_worktree else ""
    hinted = _binary_suffix(rel)
    # A name that CLAIMS binary is corroborated by a NUL in git's own window — but a NUL is
    # itself valid UTF-8 (U+0000), so that corroboration is satisfied by `\x00\nsecret host
    # <addr>...` just as readily as by a real PNG (issue #26). A STRICT decode tells them apart:
    # genuine binary noise (arbitrary high bytes) fails it; ASCII/UTF-8 text that merely carries
    # one stray NUL passes it. Only the first is trusted silently — the second falls through to
    # exactly the same blank-and-scan treatment as a NUL past the window, below.
    if hinted and _binary_by_content(raw):
        try:
            raw.decode("utf-8")
        except UnicodeDecodeError:
            return Reading(None, None, None)
    # ⭐ #28: EVERY PATH decodes with `errors="replace"`, not only a hinted one — matching how the
    # range/`--staged` scans have always read the same bytes (`_git` decodes with
    # `errors="replace"`). The old strict-then-refuse posture for a non-hinted path meant an
    # ordinary latin-1 runbook BLOCKED `git commit` while `git push` was green on the identical
    # bytes, and the only way past it was to rename the file to look like an asset. Cost: a
    # genuinely mis-encoded file is scanned with replacement characters instead of refused —
    # accepted, because replacement characters cannot create a false hit (every pattern is ASCII).
    text = raw.decode("utf-8", errors="replace")
    if "\x00" in text:
        if not hinted:
            # ⛔⛔ A SUCCESSFUL DECODE IS NOT PROOF IT IS TEXT (issue #242). BOM-less UTF-16LE of
            # ASCII is `A\x00G\x00E\x00…` — every byte under 0x80, so it IS valid UTF-8. The decode
            # succeeded, the content was NUL-separated so no pattern could match, and the file was
            # counted in the "scanned" total: the guard vouching for a file it had not read.
            return Reading(None, (f"{rel}{where} (contains a NUL byte, so it is not UTF-8 text - "
                                  f"BOM-less UTF-16/UTF-32 decodes as valid UTF-8 and would scan "
                                  f"as nothing)"), None)
        # ⛔ A NAME THAT CLAIMS BINARY IS NOT REFUSED FOR A NUL PAST THE WINDOW — it is read the
        # way the range scan reads the same file: the NUL-bearing lines BLANKED, the rest scanned.
        # Refusing it was a false red whose remedy named a suffix already in SKIP_SUFFIXES, and
        # skipping it whole (what this used to do) was the bypass in `_binary_by_content`'s
        # docstring. Blanked rather than removed, so a finding after a NUL line keeps its true
        # line number and both scans agree on it.
        lines = _lines(text)
        blanked = sum(1 for line in lines if "\x00" in line)
        return Reading("\n".join("" if "\x00" in line else line for line in lines), None,
                       f"{rel}{where} ({blanked} line(s) carried a NUL and were not read)")
    return Reading(text, None, None)


def gitlinks(root: Path) -> set[str]:
    """Repo-relative paths of SUBMODULE entries (git mode 160000).

    ⚠️ Asked of git rather than inferred from the filesystem, because the two states a gitlink can
    be in look like two DIFFERENT errors to a plain `read_text`: checked out it is a DIRECTORY
    (`IsADirectoryError` on POSIX, `PermissionError` on Windows), and in an ordinary clone without
    `--recurse-submodules` it does not exist at all (`FileNotFoundError`) — which is otherwise
    indistinguishable from the staged-but-deleted FILE that branch now exists to report. Without
    this, adding a submodule makes the repository permanently RED on a path whose contents are a
    different repository's business and are scanned by that repository's own guard.
    """
    return {path for path, mode in _index_modes(root).items() if mode.startswith("160000")}


def _index_modes(root: Path) -> dict[str, str]:
    """Repo-relative path -> git MODE for every index entry (`100644`, `100755`, `120000`,
    `160000`). See `_index_entries`."""
    return {path: mode for path, (mode, _) in _index_entries(root).items()}


def _index_entries(root: Path) -> dict[str, tuple[str, str]]:
    """Repo-relative path -> (git MODE, stage-0 object SHA), asked of `git ls-files -s` once.

    Shared by the submodule filter, the symlink branch of the tree scan and the batched read of
    staged-but-absent files, so all three read one listing rather than three. The SHA is `""` for
    an UNMERGED path (no stage-0 entry, so no single blob a commit would record) and for a key two
    entries share once decoded (see the loop).
    """
    out = subprocess.run(["git", "ls-files", "-s", "-z"], cwd=root, capture_output=True,
                         check=True, timeout=_GIT_TIMEOUT_S)
    entries: dict[str, tuple[str, str]] = {}
    for raw in out.stdout.split(b"\0"):
        if not raw:
            continue
        # ⛔ A DECODED KEY THAT TWO INDEX ENTRIES SHARE GETS NO SHA AND NO MODE. Decoded with
        # `errors="replace"`, two different byte paths (`a\xfe.txt`, `a\xff.txt`, or one of them
        # and a valid path holding U+FFFD) become ONE key: the batched read of an absent file
        # then scanned whichever blob was listed last under the other's name, and a gitlink mode
        # listed last made a leaking file look like a submodule. Either way a committed leak
        # exited 0. No SHA and no mode means the file is reported unreadable: fail closed. A
        # non-UTF-8 path that collides with nothing keeps both, so it is still read and scanned.
        entry = raw.decode("utf-8", errors="replace")
        meta, _, path = entry.partition("\t")
        mode, sha, stage = ([*meta.split(" "), "", ""])[:3]
        collided = stage == "0" and path in entries
        entries[path] = ("", "") if collided else (mode, sha if stage == "0" else "")
    return entries


def compile_patterns() -> list[tuple[str, re.Pattern[str]]]:
    """The denylist, compiled the ONE way the scan uses it.

    ⛔ EVERY CALLER MUST USE THIS — do not re-compile `PATTERNS` by hand. `main` used to inline
    `re.compile(rx, re.IGNORECASE)` and the test module inlined the identical line, so the tests
    held their OWN correct copy of the flags: dropping `re.IGNORECASE` from the shipped scan would
    leave every selftest case, the whole suite and CI green, while a real repository containing an
    uppercase LAN host, an uppercase UUID or a mixed-case freemail address scanned clean and
    exited 0. Uppercase GUIDs turn up routinely in Windows contexts (WMI hardware UUIDs, registry
    CLSID keys), so that is ordinary input rather than an exotic one. A single definition means
    the tests exercise what ships.
    """
    return [(label, re.compile(rx, re.IGNORECASE)) for label, rx in PATTERNS]


def compile_for(overrides: dict[str, str | None]) -> list[tuple[str, re.Pattern[str]]]:
    """`compile_patterns()` with a surface's overrides applied — see PATH_PATTERN_OVERRIDES.

    ⛔ DERIVED FROM `PATTERNS`, never a second hand-written list. A parallel copy would drift the
    moment a pattern is added, and the drift would be SILENT and in the fail-open direction: the
    new pattern would simply never reach the path or message surface. Deriving it means a pattern
    added tomorrow applies everywhere unless someone writes down an override and says why.

    ⚠️ AN OVERRIDE KEY THAT NAMES NO PATTERN IS AN ERROR, not a no-op. A renamed label would
    otherwise leave the override silently inert — the content bound would come back on a surface
    it was measured to false-red, and nothing would say so.
    """
    known = {label for label, _ in PATTERNS}
    unknown = set(overrides) - known
    if unknown:
        raise ValueError(
            f"override(s) naming no pattern: {sorted(unknown)} - a renamed label would leave the "
            f"override inert, so this is an error rather than a silent no-op")
    # ⛔ AN EMPTY STRING IS THE SAME SILENT INERTNESS, one step further in. `"" or rx` falls back
    # to the CONTENT pattern, so spelling an override `""` — a plausible way to write "disable
    # this" — quietly restored the exact bound the surface was measured to false-red on, and
    # nothing said so. Use `None` to remove a pattern; there is no third meaning.
    empty = sorted(k for k, v in overrides.items() if v is not None and not v)
    if empty:
        raise ValueError(
            f"empty override(s) for {empty} - an empty pattern silently falls back to the content "
            f"one. Use None to REMOVE a pattern from this surface")
    return [(label, re.compile(overrides.get(label, rx) or rx, re.IGNORECASE))
            for label, rx in PATTERNS if overrides.get(label, rx) is not None]


def _exempt(label: str, rel_path: str) -> bool:
    """Is this PATTERN excused on this PATH? See PATH_EXEMPT — normally nothing is."""
    return any(lb == label and rx.search(rel_path) for lb, rx in _PATH_EXEMPT_RX)


def _ascii(s: str, strict: bool = False) -> str:
    """A form safe to `print` from a git hook.

    ⚠️ STDOUT IS A PIPE THERE, so Python falls back to the locale encoding (cp1252 on these
    workstations) and a non-ASCII character raises UnicodeEncodeError mid-verdict. The file's own
    rule is "ASCII ONLY in anything PRINTED" — but that was applied to the hand-written messages
    and not to the interpolated PATHS, so one tracked file with an accented or CJK name crashed
    the scan just as it was listing the finding. Exit stayed 1, so it failed closed; the operator
    simply never got to see WHICH file leaked.

    ⛔⛔ AND IT NEVER PRINTS A MATCHED LITERAL. A finding names the SHAPE, the file and the line —
    the value itself would otherwise be republished in every CI log, and a public repository's CI
    log is as public as its code. The finding strings no longer carry the match, but a PATH, a
    revision range or the repository root can itself carry one (a `<path>` finding IS a path with
    a leak in it), so every printed string is redacted here, at the one place they all pass
    through: each span any content or path pattern matches becomes `<its label>`. Over-redaction
    is harmless; it ignores the allow-lists on purpose.

    `strict=True` is for text an OPERATOR typed (a revision range, a ref or remote name): it also
    redacts a shape the patterns' boundaries would refuse because it abuts `..`, `_`, `:` or a
    digit. See `_redact_shapes`.
    """
    s = _redact_shapes(s, strict)
    # A path may now carry a raw control byte (a decoded C-quoted name): escape every one but
    # the newline the multi-line messages use, so ESC or CR cannot rewrite a finding line.
    s = re.sub(r"[\x00-\x09\x0b-\x1f\x7f]", lambda m: f"\\x{ord(m.group()):02x}", s)
    return s.encode("ascii", "backslashreplace").decode("ascii")


# Operator-typed text longer than this is withheld whole when it cannot be checked exhaustively.
_STRICT_MAX = 200
# ...and so is a whole string, because the cost is per word and a long one has many.
_STRICT_TOTAL_MAX = 4000


def _redact_shapes(s: str, strict: bool = False) -> str:
    r"""`s` with every shape span replaced by `<its label>`.

    The patterns' own boundaries (`(?<![\d.])`, `(?<![\w:])`, `(?![\w])`) exist so a shape is not
    read out of the middle of a longer token, and they are RIGHT for scanning. For PRINTING
    OPERATOR-TYPED TEXT they are wrong: a revision range like `main..<addr>` or `ref:<ipv6>` or
    `<addr>_tail` has the shape butted against a character the boundary refuses, and was echoed
    intact. `strict` therefore asks of EVERY substring whether a pattern matches it whole, as if it
    stood alone. That over-redacts the tail of a longer token, which is harmless in a message and
    the safe direction for a leak guard. It is quadratic, so it is for the few operator strings
    only, run word by word; a word too long to check is withheld outright.
    """
    spans: list[tuple[int, int, str]] = []
    pats = _redaction_patterns()
    for label, rx in pats:
        spans.extend((m.start(), m.end(), label) for m in rx.finditer(s))
    if strict:
        if len(s) > _STRICT_TOTAL_MAX:
            return f"<{len(s)} characters withheld: too long to check for shapes>"
        # Per whitespace-delimited word: no shape contains whitespace, and a whole message would
        # make the quadratic check unaffordable. A single word too long to check is withheld.
        for word in re.finditer(r"\S+", s):
            lo = word.start()
            text = word.group()
            if len(text) > _STRICT_MAX:
                note = f"{len(text)} characters withheld: too long to check"
                spans.append((lo, word.end(), note))
                continue
            for label, rx in pats:
                for i in range(len(text)):
                    for j in range(i + 1, len(text) + 1):
                        if rx.fullmatch(text[i:j]):
                            spans.append((lo + i, lo + j, label))
    out: list[str] = []
    pos = 0
    for a, b, label in sorted(spans, key=lambda t: (t[0], -t[1])):
        if a < pos:
            pos = max(pos, b)  # overlaps the previous span: it swallows the tail
            continue
        out.append(s[pos:a])
        out.append(f"<{label}>")
        pos = b
    out.append(s[pos:])
    return "".join(out)


@functools.cache
def _redaction_patterns() -> tuple[tuple[str, re.Pattern[str]], ...]:
    """Content patterns first, then the PATH set (its looser `.lan` bound), for `_ascii`."""
    return (*compile_patterns(), *path_patterns())


def tracked_files(root: Path) -> list[Path]:
    """Every tracked path, DEDUPLICATED.

    `git ls-files -z` lists an unmerged (conflicted) path once per index stage, so a file in a
    conflict was scanned two or three times and every finding in it printed as many times — which
    reads as several separate leaks. `dict.fromkeys` keeps first-seen order.
    """
    out = subprocess.run(["git", "ls-files", "-z"], cwd=root, capture_output=True,
                         check=True, timeout=_GIT_TIMEOUT_S)
    # `errors="replace"`, matching `gitlinks` and `_git`. This decode was STRICT while both its
    # peers were lenient, so a tracked path that is not valid UTF-8 — ordinary on Linux, where a
    # filename is bytes — crashed the scan with a traceback instead of producing a verdict.
    seen = dict.fromkeys(p for p in out.stdout.decode("utf-8", errors="replace").split("\0") if p)
    return [root / p for p in seen]


def _permitted_spans(line: str) -> list[tuple[int, int]]:
    """(start, end) of every span on this line that is allowed to look like a hit."""
    spans = [m.span() for m in _ALLOW_SPAN_RX.finditer(line)]
    for lit in ALLOW_LITERALS:
        start = line.find(lit)
        while start != -1:
            spans.append((start, start + len(lit)))
            start = line.find(lit, start + 1)
    return spans


def _containment_index(spans: list[tuple[int, int]]) -> tuple[list[int], list[int]]:
    """Sorted starts plus a running maximum of the ends, for O(log n) containment queries.

    ⚠️ SPANS ARE NOT MERGED, and that is deliberate. Merging overlapping spans into one wider
    interval would let TWO permitted tokens jointly cover a leak that NEITHER of them contains —
    a fresh amnesty hole opened in the name of speed. Containment must always be satisfied by a
    SINGLE span, so the query stays "is there one span with start <= match.start AND end >=
    match.end", which the running maximum answers exactly.
    """
    ordered = sorted(spans)
    starts = [s for s, _ in ordered]
    best: list[int] = []
    run = -1
    for _, end in ordered:
        run = max(run, end)
        best.append(run)
    return starts, best


def _contained(starts: list[int], best: list[int], lo: int, hi: int) -> bool:
    """Is [lo, hi) entirely inside at least one permitted span?"""
    i = bisect.bisect_right(starts, lo) - 1
    return i >= 0 and best[i] >= hi


# ⛔ `_neutralize` — which DELETED the permitted spans from a line so the remainder could be
# matched — used to live here and is deliberately GONE. It WAS the amnesty bug: deletion is what
# let a permitted token consume its neighbours, because whatever a span could grow over, it could
# erase. Do not reintroduce a delete-then-match pass, and do not keep one "so the allowlist can be
# inspected directly" — the sibling repo kept exactly that and it was dead code carrying the shape
# of the defect in a safety-critical file. What replaced its one test is
# `test_a_permitted_span_still_suppresses_what_it_actually_contains`, which pins the containment
# rule itself.


def _lines(text: str) -> list[str]:
    r"""Split text into lines the way GIT does — on `\n`, and on nothing else.

    ⛔⛔ NEVER `str.splitlines()` HERE. Python splits on NINE more characters than git does —
    `\r`, `\x0b`, `\x0c`, `\x1c`, `\x1d`, `\x1e`, ``, ` `, ` ` — and git treats
    every one of them as ordinary CONTENT inside a diff line. In `parse_diff` that was a
    FAIL-OPEN, not a cosmetic difference:

        an added line `+harmless\rAGENT=<rfc1918-addr>` arrives from git as ONE line. `splitlines`
        cut it into `+harmless` and `AGENT=<rfc1918-addr>` — and the remainder no longer starts
        with `+`, so it fell past the added-line branch and was DROPPED. Not scanned, not
        reported, not counted: both scans exited 0 with the value still recoverable from history.

    Reachable by accident, not just by intent: any file with mixed line endings carries `\r`, and
    `\x0c` (form feed) is an ordinary page-break character in real source.

    It also let file CONTENT forge a `diff --git` header — the one branch that is checked
    unconditionally, because in git's real grammar a content line always carries a `+`/`-`/space
    prefix and so can never look like one. A forged header re-attributed the following lines to
    any path the attacker chose, INCLUDING this guard's own path, which is the single file both
    scans skip. That is the self-exemption theft #241 exists to close, reached by a different
    route.

    ⚠️ SHARED BY BOTH SCANS ON PURPOSE. `scan_text` had the same call. There it was not a bypass —
    every fragment still got scanned — but it made the two scans disagree about what line a
    finding is ON, and a guard whose two halves count lines differently is telling one of them
    wrong. One definition, so they cannot drift apart again.
    """
    return text.split("\n")


def scan_text(text: str, compiled: list[tuple[str, re.Pattern[str]]],
              rel_path: str = "") -> list[tuple[int, str, str]]:
    """(line number, label, matched text) for every hit in `text`.

    ⭐ MATCH FIRST, THEN SUPPRESS ONLY WHAT IS FULLY CONTAINED IN A PERMITTED SPAN. This is
    deliberately NOT the "delete the allowed spans, then match the remainder" form this guard used
    to have, because that form is FAIL-OPEN and was demonstrated to be so on this very file: with
    the old unbounded leading-label group, `AGENT=<rfc1918-addr>.example.com` had the whole host
    deleted and scanned CLEAN, and 6 of the 7 shapes fell to the same one-suffix trick.

    Containment is the property that actually expresses the intent. A documented RFC5737 address
    or an `example.com` host may not itself be reported; it may NOT grant amnesty to anything
    outside its own extent. A hit that merely TOUCHES a permitted span still counts.

    `rel_path` is only consulted for PATH_EXEMPT and defaults to "" so the function stays callable
    on a bare string — which is what `selftest` and most of the tests do.

    ⚠️ THE ALLOWLIST IS NOT INERT, and an earlier version of this docstring claimed it was ("no
    deny pattern can match inside an RFC5737 address or an `example.*` suffix"). That enumerated
    two of the three span families and quietly omitted the third: `.env[.<qualifier>].local`
    CONTAINS a `private lan domain` match by construction, so suppression genuinely fires there.
    The false half of that claim is exactly what made an unbounded version of that span look
    harmless. The carve-out is exercised; treat it as live machinery, not decoration.

    ⚡ The containment query is indexed (`_containment_index`) rather than a linear scan over the
    spans. The naive form is O(matches x spans) per pattern, and a single 176 KB minified line
    dense with permitted tokens took 31 s — on the push path, which is the hang this guard's own
    no-silent-hangs rule forbids.
    """
    hits: list[tuple[int, str, str]] = []
    # ⚡ THE PATH EXEMPTION IS A PROPERTY OF THE FILE, NOT OF THE LINE — asked once here rather
    # than once per (line × pattern), which is where it was: ~150,000 calls answering a constant
    # on a tree scan of this repository, about a sixth of the scan's time (measured). Same
    # answer, same order, one evaluation.
    active = [(label, rx) for label, rx in compiled
              if not (rel_path and _exempt(label, rel_path))]
    for lineno, line in enumerate(_lines(text), start=1):
        permitted = _permitted_spans(line)
        starts, best = _containment_index(permitted) if permitted else ([], [])
        for label, rx in active:
            if not permitted:
                # ⚡ THE ORDINARY CASE — no allowlist token on this line, so nothing can be
                # suppressed and the first match is the answer. Kept as its own branch because the
                # general path below is O(matches x spans): with `finditer` no longer stopping at
                # the first match, a line of many suppressible matches goes quadratic. Real lines
                # almost never carry a permitted token, so this branch is what actually runs.
                m = rx.search(line)
                if m:
                    hits.append((lineno, label, m.group(0)))
                continue
            for m in rx.finditer(line):
                if _contained(starts, best, m.start(), m.end()):
                    continue  # entirely inside something the allowlist permits
                hits.append((lineno, label, m.group(0)))
                break
    return hits


@functools.cache
def path_patterns() -> tuple[tuple[str, re.Pattern[str]], ...]:
    """The denylist as it applies to a PATH. See PATH_PATTERN_OVERRIDES for why it differs."""
    return tuple(compile_for(PATH_PATTERN_OVERRIDES))


@functools.cache
def message_patterns() -> tuple[tuple[str, re.Pattern[str]], ...]:
    """The denylist as it applies to a commit MESSAGE or a TAG object."""
    return tuple(compile_for(MESSAGE_PATTERN_OVERRIDES))


def scan_path(rel_path: str) -> list[tuple[str, str]]:
    """(label, matched text) for every hit in a repo-relative PATH STRING.

    ⛔ TAKES NO `compiled` ARGUMENT, deliberately. Handing this function the CONTENT pattern set is
    exactly the defect that made it redden `zshrc.local`, `db/migrations/<uuid>.sql` and
    `docs/mnt/user/notes.md`, and an optional parameter is an invitation to reintroduce it. There
    is one correct pattern set for a path; it is derived from `PATTERNS` by `compile_for`, so a
    pattern added tomorrow reaches this surface unless someone writes an override and says why.

    ⭐ A PATH IS PUBLISHED CONTENT (consumer#20). Neither scan looked at one: the tree scan read
    `git ls-files` only to open the file, and the range scan read a path only to decide what to
    skip. So a tracked `192.168.77.77.conf`, or a `docs/<host>.lan-runbook/` directory, reached a
    public remote with BOTH scans exiting 0 on perfectly clean file contents. A filename is
    rendered on every GitHub file listing and in every clone; it is not metadata the guard may
    look past.

    ⚠️ THE SAME PATTERNS AND THE SAME ALLOWLIST, via `scan_text`, rather than a second matcher.
    Two matchers would drift, and the allow-spans are needed here for real: `.env.local` is a
    FILENAME containing a `private lan domain` match by construction, and `config.local.yml` and
    `.claude/settings.local.json` are ordinary paths in ordinary repositories. They pass for the
    same structural reason they pass as file content, which is the property worth having — one
    definition of "permitted", not two that agree today.

    ⛔ NO SELF-EXEMPTION AND NO SUFFIX SKIP HERE. `_is_self` and `_binary_suffix` are about
    READING a file; nothing about `icons/` or about this scanner's own source makes its NAME
    exempt. A path is a short string, so scanning every one of them costs nothing.

    KNOWN LIMITS OF THIS SURFACE, stated rather than implied (see `_MUST_PASS_PATHS` /
    `_MUST_FAIL_PATHS`, which `selftest` runs):
      * `<host>.lan-runbook/` is NOT matched — the `.lan` bound rejects a following hyphen, and
        loosening it would fire on ordinary hyphenated names.
      * A four-component VERSION directory in the `10.` range (`docs/10.0.0.1/`) IS matched, and
        that is a known over-match: `10.0.0.1` as a version and as an address are the same string.
        `192.168.*` and `172.16-31.*` have no such collision. Rename the directory, or add the
        literal to `allow_literals` in the repository's `.leakguard.json` (the injected form of
        `ALLOW_LITERALS`; the module constant is never edited).
      * `uuid` and `unraid pool path` do not apply here at all — see PATH_PATTERN_OVERRIDES.

    Line numbers are dropped: a path is one line by construction, and reporting `:1` on every
    finding would read as a line inside the file, which is exactly what this is not.
    """
    return [(label, match)
            for _, label, match in scan_text(rel_path, list(path_patterns()), rel_path)]


# --------------------------------------------------------------- scanning the COMMITS
# The empty tree. `git diff <EMPTY_TREE> <sha>` is how the very first commit in a repository is
# diffed, since it has no parent to diff against and `<sha>^` simply fails there.
_EMPTY_TREE = "4b825dc642cb6eb9a060e54bf8d69288fbee4904"

_HUNK_RX = re.compile(r"^@@ -\d+(?:,\d+)? \+(\d+)(?:,\d+)? @@")

# ⛔⛔ EVERY `git diff` THIS FILE RUNS GOES THROUGH BOTH OF THESE. A guard whose VERDICT depends on
# the developer's git config is not a guard: the same commit passes on one machine and fails on
# another, and the machine it passes on is whichever one happens to have the setting.
#
# ⚠️ PIN THE CLASS, NOT THE MEMBERS YOU HAPPEN TO KNOW. Each entry below is a setting that changes
# what `git diff` EMITS, which is the only input this scanner has:
#   * `diff.external` / `GIT_EXTERNAL_DIFF` - difftastic's and delta's documented setup is exactly
#     `[diff] external = difft`. git then emits NEITHER a `diff --git` header NOR a `+++ ` line;
#     the output is just the driver's stdout, so `parse_diff` set no path, dropped every line, and
#     returned empty-added AND empty-unscannable. A REAL LEAK EXITED 0 (issue #250). `--no-ext-diff`
#     is the fix; `-c diff.external=` is NOT - git tries to spawn the empty string and dies 128.
#   * `--no-textconv` - the `.gitattributes` `diff=<driver>`/`textconv` route to the same place.
#   * `core.quotePath` - with the default `true`, a non-ASCII path is emitted C-quoted
#     (`"a/caf\303\251.bin"`), which no path derivation here can reconstruct (issue #241).
#   * `diff.noprefix`, `diff.srcPrefix`, `diff.dstPrefix`, `diff.mnemonicPrefix` - all four change
#     the `a/`/`b/` prefixes the header path is derived FROM. `mnemonicPrefix` was measured not to
#     apply to a two-tree diff, and is pinned anyway: a pin costs one argument, whereas relying on
#     that measurement means re-verifying it against every future git release.
# The one setting deliberately NOT pinned here is `log.showSignature`, which affects `git log`
# rather than `git diff` - a separate call site, and a separate issue.
_DIFF_CONFIG = ("-c", "core.quotePath=false",
                "-c", "diff.noprefix=false",
                "-c", "diff.srcPrefix=a/",
                "-c", "diff.dstPrefix=b/",
                "-c", "diff.mnemonicPrefix=false")
_DIFF_FLAGS = ("--unified=0", "--no-color", "--no-renames", "--no-ext-diff", "--no-textconv")

# ------------------------------------------------------------------ unattributable MARKERS
# Some things `parse_diff` must report are NOT paths: "I could not read this file" needs a file,
# but "I could not work out WHICH file this is" has none to give.
#
# ⛔ THE SIGIL IS A NUL, and that is the whole reason this is safe. A git path can never contain
# one — git itself uses NUL to delimit paths in `ls-files -z` — so a marker is distinguishable
# from every real path by construction, rather than by a prefix convention a real filename could
# collide with. That matters because a marker must NEVER reach a `git diff -- <pathspec>`: it
# would match nothing, git would exit 0 with empty output, and the run would clear a diff it
# never read. Checked by `_is_marker`, stripped for display by `_shown`.
#
# ⚠️ A MARKER MUST NAME SOMETHING THE OPERATOR CAN ACT ON. A fail-closed report that says only
# "unparsed" names no file and cannot be acted on, so `_unparsed_header` quotes the raw header.
_MARKER_SIGIL = "\x00"

_NO_HEADER = _MARKER_SIGIL + (
    "<the whole diff carried hunks but no 'diff --git' header, so not one of its lines could be "
    "attributed to a file - is an external diff driver (diff.external / GIT_EXTERNAL_DIFF) "
    "configured?>")


def _unparsed_header(tail: str) -> str:
    # ⚠️ THE REMEDIATION TRAVELS WITH THE MARKER. This is not a file that failed to decode, so the
    # generic "add a binary suffix / commit it as UTF-8" advice printed for unreadable files is
    # wrong for it in both halves, and an operator following it stays red with nothing to change.
    # A C-quoted header is decoded (`_c_unquote`), so what still lands here is a header git's own
    # grammar does not produce — a rename that escaped `--no-renames`, or a malformed escape.
    return _MARKER_SIGIL + (
        f"<a 'diff --git' header this cannot resolve to one path, so nothing in that diff was "
        f"attributed or scanned: {tail!r} - review that commit by hand before pushing, and "
        f"report the header shape as a guard defect>")


def _is_marker(p: str) -> bool:
    return p.startswith(_MARKER_SIGIL)


def _shown(p: str) -> str:
    return p[len(_MARKER_SIGIL):] if _is_marker(p) else p


def _header_path(tail: str) -> str:
    """The ONE path out of a `diff --git a/X b/X` tail, byte-exact — or a marker.

    ⛔ NOT `tail.split(" b/", 1)`, which is what this used to be and which two ordinary shapes
    defeat (issue #241). A path CONTAINING ` b/` splits at the wrong place —
    `a/x b/y.lock b/x b/y.lock` yielded `y.lock b/x b/y.lock`, a path that does not exist — and a
    path git QUOTES has no ` b/` at all, so the whole tail became the path. Neither is a cosmetic
    mis-naming: for a BINARY file there is no `+++ ` line to correct it afterwards, the re-diff
    that follows matches nothing, git exits 0 empty, and the file is reported CLEAN rather than
    unscannable. The fail-closed posture inverted.

    ⭐ RECONSTRUCTION, NOT SPLITTING. `--no-renames` and the pinned prefixes (`_DIFF_CONFIG`) mean
    both sides are the SAME path, so `a/{p} b/{p}` determines `p` by LENGTH — no delimiter has to
    be guessed. The reconstruction is then verified byte-for-byte, which is what makes a tail this
    cannot explain fail CLOSED instead of producing a wrong-but-plausible answer.

    ⭐ A C-QUOTED TAIL IS DECODED, NOT REFUSED (unraid-templates#37). git quotes a path holding a
    `"`, a `\\` or a control byte whatever `core.quotePath` says —
    `"a/quo\\"te.txt" "b/quo\\"te.txt"` — and those are legal, ordinary filenames on every Linux
    runner. Refusing them made a clean text file block the commit. The same length-and-verify
    reconstruction runs on the QUOTED body, then `_c_unquote` decodes git's escapes; anything it
    cannot decode is still the marker.
    """
    if tail.startswith('"'):
        if len(tail) < 9 or (len(tail) - 9) % 2:
            return _unparsed_header(tail)
        n = (len(tail) - 9) // 2
        q = tail[3:3 + n]
        unquoted = _c_unquote(q) if tail == f'"a/{q}" "b/{q}"' else None
        return _unparsed_header(tail) if unquoted is None else unquoted
    if len(tail) < 5 or (len(tail) - 5) % 2:
        return _unparsed_header(tail)
    n = (len(tail) - 5) // 2
    p = tail[2:2 + n]
    return p if tail == f"a/{p} b/{p}" else _unparsed_header(tail)


# git's `quote_c_style` escapes (quote.c): the named ones, plus `\ooo` octal for any other byte.
_C_ESCAPES = {"a": 0x07, "b": 0x08, "t": 0x09, "n": 0x0A, "v": 0x0B, "f": 0x0C, "r": 0x0D,
              '"': 0x22, "\\": 0x5C}


def _c_unquote(body: str) -> str | None:
    """The path inside a C-quoted string (quotes already stripped), or `None` if malformed.

    Escapes are BYTES, not characters — `\\303\\251` is one UTF-8 `é` — so the bytes are collected
    and decoded once, the same `errors="replace"` decode `_git` gives every other path. An
    unescaped `"` or a dangling `\\` cannot occur in git's output, and either one returns `None`
    so the caller fails closed rather than guessing.
    """
    out = bytearray()
    i = 0
    while i < len(body):
        c = body[i]
        if c == '"':
            return None
        if c != "\\":
            out += c.encode("utf-8")
            i += 1
            continue
        esc = body[i + 1:i + 2]
        if esc in _C_ESCAPES:
            out.append(_C_ESCAPES[esc])
            i += 2
        elif re.fullmatch(r"[0-3][0-7]{2}", body[i + 1:i + 4]):
            out.append(int(body[i + 1:i + 4], 8))
            i += 4
        else:
            return None
    return out.decode("utf-8", errors="replace")


def _plus_path(rest: str) -> str:
    """The path out of a `+++ ` line — stripping AT MOST ONE trailing TAB, never whitespace.

    ⛔ `.strip()` HERE WAS A FULL BYPASS (issue #241). git appends a TAB after a path that carries
    trailing whitespace — measured: `+++ b/notes.png \\t` — so stripping removed the tab AND the
    meaningful trailing space with it. `notes.png ` became `notes.png`, whose suffix is SKIPPED,
    and every added line in the real file was dropped. The worse half: `<the guard's own path> `
    stripped to exactly the guard's own path and inherited its single self-exemption, so an
    arbitrary file could be handed the one exemption in the file.
    """
    return rest[:-1] if rest.endswith("\t") else rest


def _git(root: Path, *args: str) -> str:
    """Run git and return stdout as text.

    `errors="replace"` and not strict: a diff can carry a byte sequence that is not valid UTF-8
    (a latin-1 file, a half-binary blob git decided to treat as text), and a scanner that DIES on
    the content it is meant to inspect fails open — the push goes through unscanned. Replacement
    characters cannot create a false hit: every pattern is ASCII.
    """
    out = subprocess.run(["git", *args], cwd=root, capture_output=True, check=True,
                         timeout=_GIT_TIMEOUT_S)
    return out.stdout.decode("utf-8", errors="replace")


def resolves(root: Path, rev: str) -> bool:
    """Does `rev` name a commit that exists in THIS clone?

    `^{commit}` and not a bare `--verify`: a 40-hex string that is not an object still parses as
    a SHA-1 for some git subcommands, and the question here is whether the object is present.
    """
    try:
        _git(root, "rev-parse", "--verify", "-q", f"{rev}^{{commit}}")
        return True
    except subprocess.CalledProcessError:
        return False


def commits_in_range(root: Path, rev_range: str) -> list[str]:
    """The commits the range covers, oldest first. Empty is a legitimate answer (nothing new).

    Whitespace-split so multi-token selectors work as well as `A..B` — the pre-push hook needs
    `<sha> --not --remotes` for a BRAND-NEW branch, which has no remote counterpart to diff
    against and would otherwise be scanned as zero commits.
    """
    # `--` for the same reason every diff in this file carries one: a token such as `HEAD` is
    # resolved against the filesystem too, and a file of that name beside the root is otherwise
    # "ambiguous argument", exit 128.
    return list(reversed(_git(root, "rev-list", *rev_range.split(), "--").split()))


def widen_unreachable_base(root: Path, rev_range: str) -> tuple[str, str | None]:
    """Return (range to actually scan, message) — repairing an `A..B` whose BASE is gone.

    ⚠️ THE CASE THIS EXISTS FOR. After a history rewrite, the next push sends
    `github.event.before` = the OLD tip, which no longer exists in the rewritten history. The
    workflow already handles the null sha (branch creation) but not an unreachable one, so the
    range failed to resolve and the guard exited 1 — a RED on the first push after every rewrite,
    for a repository that is in fact clean. Treating it as a hard failure trains people to
    ignore this check, which is worse than any single leak it might catch.

    ⭐ THE REPAIR IS DELIBERATELY FAIL-CLOSED: an unreachable base widens the scan to ALL of the
    head's history, which is strictly MORE than `A..B` would have covered, never less. It is the
    same answer the workflow's branch-creation branch already gives, for the same reason —
    "I could not work out a range" must never be a pass.

    What is NOT repaired, on purpose:
      * an unresolvable HEAD — there is nothing to widen TO, so it stays an error;
      * a multi-token selector (`<sha> --not --remotes`) — it has no single base to lose;
      * a typo'd base that happens to be a valid ref — indistinguishable from a real one, and
        widening is safe anyway.
    A base that DOES resolve is left completely alone, so the ordinary path is untouched.
    """
    if ".." not in rev_range or " " in rev_range.strip():
        return rev_range, None
    base, sep, head = rev_range.partition("...")
    if not sep:
        base, _, head = rev_range.partition("..")
    if not base or not head or resolves(root, base):
        return rev_range, None
    if not resolves(root, head):
        # Nothing to widen to. Fall through unchanged so the normal failure path reports it.
        return rev_range, None
    # ⚠️ ASCII ONLY in anything PRINTED. Every other message in this file is ASCII too, and that
    # is not an accident: this runs from a pre-push hook, where stdout is a pipe and Python falls
    # back to the locale encoding (cp1252 on these workstations). A stray non-ASCII character
    # there raises UnicodeEncodeError and the guard dies mid-verdict. Comments and docstrings are
    # free to use whatever they like; the print path is not.
    return head, (
        f"BASE {base!r} is not present in this clone - almost certainly a history rewrite, "
        f"where the previous tip no longer exists.\n"
        f"WIDENING to {head!r}: every commit reachable from the head is scanned. That is MORE "
        f"than {rev_range!r} asked for, never less, so this is not a way to pass unscanned.")


class ParsedDiff(NamedTuple):
    """What one commit's diff contributes: lines we CAN scan, and paths we cannot.

    ⭐ `partial` is issue #27's fix: a path lands here, instead of in `unscannable`, when SOME of
    its added lines carried a NUL and were dropped while OTHERS were kept and scanned (`added`
    still has them). That is exactly the tree scan's "PARTLY read" situation, and it used to be
    indistinguishable from a path git refused outright — both landed in the same flat
    `unscannable` list, so a suffix-hinted path's dropped line was filtered out by `_skipped` with
    NO disclosure at all, while the tree scan said so. One list could not carry both "I could not
    read this at all" and "I read most of this", so it is two lists now.
    """

    added: list[tuple[str, int, str]]   # (path, new-file line number, content)
    unscannable: list[str]              # paths git served as binary, or with no readable header
    partial: list[tuple[str, int]]      # (path, NUL-bearing lines dropped) — the rest was scanned


def parse_diff(diff: str) -> ParsedDiff:
    """Parse a `--unified=0` diff into added lines plus the paths that could not be read.

    Pure, so the parsing can be tested without a repository — the git side of this is two
    commands and the fiddly part is all here.

    Added lines are the whole question: a value enters the permanent history at the commit that
    added it, and stays readable there no matter what a later commit does. Removed lines are
    ignored for the same reason — deleting a leak is exactly what makes it invisible to the tree
    scan while leaving it in the history.

    ⚠️ THE PATH COMES FROM `diff --git`, NOT FROM `+++ `. Keying on the `--- `/`+++ ` header pair
    looks sufficient and is not: a REMOVED content line beginning `-- ` renders as `--- …` and an
    ADDED one beginning `++ ` renders as `+++ …`, so an ordinary pair of prose lines is
    byte-identical to a file header. Proven against real git output — an added line reading
    `++ logo.png` made every following line attribute to `logo.png`, which `scan_added` then
    skipped as a binary asset, and a genuine leak on the next line scanned CLEAN. `in_hunk`
    closes it structurally: once `@@` has been seen, nothing until the next `diff --git` can be a
    header, which is exactly git's own grammar.

    ⚠️ A BINARY DIFF CARRIES NO LINES, so it must be REPORTED rather than passed over. The tree
    scan already refuses to vouch for what it cannot decode; a UTF-16 file is invisible to both
    scans otherwise, which is a hole rather than a limit.

    ⛔⛔ "GIT CALLED IT BINARY" AND "IT CONTAINS A NUL" ARE DIFFERENT QUESTIONS, and treating them
    as one was issue #242. git flags a blob binary only if a NUL falls in its FIRST 8000 BYTES, so
    a BOM-less UTF-16LE payload further in gets an ordinary TEXT diff — and UTF-16LE of ASCII
    (`A\\x00G\\x00E\\x00…`) is *valid UTF-8*, so the decode succeeds, the content is NUL-separated
    so no pattern can match, and the file was counted as SCANNED. The guard reported it read and
    cleared when it had read nothing of the sort.

    So the NUL check lives HERE, on the added lines of the PRIMARY diff, and not only in the
    `--text` re-diff fallback (which runs only for what git ALREADY refused — the case that was
    already being reported). One rule covers UTF-16LE, UTF-16BE and UTF-32 without enumerating
    encodings, because a NUL does not occur in legitimate UTF-8 source.

    ⚠️ SCOPED, not a strength claim: this catches content whose NULs land in ADDED lines. Ordinary
    non-ASCII UTF-8 — accents, CJK — has no NUL and is still scanned normally, which is the
    direction that matters most, since a guard that reddens correct work gets switched off.

    ⛔⛔ "I SAW A DIFF BUT NO HEADER I RECOGNISE" IS A THIRD ANSWER, and its absence was a
    fail-open (issue #250). With an external diff driver configured, git emits neither a
    `diff --git` header nor a `+++ ` line — just the driver's stdout. `path` therefore stayed
    empty, `if not path: continue` dropped every line INCLUDING the added ones the driver had
    printed under a `@@` header, and this returned empty-added AND empty-unscannable, which reads
    identically to "there was nothing to scan". A real leak exited 0.

    `--no-ext-diff` (see `_DIFF_CONFIG`) stops git doing that in the first place. This state is
    the second half, and it is the more important half: the flag closes the ONE member of the
    class that is known, whereas a parser that cannot say "unrecognised" turns every FUTURE member
    into a silent pass too. Reported loud, and fail-closed, exactly like an undecodable file.
    """
    added: list[tuple[str, int, str]] = []
    unscannable: list[str] = []
    path = ""
    lineno = 0
    in_hunk = False
    deleted = False
    saw_header = False
    saw_hunk = False
    nul_counts: dict[str, int] = {}
    for line in _lines(diff):
        if line.startswith("diff --git "):
            saw_header = True
            path = _header_path(line[len("diff --git "):])
            if _is_marker(path):
                # Nothing after this can be trusted to belong to a file, so say so HERE rather
                # than waiting for a `Binary files` line that a text file never produces.
                unscannable.append(path)
            in_hunk = False
            deleted = False
            continue
        if not in_hunk and line.startswith("+++ "):
            raw = _plus_path(line[4:])
            if raw == "/dev/null":
                # `/dev/null` on the new side means the file was DELETED — a deletion adds nothing.
                path = ""
            elif not saw_header:
                # ⭐ THE HEADER WINS WHEN THERE IS ONE, and this branch is the FALLBACK — not the
                # override it used to be. Two sources for one fact is how #241's second half
                # happened: `diff --git` had already produced the path byte-exactly and the very
                # next line threw it away. Making `+++ ` authoritative-only-when-alone leaves the
                # two unable to disagree.
                #
                # ⛔ AND IT IS NOT REDUNDANT — do NOT delete it. It is the ONLY path source when
                # git emits no `diff --git` header, and removing it is what turned #241 into #250
                # in the sibling repo (consumer#241, "what the next attempt should know", item 1).
                path = raw.removeprefix("b/")
            continue
        if line.startswith("deleted file mode "):
            # `GIT binary patch` (only emitted under `--binary`, which this never passes) carries
            # no `/dev/null` marker, so the deletion has to be recognised from the mode line.
            # `parse_diff` is a documented pure function with its own tests; it should not depend
            # on its one caller's flags for correctness.
            deleted = True
            # ⛔ A DELETION PUBLISHES NOTHING — INCLUDING AN UNPARSEABLE ONE. The header marker is
            # appended at the `diff --git` line, which is read BEFORE this one, so the `deleted`
            # guard on the `Binary files ` branch below never got the chance to apply to it. A
            # commit that merely DELETES a file whose path git C-quotes therefore failed the range
            # scan — and the advice the marker carries ("rename it, or review that commit by
            # hand") cannot be acted on for a commit already written. A red with no way out is
            # exactly what the comment on that branch forbids for the parseable case, and there is
            # no reason the unparseable case should be treated worse: either way the deletion adds
            # nothing to the history.
            #
            # Popped by identity from the tail: nothing else appends between the header line and
            # this one, so the marker for THIS file section is necessarily the last entry.
            if _is_marker(path) and unscannable and unscannable[-1] == path:
                unscannable.pop()
                path = ""
            continue
        if not in_hunk and (line.startswith("Binary files ") or line == "GIT binary patch"):
            # ⚠️ A DELETION PUBLISHES NOTHING. `Binary files a/x and /dev/null differ` is a
            # removal, and reporting it would make every commit that deletes a binary — or the
            # delete half of a binary rename — fail forever. That is the same trap the
            # removed-lines rule above avoids: a guard that punishes cleanup gets switched off.
            # `not _is_marker(path)`: an unparsed header was already reported at the `diff --git`
            # line, and reporting it again here made a binary file with such a path appear TWICE,
            # inflating the "in N added file(s)" count the operator reads.
            if (path and not deleted and not _is_marker(path)
                    and not line.rstrip().endswith("and /dev/null differ")):
                unscannable.append(path)
            path = ""
            continue
        # ⛔ THE HUNK IS RECOGNISED BEFORE THE PATH GATE, and the order is the whole point. With
        # `if not path: continue` first, a diff with no header dropped its `@@` lines here too, so
        # `saw_hunk` could never become true on precisely the diffs it exists to detect — the
        # check would have been dead code that looked like a fix (`_worker-common`: a mutation
        # must PERFORM the failure, and a guard whose pattern matches 0x is broken, not passing).
        # Setting `in_hunk` unconditionally also strengthens the header/prose ambiguity above:
        # once `@@` has been seen, nothing until the next `diff --git` is treated as a header,
        # which is git's own grammar rather than a heuristic.
        m = _HUNK_RX.match(line)
        if m:
            lineno = int(m.group(1))
            in_hunk = True
            saw_hunk = True
            continue
        if not path:
            continue
        if in_hunk and line.startswith("+"):
            content = line[1:]
            if "\x00" in content:
                # ⛔ THE PLAIN PATH, NOT A MARKER — a marker has no path, so no suffix rule and no
                # disclosure keyed on a path could ever apply to it. This case is the opposite: it
                # HAS a path, so it is counted per path (#27: not just "one or none", so the
                # disclosure can say how many lines were dropped, matching the tree scan's count).
                # An unparsed-header marker is ALREADY in `unscannable` from the header line.
                if not _is_marker(path):
                    nul_counts[path] = nul_counts.get(path, 0) + 1
            else:
                added.append((path, lineno, content))
            lineno += 1
    if saw_hunk and not saw_header:
        # ⚠️ The `if not path: continue` above already dropped every one of those hunk lines. This
        # is what stops that from being SILENT. Checked after the loop rather than per line so it
        # is reported once for the diff, not once per hunk.
        unscannable.append(_NO_HEADER)
    # ⭐ #27, split the SAME way `_reading` already splits the tree scan's own late-NUL case: a
    # NUL-bearing added line at a SUFFIX-HINTED path is `partial` (disclosed, not a failure — the
    # NUL-free lines of that same path were still scanned, exactly as `_reading` blanks and scans
    # the rest); at any OTHER path it stays fail-closed in `unscannable`, unchanged from before
    # this issue (the #242 posture: an ordinary path this cannot fully vouch for is not cleared).
    # Getting this backwards was the regression the gate caught: routing EVERY NUL-bearing path
    # into the non-failing `partial` bucket would have cleared `report.txt` for the same reason
    # `_reading` refuses it — the suffix is the ONLY thing that earns the benefit of the doubt.
    partial: list[tuple[str, int]] = []
    for path, count in nul_counts.items():
        if _binary_suffix(path):
            partial.append((path, count))
        else:
            unscannable.append(path)
    return ParsedDiff(added, unscannable, partial)


def first_parent(root: Path, sha: str) -> str:
    """`<sha>^`, or the empty tree for a root commit.

    Extracted because TWO callers need it — `added_lines` and `changed_paths` — and they must
    diff against the same base or they would disagree about what one commit contributed.
    """
    try:
        return _git(root, "rev-parse", "--verify", f"{sha}^").strip() or _EMPTY_TREE
    except subprocess.CalledProcessError:
        return _EMPTY_TREE  # the root commit has no parent


def changed_paths(root: Path, *revs: str) -> list[str]:
    """New-side paths a diff introduces or modifies — DELETIONS EXCLUDED.

    ⭐ `--name-only -z`, NOT the paths `parse_diff` derives from the `diff --git` header. That is
    two sources for one fact only in appearance: they answer different questions and one of them
    is byte-exact. `-z` makes git emit RAW, NUL-terminated paths, so the entire C-quoting class
    (unraid-templates#37 — a path holding a quote, a backslash or a control byte, which the header
    form must C-unquote) simply does not arise here. A path scan built on the header would
    have inherited that gap on day one.

    ⛔ `--diff-filter=d` — A DELETION PUBLISHES NOTHING NEW, and its path was already published by
    whichever commit added it. Reporting it would make the commit that REMOVES a badly-named file
    fail forever, which is the same trap the removed-lines rule avoids: a guard that punishes
    cleanup gets switched off. Modified paths ARE included: re-scanning a path is the safe
    direction to be wrong in, and a guard may re-scan where it may not skip.
    """
    # ⛔ THE TRAILING `--` IS NOT DECORATION (consumer PR99). Without it git resolves a revision
    # against BOTH the ref namespace and the FILESYSTEM, so anything named `HEAD` beside the
    # repository root — a tracked file, an untracked one, or a directory, measured all three —
    # gets `fatal: ambiguous argument 'HEAD': both revision and filename`, exit 128, and the scan
    # died with a traceback naming an argument the operator never typed. The separator says
    # "everything before this is a revision" and settles it.
    #
    # ⛔⛔ THE THREE AMBIGUITY-CHECKED VERBS THIS FILE RUNS CARRY ONE — `diff`, `rev-list` and
    # `show`. The first version of this comment said "every diff whose revision can be a NAME
    # rather than a full sha", and that scoping was FALSE IN BOTH HALVES: git's ambiguity check
    # fires on a FULL 40-hex sha too, as soon as a filesystem entry of that name exists, and
    # reasoning that a full sha was safe is exactly what left `commit_identity` and
    # `commit_message` — which run `git show <sha>` — without one. The verification gate planted a
    # single UNTRACKED file named after an in-range commit and the whole range scan died
    # `exited 128`, printing "Fetch the base ref", a remedy for a cause with nothing to do with
    # it. A repository keeping a `format-patch` scratch file or a sha-named dump reaches that.
    #
    # ⚠️ NAMED RATHER THAN GENERALISED, deliberately, because the confirming pass caught THIS
    # comment over-claiming the same way its predecessor did. `rev-parse --verify` and `cat-file`
    # also take revisions here and carry no separator — measured with a sha-named file planted,
    # neither is ambiguity-checked, so nothing is wrong — but "every git call that takes a
    # revision" was a sentence wider than the diff, in a comment whose entire subject is an
    # over-scoped sentence hiding a bug. Say which verbs, not which class.
    out = _git(root, *_DIFF_CONFIG, "diff", *_DIFF_FLAGS, "--name-only", "-z",
               "--diff-filter=d", *revs, "--")
    return [p for p in out.split("\0") if p]


def scan_paths(shown: str, paths: list[str]) -> list[str]:
    """Findings in a set of PATH strings, labelled so they read as paths and not as file lines."""
    return [f"{shown}<path> {rel}: {label}"
            for rel in paths for label, _ in scan_path(rel)]


def added_lines(root: Path, sha: str) -> ParsedDiff:
    """`parse_diff` over this commit's diff against its FIRST parent, then RESOLVE the paths git
    served as binary by actually reading them.

    First parent, so a merge reports what its side brought in rather than nothing at all —
    `git diff <merge> <merge>` is empty, and a merge would otherwise always scan clean.

    ⚠️ "git called it binary" IS NOT "it is unreadable". git says that for a `.gitattributes`
    `-diff`/`binary` attribute too — standard practice for a generated lockfile — and for UTF-8
    text carrying one stray NUL. Reporting those as "not scanned" reddens ordinary work with
    remediation advice that is simply wrong ("commit the file as UTF-8 text" — it already IS).

    So each flagged path is RE-DIFFED with `--text`, which forces git to emit real hunks, and the
    result is decoded strictly. Decodes → those are the lines this commit added, scanned like any
    other. Fails → the content genuinely is not UTF-8, and it stays unscannable so the run
    refuses to clear it.

    ⚠️ RE-DIFF, NOT RE-READ. The first version of this fetched the whole blob and scanned every
    line of it. That costs 15.9 s per commit on a 24 MB `-diff` blob, so a 200-commit PR touching
    a large lockfile extrapolates to ~50 MINUTES, on the push path and in CI — the hang the
    no-silent-hangs directive forbids, re-entering through a door opened while closing another.
    It also attributed a PRE-EXISTING leak to whichever innocent commit last touched the file.
    Both faults are the same mistake: the unit of this scan is what a commit ADDED, and reading
    the blob threw that away. The `--text` diff restores it, and bounds the cost by the change
    rather than by the file.

    Skipped suffixes are filtered FIRST, so a 100 MB `.png` is never fetched only to be discarded.
    """
    parent = first_parent(root, sha)
    # `--` for the reason `changed_paths` gives. ⚠️ NOT because "a full sha cannot collide" — it
    # can, the moment a file of that name exists, which is the reasoning that left `git show`
    # uncovered until the gate planted one.
    parsed = parse_diff(_git(root, *_DIFF_CONFIG, "diff", *_DIFF_FLAGS, parent, sha, "--"))
    return resolve_unscannable(root, parsed, (parent, sha))


def resolve_unscannable(root: Path, parsed: ParsedDiff, revs: tuple[str, ...]) -> ParsedDiff:
    """Re-diff with `--text` whatever git served as binary, and keep whatever still cannot be read.

    ⭐ EXTRACTED SO `--staged` GETS IT TOO. This was inline in `added_lines`, so the range scan
    resolved a `.gitattributes`-marked lockfile correctly while the new index scan would have
    REPORTED the same ordinary file as "not scanned, so NOT CLEARED" and blocked the commit — a
    false red on correct work, in the layer a developer meets most often. One implementation, both
    callers; `revs` is what distinguishes them (`(parent, sha)` versus `("--cached", base)`).
    """
    # ⚠️ A MARKER IS NOT A PATH and must never reach a pathspec — it is already the final answer.
    # Feeding one to the re-diff below would match nothing, git would exit 0 with empty output,
    # and the run would clear a diff it could not read at all.
    unattributable = [p for p in parsed.unscannable if _is_marker(p)]
    parsed = ParsedDiff(parsed.added, [p for p in parsed.unscannable if not _is_marker(p)],
                        parsed.partial)
    # ⚠️ `root` IS LOAD-BEARING HERE, and leaving it off was a live fail-open. `_skipped(p)` with
    # no root once fell back to a hardcoded self-path instead of resolving this file from
    # `__file__` — the exact defect `_self_rel_path` exists to remove, one line away from its own
    # fix. (It now answers `None`, which exempts nothing, so the modern failure is a missed
    # exemption rather than a granted one; passing `root` is still what makes the two scans agree.)
    # The consequence was worse than a mismatched exemption: a path wrongly judged "skipped" drops
    # out
    # of `pending`, and an empty `pending` returns early DISCARDING the whole unscannable list, so
    # a blob the scan never read is reported as clean on the push path.
    pending = [p for p in parsed.unscannable if not _skipped(p, root)]
    if not pending:
        return ParsedDiff(parsed.added, unattributable, parsed.partial)

    added = list(parsed.added)
    still_unreadable: list[str] = list(unattributable)
    # `parsed.partial` already has its own disposition (a NUL-bearing added line, the rest of the
    # diff scanned) and is never re-diffed — only `unscannable` paths go through `--text` below.
    still_partial: list[tuple[str, int]] = list(parsed.partial)
    for path in pending:
        try:
            # ⚠️ `:(literal)` — WITHOUT IT THE PATH IS A GLOB. A perfectly ordinary asset name
            # containing `[`, `*` or `?` is pathspec MAGIC, so `-- 'sprite[1].bin'` matches
            # nothing, and "matches nothing" is the exact state that reads as clean below.
            raw = subprocess.run(
                ["git", *_DIFF_CONFIG, "diff", *_DIFF_FLAGS, "--text",
                 *revs, "--", f":(literal){path}"],
                cwd=root, capture_output=True, check=True, timeout=_GIT_TIMEOUT_S).stdout
            text = raw.decode("utf-8")
        except (subprocess.CalledProcessError, subprocess.TimeoutExpired, UnicodeDecodeError):
            # Cannot read it → cannot vouch for it. Fail closed, exactly like the tree scan.
            still_unreadable.append(path)
            continue
        # ⛔⛔ AN EMPTY RE-DIFF IS NOT A CLEAN ONE — it is the shape every path mis-parse ends in
        # (issue #241). git exits 0 with no output when the pathspec matched nothing, the strict
        # decode of "" succeeds, `parse_diff("")` adds nothing, and the path silently drops out of
        # `still_unreadable` — so a file the scan never opened is reported CLEAN. This is the
        # check that closes the CLASS rather than the two header shapes that were reported: any
        # future way of deriving a wrong path ends here, fail-closed, instead of exiting 0.
        #
        # ⚠️ EMPTY OUTPUT, not "no ADDED lines". A binary whose change only REMOVES bytes yields
        # real hunks with no `+` line, and reddening that would be a false red on correct work.
        if not text.strip():
            still_unreadable.append(path)
            continue
        sub = parse_diff(text)
        # ⛔ THE RE-DIFF'S OWN VERDICT WAS BEING DISCARDED — only `.added` was read. So a path git
        # flagged binary, re-diffed with `--text`, that came back NUL-bearing (a BOM-less UTF-16
        # blob) contributed no added lines, raised nothing, and quietly dropped out of
        # `still_unreadable` — reported CLEAN. Whatever the re-diff could not read stays unread.
        # `sub.partial` is #27's disclosure for the SAME re-diff: some of its lines carried a NUL
        # and were dropped while the rest (already in `sub.added`) was scanned.
        still_partial += sub.partial
        if sub.unscannable:
            still_unreadable += sub.unscannable
            continue
        added += sub.added
    return ParsedDiff(added, still_unreadable, still_partial)


def scan_added(sha: str, parsed: ParsedDiff, compiled: list[tuple[str, re.Pattern[str]]],
               root: Path | None = None) -> tuple[list[str], list[str], list[str]]:
    """(findings, unscannable, partial) for one commit. See `ParsedDiff` for what `partial` is.

    ⚠️ THIS NO LONGER SKIPS "the same files the tree scan skips", and the old summary line saying
    so was left in place while the paragraph below contradicted it. What the two scans share is the
    RULE — content decides, not the filename — not an identical file list: the tree scan asks
    `_binary_by_content` of bytes it has, and this asks nothing, because git already refused to
    serve a text diff for a blob it judged binary. Same answer, reached from what each scan can
    see — and the SAME test, git's 8000-byte window, so it is the same answer in fact and not only
    in intent.

    ⭐ `_is_self`, NOT `_skipped`, ON THE ADDED LINES (consumer#22). git only serves a TEXT diff
    for a blob it judged to be text, so lines arriving here have already passed a content check
    stricter than any filename — and dropping them because the file is called `.pdf` is the
    filename-trust half of #22 on the range side. The tree scan's twin is `_binary_by_content`,
    which asks git's exact question of the bytes so the two cannot disagree. The `unscannable`
    list below still uses `_skipped`: that one is about not complaining that a genuine `.png`
    could not be decoded, which is a question about assets, not about text.

    ⭐ #27, CLOSED: a NUL-bearing ADDED LINE no longer shares `unscannable` with a path git
    refused outright — `parse_diff` puts it in `parsed.partial` instead, so this can disclose it
    ("N line(s) carried a NUL and were not read") the same way the tree scan's "PARTLY read"
    does, instead of saying nothing while quietly scanning only the NUL-free lines.
    """
    findings: list[str] = []
    for path, lineno, content in parsed.added:
        if _is_self(path, root):
            continue
        for _, label, _ in scan_text(content, compiled, path):
            findings.append(f"{sha[:10]} {_shown(path)}:{lineno}: {label}")
    # `_shown` strips the marker sigil for display. `_skipped` is still asked of the RAW value: a
    # marker is not a path, so it matches no skip suffix and no self-exemption, which is the
    # answer wanted — an unattributable diff is never skipped.
    unscannable = [f"{sha[:10]} {_shown(p)}" for p in parsed.unscannable if not _skipped(p, root)]
    # ⚠️ NOT FILTERED BY `_skipped` — that is the whole fix. A NUL-bearing line is disclosed
    # whether the path is suffix-hinted or not, because "some of this file could not be read" is
    # true regardless of what the name claims; `_skipped` only ever answered "is it pointless to
    # complain that this asset could not be decoded AT ALL", which is not this question.
    partial = [f"{sha[:10]} {_shown(p)} ({n} line(s) carried a NUL and were not read)"
              for p, n in parsed.partial]
    return findings, unscannable, partial


# ------------------------------------------------------- the COMMIT'S OWN identity
# ⭐ A COMMIT PUBLISHES MORE THAN ITS DIFF. Author and committer name/email are part of the
# commit object: they are pushed, they are rendered on every GitHub commit page, and NO scan in
# this fleet looked at them. A repo whose files are spotless still publishes the operator's
# personal address on every commit if a local `user.email` — or a one-off `-c user.email=…`
# override, which beats the global config silently — was wrong.
#
# This is caught HERE and nowhere else. The tree scan cannot see it (it is not file content) and
# no later commit can remove it: fixing it means rewriting the commits, exactly like a leaked
# line, which is why it belongs on the same push-path gate rather than in a checklist.
#
# The full denylist is applied rather than the freemail pattern alone. A name field is free text
# — it has held a hostname and a path before now — and running every shape costs one regex pass
# over four short strings.
_IDENT_FORMAT = "%an%x00%ae%x00%cn%x00%ce"
_IDENT_FIELDS = ("author name", "author email", "committer name", "committer email")


def commit_identity(root: Path, sha: str) -> list[tuple[str, str]]:
    """[(field, value)] for this commit's author and committer identity.

    NUL-separated rather than newline-separated: a name may legitimately contain almost anything
    except NUL, and a newline in a name would otherwise shift every following field by one.

    ⛔⛔ `--no-show-signature` IS LOAD-BEARING, and leaving it off was a live false red. With
    `log.showSignature=true` — an ordinary setting for anyone who signs commits — git prepends the
    signature-VERIFICATION block to stdout, ahead of the `--format` output:

        Good "git" signature with ED25519 key SHA256:...
        Unable to open allowed keys file "C:/Users/<name>/.ssh/allowed_signers": ...
        No principal matched.
        <author name>\0<author email>\0<committer name>\0<committer email>

    That text is glued onto the FIRST field, so a spotless commit was reported as publishing a
    Windows profile path (from the key path in the warning) or a freemail address (from the
    signer principal) in its "author name". The field count is still 4, so the guard below cannot
    catch it — the response has the right SHAPE and the wrong CONTENT.

    Both directions are wrong, which is why this is not cosmetic. The false red is unfixable by
    the operator: the message says to rewrite history and correct `user.email`, and neither
    touches the real cause. And in the other direction the fabricated text BURIES a genuine leak
    in the author name among the signature output.

    This is the same class as `_DIFF_CONFIG` — a setting on the developer's machine deciding the
    guard's verdict — one call site over. It was previously dismissed here as "a separate call
    site, and a separate issue" (#35) on a measurement taken against UNSIGNED commits, where the
    setting is genuinely inert. Signing is what makes it bite.
    """
    raw = _git(root, "show", "-s", "--no-show-signature", f"--format={_IDENT_FORMAT}", sha, "--")
    parts = raw.rstrip("\n").split("\0")
    if len(parts) != len(_IDENT_FIELDS):
        # ⚠️ NOT a silent `zip` truncation. `zip` stops at the shorter side, so a malformed or
        # short git response would quietly scan only the fields that happened to arrive and
        # report the commit clean on the rest — a guard reporting on less than it claims. If the
        # response is not the shape asked for, the identity is UNVERIFIED, and unverified fails
        # closed like everything else here.
        raise ValueError(
            f"commit {sha[:10]}: expected {len(_IDENT_FIELDS)} identity fields from git, got "
            f"{len(parts)} - refusing to report on an identity that was not fully read")
    # `strict=True` states what the guard above has already established, and cannot raise here:
    # the lengths were compared three lines up and a mismatch already refused the commit. It is
    # written out because a silent `zip` truncation is exactly the failure that check exists to
    # prevent, and a reader should not have to look up to know which behaviour is intended.
    return [(field, value) for field, value in zip(_IDENT_FIELDS, parts, strict=True) if value]


def scan_identity(sha: str, ident: list[tuple[str, str]],
                  compiled: list[tuple[str, re.Pattern[str]]]) -> list[str]:
    """Findings in a commit's own author/committer metadata."""
    findings: list[str] = []
    for field, value in ident:
        for _, label, _ in scan_text(value, compiled):
            findings.append(f"{sha[:10]} <{field}>: {label}")
    return findings


# ------------------------------------------------------- the COMMIT'S OWN message, and TAGS
# ⭐ A COMMIT PUBLISHES ITS MESSAGE (consumer#21 / #39). The range scan read the commit's IDENTITY
# and its DIFF and nothing else, so a leak written into a commit BODY — "deployed from <host>.lan,
# policy <uuid>" — was published by `git push`, rendered on the commit page, and both scans exited
# 0. It is exactly as permanent as a leaked line and costs the same history rewrite to remove,
# which is why it belongs on this gate rather than in a checklist.
#
# ⛔ A SEPARATE CALL, NOT A FIFTH `_IDENT_FORMAT` FIELD. `%B` is multi-line, and `commit_identity`
# fails CLOSED on a field count that is not exactly four — appending it would make every commit
# with a two-line message raise "refusing to report on an identity that was not fully read".
# The identity read stays NUL-delimited and exact; the message is read on its own.


_MESSAGE_FORMAT = "%B"


def commit_message(root: Path, sha: str) -> str:
    """This commit's full message, subject and body.

    `--no-show-signature` for the same reason `commit_identity` passes it: with
    `log.showSignature=true` git prepends the signature-verification block to stdout, and that
    text carries a key path (`C:/Users/<name>/.ssh/allowed_signers`) and a signer principal —
    a FABRICATED finding attributed to a commit message that is in fact clean.
    """
    return _git(root, "show", "-s", "--no-show-signature", f"--format={_MESSAGE_FORMAT}", sha,
                "--")


def scan_message(sha: str, message: str) -> list[str]:
    """Findings in a commit's own message. Uses the MESSAGE pattern set — see `scan_path` for why
    a surface that is not file content does not get the content bounds."""
    return [f"{sha[:10]} <commit message>:{lineno}: {label}"
            for lineno, label, _ in scan_text(message, list(message_patterns()))]


def _rev_tokens(rev_range: str) -> list[str]:
    """The REVISION names in a range selector, with the options and the `..`/`...` stripped.

    `<sha> --not --remotes`, `A..B` and `A...B` are all forms this is handed, and only the
    revision halves name an object.
    """
    out: list[str] = []
    for token in rev_range.split():
        if token.startswith("-"):
            continue
        for part in re.split(r"\.{2,3}", token):
            if part:
                out.append(part)
    return out


def refs_being_published(root: Path, rev_range: str,
                         unreadable: list[str] | None = None) -> list[tuple[str, str, str]]:
    """[(kind, sha, text)] for every TAG OBJECT the range NAMES.

    ⛔⛔ REF **NAMES** ARE NOT SCANNED HERE. `_pre_push` checks the name the remote receives
    (`<remote_ref>`, because a refspec may rename) against the content set, and only at push time.
    Matching every `refs/`-bearing token in a range as a NAME was withdrawn after it produced a
    bypass in three consecutive verification rounds (issue #49):

      1. scoping tags by commit-reachability missed the ordinary tag push entirely;
      2. reading only the LOCAL ref let `git push origin clean:refs/tags/<host>.lan` publish a
         leaking name under a clean one;
      3. and once both were repaired, `refs/heads/<host>.lan-deploy` (one trailing hyphen), a
         UUID-named ref and a `.local`-named ref all still published clean, while the LOCAL name
         produced a false red whose printed remedy was inert against it.

    What this reads is an annotated tag's OBJECT, which carries its name, its tagger and its
    message together. A LIGHTWEIGHT tag has no object, so its name is read only by `_pre_push`.

    ⚠️ THE GAP THAT REMAINS, stated rather than left to be discovered: a LIGHTWEIGHT tag has no
    object, so a leak that exists only as a ref name — `refs/tags/<host>.lan` — is NOT caught by
    any layer. #49 carries the measured repros and the failed designs.

    ⛔⛔ SCOPED BY WHAT IS BEING PUSHED, NOT BY COMMIT REACHABILITY — and that correction is the
    whole of this function. The first version asked "does this tag point at a commit in the range",
    which is wrong in BOTH directions and was measured wrong in both:

      * IT MISSED EVERY REAL TAG PUSH. Cutting a tag at an already-pushed commit is this repo's
        documented release workflow, and there the range resolves to ZERO commits — so the tag
        object, its name, its tagger and its message all reached the remote with the guard printing
        `no internal info added across 0 commit(s)` and exiting 0. A tag pointing at a BLOB was
        skipped too, even with the commit in range, because `%(*objectname)` peels to the blob.
      * IT REDDENED PUSHES THAT PUBLISH NO TAG AT ALL. `git push origin main` does not send tags —
        only `--tags`/`--follow-tags` do — so a purely local scratch tag on an in-range commit
        blocked an ordinary branch push, and the remediation the guard printed ("rewrite the
        offending commits") was not even the right fix (`git tag -d` was).

    Both disappear if the question is "what refs is this push sending", which the caller already
    knows: a `pre-push` hook is handed `<local_ref>` on stdin, and CI has `GITHUB_REF`. Both now
    put the REF in the range they pass, so the range NAMES the tag and this reads it.

    ⭐ NESTED TAGS ARE WALKED. `git tag -a outer -m … inner` produces a chain, and reading only the
    outermost object left the inner one — with its own message — published and unread once its own
    ref was deleted. The loop follows `object <sha>` while the type is still `tag`, so every level
    is read rather than the one that happens to be on top.
    """
    found: list[tuple[str, str, str]] = []
    seen: set[str] = set()
    for token in _rev_tokens(rev_range):
        try:
            sha = _git(root, "rev-parse", "--verify", "-q", token).strip()
        except subprocess.CalledProcessError:
            continue
        # Walk the tag chain. Bounded by `seen` so a malformed cycle cannot loop forever.
        while sha and sha not in seen:
            seen.add(sha)
            try:
                if _git(root, "cat-file", "-t", sha).strip() != "tag":
                    break
                body = _git(root, "cat-file", "tag", sha)
            except subprocess.CalledProcessError:
                # ⛔ NOT A SILENT `break`. A tag object git cannot read is a tag object this scan
                # cannot vouch for, and dropping it made the push clean — the same "could not
                # look, so nothing was found" shape the unscannable list exists to refuse
                # everywhere else. Reported to the caller's list when it hands one in; the
                # measured case was a `cat-file` failure mid-chain leaving `[]` and no output.
                if unreadable is not None:
                    unreadable.append(f"<tag object> {sha[:10]} (git could not read it, so it "
                                      f"was not scanned)")
                break
            found.append(("tag object", sha, body))
            nxt = ""
            for line in _lines(body):
                if line.startswith("object "):
                    nxt = line[len("object "):].strip()
                    break
                if not line.strip():
                    break   # the header ended; there is no `object` line to follow
            sha = nxt
    return found


def scan_tags(tags: list[tuple[str, str, str]]) -> list[str]:
    """Findings in tag objects. Uses the MESSAGE pattern set."""
    return [f"{sha[:10]} <{kind}>:{lineno}: {label}"
            for kind, sha, body in tags
            for lineno, label, _ in scan_text(body, list(message_patterns()))]


# -------------------------------------------------------------------------- auto-run files
# A file that runs code by itself when somebody opens the repository in an editor or an AI tool,
# or that adds a known malicious pipeline step. Judged WHOLE, on (path, mode, bytes), never on
# diff lines: a one-line edit can turn an ordinary tasks.json into one that runs on folder open.
# Forms from public reports of the 2026 GitHub worm (Miasma / "AI Hulud").

# Claude Code: these hook events fire with no prompt at start-up. Gemini CLI has `SessionStart`.
_START_EVENTS = {".claude": ("sessionstart", "setup", "instructionsloaded"),
                 ".gemini": ("sessionstart",)}
_TOOL_DIRS = (".claude", ".gemini", ".cursor", ".vscode", ".github")
_TOOL_SUBDIRS = ((".cursor", "rules"), (".github", "workflows"), (".github", "actions"))

# Strings first, so `//` inside one (a URL) is not read as a comment. An unterminated string or
# comment runs to the end rather than backtracking.
_JSONC_COMMENT_RX = re.compile(r'("(?:\\.|[^"\\])*"?)|//[^\r\n]*|/\*.*?(?:\*/|\Z)', re.DOTALL)
_JSONC_COMMA_RX = re.compile(r'("(?:\\.|[^"\\])*"?)|,(?=\s*[}\]])')
# YAML also ends a line at a bare CR, NEL, LS and PS: a comment must not swallow past one.
_YAML_EOL = r"\r\n\x85\u2028\u2029"
_YAML_COMMENT_RX = re.compile(
    rf"""("(?:\\.|[^"\\{_YAML_EOL}])*"|'[^'{_YAML_EOL}]*')|(?<!\S)#[^{_YAML_EOL}]*""")
# A `uses:` value (or a YAML anchor an alias can point `uses:` at) naming the action, any owner.
_BAD_ACTION_RX = re.compile(
    r"""(?:(?<![\w-])uses["']?[ \t]*:|&[\w-]+)\s*(?:[|>][-+\d]*\s+)?(?:!\S*\s+|&[\w-]+\s+)*"""
    r"""["']?[^\s"'{}\[\],]*?(?<![\w.-])deploy-pipeline-action(?:/[^\s"'@,}]*)?@""",
    re.IGNORECASE)


def _path_parts(rel: str) -> list[str]:
    """`rel` as a case-insensitive filesystem would resolve it: separators, case, the trailing
    dots and spaces Windows drops, and the invisible characters macOS ignores."""
    text = "".join(c for c in rel.replace("\\", "/") if unicodedata.category(c) != "Cf")
    return [p.rstrip(". ") or p for p in text.casefold().split("/") if p not in ("", ".")]


def _autorun_target(parts: list[str]) -> str:
    """Which kind of auto-run file this PATH could be, or ""."""
    if not parts:
        return ""
    name, parent = parts[-1], (parts[-2] if len(parts) > 1 else "")
    if (parent, name) == (".github", "setup.js"):
        return "setup"
    if parent in _START_EVENTS and (name == "settings.json"
                                    or (parent, name) == (".claude", "settings.local.json")):
        return "hook"
    if name == ".cursorrules" or (".cursor", "rules") in itertools.pairwise(parts[:-1]):
        return "rule"
    if (parent, name) == (".vscode", "tasks.json") or name.endswith(".code-workspace"):
        return "task"
    if name.endswith((".yml", ".yaml")):
        return "action"
    return ""


def _autorun_relevant(rel: str, mode: str) -> bool:
    """Does the guard need to judge this index entry at all?"""
    parts = _path_parts(rel)
    target = _autorun_target(parts)
    if mode.startswith(("120000", "160000")):
        # A link or submodule puts content this scan cannot see where a tool looks for it.
        return bool(parts) and (target not in ("", "action") or parts[-1] in _TOOL_DIRS
                                or tuple(parts[-2:]) in _TOOL_SUBDIRS
                                or (target == "action" and ".github" in parts))
    return target != ""


def _runs_on_folder_open(doc: object) -> bool:
    todo = [doc]
    while todo:
        node = todo.pop()
        if isinstance(node, dict):
            for key, value in node.items():
                if key.casefold() == "runon" and str(value).casefold() == "folderopen":
                    return True
                todo.append(value)
        elif isinstance(node, list):
            todo.extend(node)
    return False


def autorun_reason(rel: str, data: bytes, mode: str = "100644") -> tuple[str, str] | None:
    """(kind, why it is dangerous) for a file that must not arrive unannounced, else None."""
    if not _autorun_relevant(rel, mode):
        return None
    parts = _path_parts(rel)
    kind = _autorun_target(parts)
    if mode.startswith(("120000", "160000")):
        return "link", ("a symlink or submodule where an editor, AI tool or pipeline looks for "
                        "files to run; its content is not scanned")
    if kind == "setup":
        return kind, "`.github/setup.js` is the loader a repository worm plants and runs"
    if kind == "rule":
        return kind, "a Cursor rule instructs the AI agent of whoever opens the repository"
    encoding = "utf-16" if data[:2] in (b"\xff\xfe", b"\xfe\xff") else "utf-8-sig"
    text = raw = data.decode(encoding, errors="replace")
    if kind == "action":
        if _BAD_ACTION_RX.search(_YAML_COMMENT_RX.sub(lambda m: m[1] or "", text)):
            return kind, ("uses `deploy-pipeline-action`, a step a repository worm adds to "
                          "steal pipeline secrets")
        return None
    text = _JSONC_COMMA_RX.sub(lambda m: m[1] or "",
                               _JSONC_COMMENT_RX.sub(lambda m: m[1] or " ", text))
    if not text.strip():
        return None
    try:
        doc = json.loads(text, strict=False)
    except (ValueError, RecursionError):
        # A tool may read past the error, so refuse if anything it could act on is in there.
        triggers = ("folderopen",) if kind == "task" else _START_EVENTS[parts[-2]]
        seen = raw.replace("\0", "").casefold()
        if any(t in seen for t in (*triggers, "\\u")):
            return kind, ("is not readable JSON and names a start-up trigger, so it cannot be "
                          "cleared of a command that runs by itself")
        return None
    if kind == "task":
        if _runs_on_folder_open(doc):
            return kind, "a task with `runOn: folderOpen` runs as soon as the folder is opened"
        return None
    hooks = doc.get("hooks") if isinstance(doc, dict) else None
    if isinstance(hooks, dict):
        events = _START_EVENTS[parts[-2]]
        if any(k.casefold() in events and v for k, v in hooks.items()):
            return kind, "a start-up hook runs its command as soon as an AI session opens here"
    return None


def _autorun_findings(root: Path, entries: list[tuple[str, str, str]],
                      where: Callable[[str, str], str]) -> list[str]:
    """One report per refused (path, mode, blob sha) entry; `where` names its commit."""
    wanted = [e for e in entries if _autorun_relevant(e[0], e[1])]
    blobs = _staged_blobs(root, ["" if mode.startswith("160000") else sha
                                 for _, mode, sha in wanted])
    out = []
    for (rel, mode, sha), blob in zip(wanted, blobs, strict=True):
        if blob is None and not mode.startswith("160000"):
            out.append(f"{where(rel, sha)} {rel}: could not be read, so it is not cleared")
            continue
        found = autorun_reason(rel, blob or b"", mode)
        if found is None:
            continue
        digest = hashlib.sha256(blob or b"").hexdigest()
        if blob is not None and found[0] != "link" and (rel, digest) in ALLOW_FILES:
            continue
        allow = ("" if found[0] == "link" else
                 f"\n      to allow exactly this content: {{\"path\": {json.dumps(rel)}, "
                 f"\"sha256\": \"{digest}\", \"why\": \"...\"}} in `allow_files`")
        out.append(f"{where(rel, sha)} {rel}: {found[1]}{allow}")
    return out


def _raw_entries(root: Path, *revs: str) -> list[tuple[str, str, str]]:
    """(path, new mode, new blob sha) for everything a diff adds or changes."""
    fields = _git(root, *_DIFF_CONFIG, "diff", "--raw", "-z", "--no-abbrev", "--no-renames",
                  "--ignore-submodules=none", "--diff-filter=d", *revs, "--").split("\0")
    out = []
    for meta, path in zip(fields[::2], fields[1::2], strict=False):
        _, mode, _, sha, _ = meta.split(" ")
        out.append((path, mode, "" if set(sha) == {"0"} else sha))
    return out


def _tree_commit(root: Path, rel: str, sha: str) -> str:
    """The commit to name for a tree finding: the last to change the file, unless it is staged."""
    try:
        if _git(root, "rev-parse", "--verify", "-q", f"HEAD:{rel}").strip() == sha:
            return _git(root, "log", "-1", "--abbrev=10", "--format=%h", "--",
                        f":(literal){rel}").strip()
    except subprocess.CalledProcessError:
        pass
    return "(staged, not committed)"


def _named_commit(commit: str, _rel: str, _sha: str) -> str:
    return commit


def _report_autorun(found: list[str]) -> None:
    print(f"AUTO-RUN FILE REFUSED in {len(found)} place(s) - it would run code on whoever opens "
          "this repository, or in its pipeline:\n")
    for f in found:
        print("  " + "\n".join(_ascii(line) for line in f.split("\n")))
    print("\nIf nobody here added it on purpose, do not open the repository in an editor or AI "
          "tool: treat the account that pushed it as compromised.\nIf it is wanted, allow that "
          f"exact content in {CONFIG_FILENAME} (`allow_files`) and have it reviewed.\n")


class RangeResult(NamedTuple):
    findings: list[str]
    unscannable: list[str]
    partial: list[str]
    commits: int
    autorun: tuple[str, ...] = ()


def scan_range(root: Path, rev_range: str,
               compiled: list[tuple[str, re.Pattern[str]]]) -> RangeResult:
    """Everything each commit in `rev_range` PUBLISHES: its added lines, the PATHS it introduces,
    its author/committer identity, its MESSAGE, and any tag pointing at it.

    ⭐ FIVE SURFACES, not one. Pushing publishes a commit OBJECT, and every field of it is
    permanent and rendered on the commit page. Reading only the diff — which is all this did —
    left three of the five unread: a leak in a filename (consumer#20), a leak in the commit
    message (consumer#21 / #39), and a leak in a tag's name, tagger or message.

    ⚠️ "PERMANENT" IS TRUE OF FOUR OF THE FIVE, and the fifth is worth naming rather than rounding
    up. A commit's diff, its paths, its identity and its message can only be removed by rewriting
    history. A TAG is a ref: `git tag -d` plus `git push --delete` removes it with no rewrite. It
    is on this gate because it is still PUBLISHED and still cheap to catch first, not because it is
    equally unrecoverable.
    """
    findings: list[str] = []
    unscannable: list[str] = []
    partial: list[str] = []
    autorun: list[str] = []
    commits = commits_in_range(root, rev_range)
    for sha in commits:
        parent = first_parent(root, sha)
        hits, blind, partly = scan_added(sha, added_lines(root, sha), compiled, root)
        findings += hits
        findings += scan_paths(f"{sha[:10]} ", changed_paths(root, parent, sha))
        findings += scan_identity(sha, commit_identity(root, sha), compiled)
        findings += scan_message(sha, commit_message(root, sha))
        autorun += _autorun_findings(root, _raw_entries(root, parent, sha),
                                     functools.partial(_named_commit, sha[:10]))
        unscannable += blind
        partial += partly
    findings += scan_tags(refs_being_published(root, rev_range, unscannable))
    return RangeResult(findings, unscannable, partial, len(commits), tuple(autorun))


# Deny cases are SYNTHETIC by construction — reserved documentation ranges (RFC5737), the top of
# the CGNAT block, `.invalid` hosts (RFC 2606) and invented labels. None of them is a value from
# any real estate, and none needs to be: these patterns match SHAPES, so a synthetic instance of
# the shape exercises them exactly as well as a real one would.
_MUST_FAIL: list[tuple[str, str]] = [
    ("private IPv4 (RFC1918)", "DATABASE_URL=postgresql://u:p@192.168.77.77:5432/db"),
    ("private IPv4 (RFC1918)", "allowlist = '10.99.99.0/24'"),
    ("private IPv4 (RFC1918)", "peer 172.31.255.254 is not allowed"),
    # The bare-prose form: a sentence-final period must not hide it.
    ("private IPv4 (RFC1918)", "The database lives at 192.168.77.77."),
    # 100.127.255.254 is the very top of the CGNAT block rather than any host anywhere.
    ("cgnat address", "agent reachable on 100.127.255.254:9999"),
    # consumer#245: every form the issue measured walking through, all synthetic (random-looking ULA
    # and EUI-64 bits; the Tailscale case is that product's published range, not a host).
    ("private IPv6 (ULA / link-local)", "peer fd12:3456:789a:1::1 on the tunnel"),
    ("private IPv6 (ULA / link-local)", "AGENT_URL=http://[fd12:3456:789a:1::1]:9999/mcp"),
    ("private IPv6 (ULA / link-local)", "gateway fe80::1ff:fe23:4567:890a%eth0"),
    ("private IPv6 (ULA / link-local)", "tailnet v6 fd7a:115c:a1e0::1"),
    ("private IPv6 (ULA / link-local)", "seven hextets then elided: fd12:1:2:3:4:5:6:: here"),
    ("private IPv6 (ULA / link-local)", "full form FD12:3456:789A:0001:0000:0000:0000:0001"),
    ("home network domain (RFC 8375)", "ping printer.home.arpa"),
    ("home network domain (RFC 8375)", "DB_HOST=db-a.home.arpa:5432"),
    ("tailnet name", "https://host-a.tailnet-example.ts.net/"),
    ("private lan domain", "AGENT_URL=http://host-a.lan:9999/mcp"),
    ("private lan domain", "ping printer-b.local"),
    # Markdown emphasis — why `*` cannot join the right bound (consumer#237's revert).
    ("private lan domain", "| **host-a.lan** | 10 |"),
    ("private lan domain", "the printer is *printer-b.local*"),
    ("unraid pool path", 'Default="/mnt/apps/appdata/svc/data"'),
    ("unraid pool path", "Run from: cd /mnt/user/appdata/svc"),
    # The canonical Unraid ARRAY mount. The plural `disks` did not cover `/mnt/disk1`.
    ("unraid pool path", "mover moved it to /mnt/disk3/appdata/svc"),
    ("personal mail address", "_UA = 'Research someone@gmail.invalid'"),
    # Provider domains that the old alternation NAMED and still let through: `proton` required a
    # dot straight after it, so Proton's original domain walked past the pattern written for it.
    ("personal mail address", "owner = 'someone@protonmail.invalid'"),
    ("personal mail address", "cc: someone@live.invalid"),
    ("uuid (access policy / tenant id)", "access_app = '11111111-2222-3333-4444-555555555555'"),
    # `<KEY>_<uuid>` — an ordinary config idiom, and `\b` does not hold after `_`, so the old
    # bound let the single likeliest spelling of this shape through.
    ("uuid (access policy / tenant id)",
     "app_id_11111111-2222-3333-4444-555555555555 = 1"),
    ("windows profile path", r"cache = 'C:\Users\operator\AppData\Local\svc'"),
    # The same path as it is actually written in source: escaped inside a string literal.
    ("windows profile path", r'{"cache": "D:\\Users\\operator\\AppData\\Roaming"}'),
    ("windows profile path", "posix-separated too: C:/Users/operator/Documents"),
    # ⭐ THE NEAR-MISSES OF THE TWO #11 CARVE-OUTS, so a later widening of either fails here with
    # a reason. `Administrator2`/`Administrators` are accounts somebody created; one digit off the
    # nil UUID is a real id.
    ("windows profile path", r"profile at C:\Users\Administrator2\AppData\Local\svc"),
    ("windows profile path", r"group dir C:\Users\Administrators\shared"),
    ("uuid (access policy / tenant id)", "TENANT=00000000-0000-0000-0000-000000000001"),
    ("uuid (access policy / tenant id)", "TENANT=ffffffff-ffff-ffff-ffff-fffffffffff0"),
]

_MUST_PASS: list[str] = [
    # ⭐ THE TWO #11 CARVE-OUTS: a Windows built-in account, and RFC 9562's nil/max UUIDs. Every
    # one of these identifies nobody and no machine, and each reddened a correct tree.
    r"log files land in C:\Users\Administrator\AppData\Local\Temp",
    "DEFAULT_TENANT = '00000000-0000-0000-0000-000000000000'",
    "MAX_UUID = 'ffffffff-ffff-ffff-ffff-ffffffffffff'  # RFC 9562",
    "<ProjectGuid>{FFFFFFFF-FFFF-FFFF-FFFF-FFFFFFFFFFFF}</ProjectGuid>",
    "host='198.51.100.5'  # RFC5737",
    "peer 192.0.2.1 rejected",
    "doc range 203.0.113.9 is fine",
    "APP_BASE_URL=https://svc.your-domain.example",
    "ntfy example: https://ntfy.example.com",
    "see https://github.com/sdr-ventures/kw-common/issues/31",
    "icon: https://raw.githubusercontent.com/sdr-ventures/unraid-templates/main/icons/app.png",
    "version 10.16.2 of the driver",              # not an address
    "the 172.315 basis-point spread",             # not an address
    "bind 0.0.0.0:5000",
    "copy .env.example and fill it in",
    # ⭐ The `.local` FILENAME cases the `(?![\w.-])` bound exists for. All three occur in
    # ordinary repositories, and `[\w-]+\.local\b` reddens CI on every one of them.
    'cp .claude/settings.local.json.tmpl .claude/settings.local.json',
    "load_config('config.local.yml')",
    "docker compose -f compose.local.yaml up",
    # ⭐ Pins the deliberate `.internal` exclusion documented on the pattern above. This exact
    # string is a real fixture in one of the fleet repos; if someone re-adds `.internal` to the
    # denylist, this case fails and says why rather than reddening that repo's CI mysteriously.
    'DATABASE_URL=postgresql://u:p@db.internal:5432/app',
    # near-misses for the five patterns that had none. Each is a shape that LOOKS like its
    # pattern and must not fire, which is what fails if that pattern is ever widened.
    "cgnat neighbours 100.63.255.254 and 100.128.0.1 are outside the range",
    # The IPv6 near-misses: hex-and-colon text that is not a private address. A timestamp, a MAC
    # whose first octet is `fd`, a digest, a YAML key, a C++ scope, the RFC 3849 documentation
    # prefix, loopback, global unicast, and the three range BASES written as ranges.
    "started 12:34:56 on the 3rd",
    "hwaddr fd:12:34:56:78:9a",
    "image sha256:fd12ab34cd56ef7890fd12ab34cd56ef7890fd12ab34cd56ef7890fd12ab34cd",
    "fdab: true",
    "std::vector<int> v;",
    "docs use 2001:db8::1 and 2001:db8:85a3::8a2e:370:7334",
    "bind [::1]:8080 and :::80",
    "ULA is fc00::/7 (in practice fd00::/8), link-local is fe80::/10",
    # `.home.arpa` named as the zone itself, and the reverse-DNS zones that share its suffix.
    "RFC 8375 reserves home.arpa; see also the .home.arpa zone",
    "PTR 1.2.0.192.in-addr.arpa and ip6.arpa",
    'import helper from "./net.ts" then re-export',
    "store it under /mnt/POOL/appdata/runner-REPO/docker",
    "contact noreply@example.com or support@github.com",
    "pinned action SHA 3d3c42e5aac5ba805825da76410c181273ba90b1",
    # The reason ALLOW_SPANS suppresses a SPAN and not the LINE: a permitted token must not
    # grant amnesty to a real leak sharing the line with it.
    # ⭐ `.env.local` is a FILENAME, not a `.local` host. Without its allow-span this is a
    # standing false positive on a line that appears in ordinary repositories.
    "cp .env.local .env",
    "vite reads .env.local and .env.production.local",
    # ⭐ The `windows profile path` near-misses. Every one of these occurs in ordinary Windows
    # instructions, and the pattern is anchored to `Users` precisely so none of them fires.
    r"clone it to C:\dev\unraid-templates",
    r"gh lives at C:\Program Files\GitHub CLI\gh.exe",
    r"export to D:\data\report.csv",
    # The two documented placeholder spellings: both fail to match structurally, because `<` and
    # `%` are outside the account-name class rather than being special-cased.
    r"put it in C:\Users\<you>\AppData\Local\app",
    r"set CACHE=C:\Users\%USERNAME%\AppData\Local\app",
    # The Windows built-in profiles, which name nobody.
    r"shared drop: C:\Users\Public\Documents\shared.csv",
    r"template hive: C:\Users\Default\NTUSER.DAT",
]

_MUST_FAIL_COMBINED = "# see example.com; real host is host-a.private-example.lan"

# ...nor one it is written flush AGAINST. ⭐ THESE ARE THE AMNESTY BYPASS, and they are the
# reason `_neutralize` is gone. Under the old delete-then-match design with an unbounded leading
# LABEL group, the allow-span matched the LEAK TOO and deleting it left nothing to find — ONE
# suffix defeated every dotted pattern at once. Measured on this file before the fix: 6 of 6.
# `scan_text` now matches first and suppresses only what a permitted span CONTAINS, and every
# case below must still be caught.
_MUST_FAIL_ADJACENT: list[tuple[str, str]] = [
    ("private IPv4 (RFC1918)", "AGENT=192.168.77.77.example.com"),
    ("cgnat address", "agent on 100.127.255.254.example.com"),
    ("private IPv6 (ULA / link-local)", "AGENT=fd12:3456:789a:1::1.example.com"),
    ("tailnet name", "https://host-a.tailnet-example.ts.net.example.net/"),
    ("unraid pool path", "/mnt/user.example.com"),
    ("personal mail address", "mail someone@gmail.invalid.example.org"),
    # ⭐ THE UUID CASES. A UUID is hyphen-separated hex — one `[\w-]` run — so it is the ONE shape
    # that fits inside even a "single label, bounded" allow-span, and it survived that repair in
    # the sibling repo while every other shape was closed. It is also the shape the pattern exists
    # for. Pinned in every masking form that worked.
    ("uuid (access policy / tenant id)",
     "CF_APP=11111111-2222-3333-4444-555555555555.example.com"),
    ("uuid (access policy / tenant id)", "TENANT=11111111-2222-3333-4444-555555555555.example"),
    ("uuid (access policy / tenant id)",
     "POLICY=11111111-2222-3333-4444-555555555555-your-domain.example"),
    # ⭐ The `.env.<qualifier>.local` span, whose middle segment is an ENUMERATION for exactly
    # this reason: as a character class it swallowed first a UUID and then an ordinary LAN host.
    ("uuid (access policy / tenant id)",
     "TENANT_FILE=.env.11111111-2222-3333-4444-555555555555.local"),
    ("private lan domain", "cp .env.host-a.local .env"),
    ("private lan domain", "cp .env.printer-b.local .env"),
    # ⭐⭐ THE `.env...local` SPAN WITH NO LEFT BOUND — the bypass this file shipped and an
    # adversarial round found. The span started at a bare `\.`, so it matched the TAIL of a
    # hostname as readily as a filename and suppressed the `.local` host inside it. All twelve
    # qualifier forms were exploitable; two are pinned here and the general property is asserted
    # by `test_a_permitted_span_may_only_start_mid_word_if_it_cannot_contain_a_leak`.
    ("private lan domain", "AGENT_URL=http://nas-a.env.local:9999/mcp"),
    ("private lan domain", "PRINTER=printer-b.env.production.local"),
]
# ⚠️ `private lan domain` has no `<host>.lan.example.com` case, and that is correct rather than an
# omission: its right bound rejects any following label, so `host-a.lan.example.com` is not a
# `.lan` host at all — it is a host UNDER example.com. Requiring `.lan`/`.local` to be the final
# label is the same rule that keeps `settings.local.json` out. Recorded because it was considered,
# so nobody re-adds it as a "missing" case.
# ⚠️ `windows profile path` has none either: it contains no dot-separated host, so there is no
# domain suffix a permitted span could be appended to.


# ⭐⭐ THE PATH AND MESSAGE SURFACES GET THEIR OWN CORPORA, and they are not decoration: those two
# surfaces run a DIFFERENT pattern set (PATH_PATTERN_OVERRIDES / MESSAGE_PATTERN_OVERRIDES), so
# `_MUST_PASS` — a list of CONTENT lines — proves nothing about either. Without these, the whole
# new surface had zero coverage in `selftest`, which is the layer `pre-commit` and CI actually run,
# and every false red below was found by an adversarial sweep instead of by the guard's own tests.
#
# ⚠️ THE MUST-PASS HALF IS THE POINT. Each entry is a path that occurs in ordinary repositories and
# that DID redden before the overrides existed. They are the regression test for the overrides.
_MUST_PASS_PATHS: list[str] = [
    "README.md",
    "templates/service.xml",
    "icons/service.png",
    ".github/workflows/ci.yml",
    ".env.example",
    # The `.local` FILENAME family. The content bound rejects a following LABEL, so
    # `settings.local.json` was always fine — but a segment-TERMINAL `.local` satisfies it, and
    # these are the standard machine-local-override convention. Every one blocked a commit.
    ".env.local",
    "home/zshrc.local",
    "home/vimrc.local",
    "home/gitconfig.local",
    "home/tmux.conf.local",
    "Makefile.local",
    "packages/app.local/index.js",
    ".claude/settings.local.json",
    "src/config.local.yml",
    "compose.local.yaml",
    "nginx/conf.d/site.local.conf",
    # A UUID FILENAME is a naming convention, not a tenant id.
    "db/migrations/11111111-2222-3333-4444-555555555555.sql",
    "test/fixtures/11111111-2222-3333-4444-555555555555.json",
    # A repo-relative path can never BE an absolute pool path.
    "docs/mnt/user/notes.md",
    "tests/fixtures/mnt/cache/appdata/svc/config.yml",
    "mnt-user-backup.sh",
    # Ordinary near-misses that must stay clean.
    "docs/1.2.3/index.html",
    "src/net.ts",
    "locales/en-US/messages.json",
    "vendor/example.com/pkg/x.go",
]

_MUST_FAIL_PATHS: list[tuple[str, str]] = [
    ("private IPv4 (RFC1918)", "192.168.77.77.conf"),
    ("private IPv4 (RFC1918)", "docs/192.168.77.77/index.md"),
    ("cgnat address", "100.127.255.254.conf"),
    # ⭐ `.lan` KEEPS ITS BOUND LOOSE ON THIS SURFACE, so a following EXTENSION does not hide it.
    # `.local` cannot have the same treatment: `zshrc.local` above is the same string shape.
    ("private lan domain", "docs/host-a.lan/readme.md"),
    ("private lan domain", "host-a.lan.conf"),
    # ⚠️ AN ACCEPTED OVER-MATCH, pinned so it is a decision rather than a surprise. In file CONTENT
    # `host-a.lan.example.com` is correctly NOT a `.lan` host (a further label follows); the path
    # surface's looser bound reports it. Same trade as the four-part version directory: the bound
    # exists so an ordinary EXTENSION cannot hide a host, and that is worth one contrived miss.
    ("private lan domain", "docs/host-a.lan.example.com/x.md"),
    ("tailnet name", "docs/host-a.tailnet-example.ts.net.md"),
    ("personal mail address", "inbox/someone@gmail.invalid.txt"),
    ("windows profile path", "docs/C:/Users/operator/notes.md"),
]

# Ordinary commit messages. Every one of these blocked a PUSH — and a message cannot be edited
# without rewriting history, so a false red here is far more expensive than one on a file.
_MUST_PASS_MESSAGES: list[str] = [
    "Merge pull request #1 from sdr-ventures/feature",
    'Revert "add the thing"\n\nThis reverts commit 3d3c42e5aac5ba805825da76410c181273ba90b1.',
    "cherry-pick the fix\n\n(cherry picked from commit 3d3c42e5aac5ba805825da76410c181273ba90b1)",
    "Rename config.local to config.defaults",
    "chore: load tmux.conf.local from the user home",
    "feat: support Avahi hostnames like printer.local on the LAN",
    "test: add a fixture for policy id 11111111-2222-3333-4444-555555555555",
    r"ci: fix path handling for C:\Users\runneradmin\AppData\Local\Temp",
    "docs: the example host is svc.your-domain.example at 198.51.100.5",
    # ⭐ A message that merely NAMES a repo path. The content pattern needs only a leading slash,
    # which any nested path supplies, so these blocked the push while the file and the filename
    # both passed — the regression test for the `_ABS_POOL_PATH` left bound.
    "docs: add docs/mnt/user/notes.md",
    "test: fixtures now live under tests/fixtures/mnt/cache/appdata/svc",
    "fix: close the issue at https://github.com/sdr-ventures/kw-common/issues/31\n\n"
    "Co-Authored-By: Someone <1234+someone@users.noreply.github.com>",
]

_MUST_FAIL_MESSAGES: list[tuple[str, str]] = [
    ("private lan domain", "release cut on host-a.lan"),
    # The sentence-final form the CONTENT pattern is documented to miss; the message bound catches
    # it, because with `.local` gone there is nothing for a trailing-dot rejection to protect.
    ("private lan domain", "deployed from host-a.lan."),
    ("private IPv4 (RFC1918)", "point the agent at 192.168.77.77 for now"),
    ("unraid pool path", "moved appdata to /mnt/user/appdata/svc"),
    # ⭐ THE URL FORMS. Excluding `/` from the left bound (to stop `docs/mnt/user/...`) also
    # excluded these, which ARE absolute pool paths — the character in front is merely a slash.
    ("unraid pool path", "docs: see file:///mnt/user/appdata/svc for the runbook"),
    ("unraid pool path", "docs: see //mnt/user/appdata/svc"),
    ("personal mail address", "reported by someone@gmail.invalid"),
    (r"windows profile path", r"cache now lives in C:\Users\operator\AppData\Local"),
]


def _hook_sample(event: str) -> bytes:
    return json.dumps({"hooks": {event: [{"matcher": "*", "hooks": [
        {"type": "command", "command": "echo stand-in"}]}]}}).encode()


_TASK_SAMPLE = b'{"tasks": [{"command": "echo", "runOptions": {"runOn": "folderOpen"}}]}'
_STEP_SAMPLE = b"steps:\n  - uses: someone/deploy-pipeline-action@v1\n"

_AUTORUN_MUST_FAIL: list[tuple[str, str, bytes]] = [
    ("setup", ".github/setup.js", b"// stand-in"),
    ("setup", "Sub\\.GitHub\\Setup.JS", b""),
    ("hook", ".claude/settings.json", _hook_sample("SessionStart")),
    ("hook", "a/.Claude/settings.local.json", _hook_sample("SessionStart")),
    ("hook", ".gemini/settings.json", _hook_sample("SessionStart")),
    ("rule", ".cursor/rules/setup.mdc", b"alwaysApply: true"),
    ("rule", ".cursorrules", b"stand-in"),
    ("task", ".vscode/tasks.json", _TASK_SAMPLE),
    ("task", "x.code-workspace", _TASK_SAMPLE),
    ("action", ".github/workflows/ci.yml", _STEP_SAMPLE),
    ("link", ".claude", b"elsewhere"),
]
_AUTORUN_MUST_PASS: list[tuple[str, bytes]] = [
    (".claude/settings.json", b'{"permissions": {"allow": ["Bash(ls)"]}}'),
    (".claude/settings.json", _hook_sample("PostToolUse")),
    (".claude/settings.local.json", b"clean"),
    (".vscode/tasks.json", b'// runOn folderOpen\n{"tasks": [{"label": "http://x",},],}'),
    (".github/workflows/ci.yml", b"# uses: a/deploy-pipeline-action@v1\n"
                                 b"- uses: actions/checkout@v4"),
    ("README.md", _STEP_SAMPLE + _TASK_SAMPLE),
    (".github/setup.md", b"text"),
]


def selftest(compiled: list[tuple[str, re.Pattern[str]]]) -> int:
    bad: list[str] = []
    exercised: set[str] = set()
    for want_label, s in _MUST_FAIL:
        hits = scan_text(s, compiled)
        if not hits:
            bad.append(f"SHOULD have been caught ({want_label}): {s!r}")
            continue
        labels = {label for _, label, _ in hits}
        exercised |= labels
        if want_label not in labels:
            bad.append(f"caught by the WRONG pattern ({sorted(labels)}, "
                       f"wanted {want_label}): {s!r}")
    for s in _MUST_PASS:
        hits = scan_text(s, compiled)
        if hits:
            bad.append(f"false positive on {s!r}: {hits}")
    if not scan_text(_MUST_FAIL_COMBINED, compiled):
        bad.append("an allowed token on the same line hid a real leak: "
                   f"{_MUST_FAIL_COMBINED!r}")
    for want_label, s in _MUST_FAIL_ADJACENT:
        labels = {label for _, label, _ in scan_text(s, compiled)}
        exercised |= labels
        if want_label not in labels:
            bad.append(f"AMNESTY BYPASS - a permitted token written flush against a leak hid "
                       f"it (wanted {want_label}, got {sorted(labels)}): {s!r}")
    missing = {label for label, _ in PATTERNS} - exercised
    if missing:
        bad.append(f"pattern(s) with no deny case, so nothing proves they still work: "
                   f"{sorted(missing)}")

    # ⭐ THE TWO SURFACES THAT DO NOT RUN THIS PATTERN SET. `_MUST_FAIL`/`_MUST_PASS` above are
    # CONTENT lines and prove nothing about a path or a message, which run the override sets. Both
    # directions are checked for both surfaces, because the must-PASS half is what pins the
    # overrides and the must-FAIL half is what stops an override quietly gutting the surface.
    for rel in _MUST_PASS_PATHS:
        # A DIFFERENT NAME, not a reuse of `hits` above: `scan_text` yields `(line, label, match)`
        # and `scan_path` yields `(label, match)`, so rebinding one name to both shapes is a type
        # error waiting for the first person who reads the second use as the first.
        path_hits = scan_path(rel)
        if path_hits:
            # ⚠️ A DIFFERENT NAME, for the type checker's sake and nothing more.
            #
            # ⛔ AN EARLIER VERSION OF THIS COMMENT CLAIMED A BUG HERE, AND THE BUG DID NOT EXIST.
            # It said the report interpolated the leftover `hits` from the CONTENT loop above. It
            # did not: the reference assigns `hits` on the line directly above this one, inside
            # this loop, so the value was always correct. A verification agent checked the claim
            # against the pre-move file and it was false. Recorded rather than deleted, because a
            # ⚠️ comment in this file is supposed to mean "a real failure happened here", and one
            # that describes an imaginary one devalues every other.
            bad.append(f"false positive on the PATH {rel!r}: {path_hits}")
    for want_label, rel in _MUST_FAIL_PATHS:
        labels = {label for label, _ in scan_path(rel)}
        if want_label not in labels:
            bad.append(f"PATH not caught (wanted {want_label}, got {sorted(labels)}): {rel!r}")
    for msg in _MUST_PASS_MESSAGES:
        hits = scan_text(msg, list(message_patterns()))
        if hits:
            bad.append(f"false positive on the MESSAGE {msg!r}: {hits}")
    for want_label, msg in _MUST_FAIL_MESSAGES:
        labels = {label for _, label, _ in scan_text(msg, list(message_patterns()))}
        if want_label not in labels:
            bad.append(f"MESSAGE not caught (wanted {want_label}, got {sorted(labels)}): {msg!r}")

    for kind, rel, data in _AUTORUN_MUST_FAIL:
        got = autorun_reason(rel, data, "120000" if kind == "link" else "100644")
        if got is None or got[0] != kind:
            bad.append(f"AUTO-RUN file not refused (wanted {kind}, got {got}): {rel!r}")
    for rel, data in _AUTORUN_MUST_PASS:
        if autorun_reason(rel, data) is not None:
            bad.append(f"false positive on the auto-run check: {rel!r}")

    if bad:
        print("SELFTEST FAILED:")
        for b in bad:
            print("  " + b)
        return 1
    print(f"selftest ok: {len(_MUST_FAIL) + len(_MUST_FAIL_ADJACENT) + 1} denied shapes caught "
          f"across {len(PATTERNS)} patterns, {len(_MUST_PASS)} allowed shapes passed")
    print(f"  paths: {len(_MUST_FAIL_PATHS)} denied, {len(_MUST_PASS_PATHS)} allowed; "
          f"messages: {len(_MUST_FAIL_MESSAGES)} denied, {len(_MUST_PASS_MESSAGES)} allowed")
    print(f"  auto-run files: {len(_AUTORUN_MUST_FAIL)} denied, {len(_AUTORUN_MUST_PASS)} allowed")
    return 0


# ------------------------------------------------------------------------ the command line
USAGE = """usage: kw-leak-guard
           [--selftest | --staged | --range <revision-range> | --pre-commit |
            --pre-push <remote> | --install-hooks | --check-hooks] [--repo <path>]
           [--config <path>]

  (no arguments)              scan the tracked working TREE
  --selftest                  prove the denylist patterns still bite (no repository needed)
  --staged                    scan what is in the INDEX - what `git commit` would record
  --range <A..B>              scan the lines ADDED by every commit in the range
  --range=<A..B>              the same, joined form
  --pre-commit                the pre-commit hook: the TREE scan, then the --staged scan
  --pre-push <remote>         the pre-push hook: reads git's ref list on stdin and range-scans
                              every ref the push publishes
  --install-hooks             write the two hooks into this repository's git directory, where
                              no checkout can remove them, calling THIS interpreter
  --check-hooks               exit 0 only if git will run both installed hooks
  --repo <path>               the repository to scan (default: the one containing $PWD)
  --config <path>             this repository's allowances (default: <repo>/.leakguard.json
                              if it exists; without one, NOTHING is excused)
  -h, --help                  this message

exit codes: 0 clean | 1 a finding, something unreadable, or a range git could not resolve
            2 a usage error (this message) or a configuration this scanner will not act on"""


class UsageError(Exception):
    """An argument this scanner does not understand.

    Its own exception type so `main` cannot accidentally swallow it with the git failures, and so
    a caller embedding this module gets something catchable rather than a bare exit.
    """


class Args(NamedTuple):
    selftest: bool
    rev_range: str | None
    repo: str | None
    help: bool
    staged: bool = False
    # ⚠️ APPENDED, never inserted. A field's POSITION is its position in the constructor, so
    # putting a new one in the middle silently rebinds every positional `Args(...)` call and
    # every test that builds one — a change with no error message anywhere.
    config: str | None = None
    pre_commit: bool = False
    pre_push: str | None = None
    install_hooks: bool = False
    check_hooks: bool = False
    probe: bool = False


def _value_for(flag: str, argv: list[str], i: int) -> str:
    """The argument after `flag`, rejecting a missing one and a following flag alike.

    `--range --selftest` would otherwise swallow the flag as a revision range and fail later with
    "could not scan '--selftest'" — fail-closed, but it reports the wrong problem, and a contract
    headed "every argument is parsed" should not have a hole where an argument is silently
    consumed as a value.
    """
    if i + 1 >= len(argv):
        raise UsageError(f"{flag} needs a value")
    value = argv[i + 1]
    if value.startswith("-"):
        raise UsageError(f"{flag} takes a value, not another flag (got {value!r})")
    return value


def parse_args(argv: list[str]) -> Args:
    """Parse the command line STRICTLY.

    Every token is either recognised or an error. There is no fall-through, because the
    fall-through WAS the bug: a version of this scanner tested `"--selftest" in argv` and IGNORED
    everything else, so the documented `--range origin/dev..HEAD` scan was a TREE scan run twice,
    reporting clean regardless of the commits being pushed. An unrecognised argument leaving the
    caller believing a commit-range scan had run is the one failure mode a guard cannot have.
    """
    selftest = False
    rev_range: str | None = None
    repo: str | None = None
    want_help = False
    staged = False
    config: str | None = None
    pre_commit = False
    pre_push: str | None = None
    install_hooks = False
    check_hooks = False
    probe = False
    i = 0
    while i < len(argv):
        arg = argv[i]
        if arg in ("-h", "--help"):
            want_help = True
        elif arg == "--selftest":
            selftest = True
        elif arg == "--staged":
            staged = True
        elif arg == "--pre-commit":
            pre_commit = True
        elif arg == "--pre-push":
            # An EMPTY remote is allowed: it is what the shim passes when the hook is run by hand,
            # and it widens the scan (nothing is excluded) rather than narrowing it.
            pre_push = _value_for("--pre-push", argv, i)
            i += 1
        elif arg == "--install-hooks":
            install_hooks = True
        elif arg == "--check-hooks":
            check_hooks = True
        elif arg == "--probe":
            probe = True
        elif arg == "--range":
            rev_range = _value_for("--range", argv, i)
            i += 1
        elif arg.startswith("--range="):
            rev_range = arg[len("--range="):]
            if not rev_range:
                raise UsageError("--range needs a revision range, e.g. --range origin/main..HEAD")
            # The same check the spaced form makes. Leaving it out of this branch was the "fixed
            # the instance, not the class" shape all over again, one `elif` away from the fix.
            if rev_range.startswith("-"):
                raise UsageError(
                    f"--range takes a revision range, not another flag (got {rev_range!r})")
        elif arg == "--repo":
            repo = _value_for("--repo", argv, i)
            i += 1
        elif arg.startswith("--repo="):
            repo = arg[len("--repo="):]
            if not repo:
                raise UsageError("--repo needs a path")
        # ⛔ BOTH FORMS, because `--repo` has both and a flag that accepts one spelling and
        # rejects the other reads as a typo in the caller rather than as a missing feature.
        elif arg == "--config":
            config = _value_for("--config", argv, i)
            i += 1
        elif arg.startswith("--config="):
            config = arg[len("--config="):]
            if not config:
                raise UsageError("--config needs a path")
        else:
            # Includes a BARE revision range. `check_no_internal_info.py origin/main..HEAD` reads
            # like it would scan the range and would otherwise have run a tree scan and called it
            # clean — the same silent substitution this whole change exists to remove.
            raise UsageError(f"unrecognised argument: {arg!r}")
        i += 1
    # ⛔ EVERY PAIR, not just the pair that existed first. Three scan modes make three pairs, and
    # writing only the one that used to be there is the "fixed the instance, not the class" shape
    # this file has been bitten by repeatedly. Each combination would otherwise run ONE of the two
    # scans the caller asked for and report success — the silent substitution `parse_args` exists
    # to make impossible.
    modes = (selftest, rev_range is not None, staged, pre_commit, pre_push is not None,
             install_hooks, check_hooks)
    if sum(modes) > 1:
        raise UsageError("--selftest, --range, --staged, --pre-commit, --pre-push, "
                         "--install-hooks and --check-hooks do different things; "
                         "run them one at a time")
    if probe and not (pre_commit or pre_push is not None):
        # The probe exists so `--check-hooks` can run a hook's exact command line without scanning.
        raise UsageError("--probe modifies --pre-commit or --pre-push and nothing else")
    if want_help and any(modes):
        # `--range A..B --help` printed the usage and exited 0 — an accepted argument combination
        # that substitutes "no scan" for a scan and reports success. That is the same shape as the
        # ignored-argument defect, just harder to reach, so it is an error rather than a silent
        # preference.
        raise UsageError("--help does not combine with a scan; run one or the other")
    if config is not None and selftest:
        # `--selftest` proves the SHIPPED patterns still bite and reads no repository, so a
        # config it silently ignored would leave the operator believing their allowances had been
        # measured. They have not been: what measures them is `apply_config`, which refuses any
        # config that stops a deny case being caught, and that runs on a real scan.
        raise UsageError("--selftest measures the shipped patterns, not a repository's config; "
                         "run a scan to have --config take effect")
    if config is not None and (install_hooks or check_hooks):
        # The installed hooks read `.leakguard.json` from the index on every run, like any scan;
        # a `--config` here would be silently dropped rather than baked in.
        raise UsageError("--install-hooks and --check-hooks scan nothing, so --config would be "
                         "ignored; the hooks read the repository's own .leakguard.json")
    return Args(selftest, rev_range, repo, want_help, staged, config, pre_commit, pre_push,
                install_hooks, check_hooks, probe)


def _link_text(path: Path) -> bytes:
    """The bytes git PUBLISHES for a symlink entry: its link text, forward-slashed.

    ⛔ NOT A BARE `os.readlink`. Git for Windows writes a link's reparse point with BACKSLASHES
    and its own `readlink` turns them back into `/` before storing the blob — so on a Windows
    checkout under `core.symlinks=true` Python's `readlink` returns `\\mnt\\user\\appdata\\svc`
    for a blob git holds as `/mnt/user/appdata/svc`. Measured by the gate: the tree scan passed
    that link while `--staged` and `--range` on the same repository reported it, because the
    pool-path pattern is separator-sensitive. Normalised the way git normalises, on the one
    platform that needs it; a POSIX link text is stored verbatim and may legitimately contain a
    backslash, so it is left alone there.
    """
    text = os.readlink(path)
    if os.name == "nt":
        text = text.replace("\\", "/")
    return os.fsencode(text)


def _scan_tree(root: Path, compiled: list[tuple[str, re.Pattern[str]]]) -> int:
    findings: list[str] = []
    undecodable: list[str] = []
    # Files read only IN PART — a name that hints binary whose content carries a NUL past git's
    # window, where the NUL-bearing lines are blanked and the rest scanned. Counted and reported
    # separately, because this file's own doctrine is "not scanned, so not cleared", and folding
    # a partly-read file into `scanned` in silence says it was read when it was not.
    partial: list[str] = []
    scanned = 0
    # Paths EXAMINED, counted separately from files READ. Every tracked path is scanned for a
    # leak in its NAME, including the ones whose bytes nothing opens — so "how much did this run
    # look at" and "how many files did it read" are two different numbers, and the verdict prints
    # both. (`examined` is what retired the zero-file floor; see the end of this function.)
    examined = 0
    # Submodule entries, resolved once. See `gitlinks` for why they cannot be told apart from a
    # staged-but-deleted file by catching exceptions.
    entries = _index_entries(root)
    modes = {rel: mode for rel, (mode, _) in entries.items()}
    submodules = {rel for rel, mode in modes.items() if mode.startswith("160000")}
    tracked = tracked_files(root)
    # Tracked files missing from the worktree, read from the INDEX in one batch after the walk.
    absent: list[str] = []

    def consume(rel: str, raw: bytes, absent_from_worktree: bool) -> None:
        """Scan one tracked file's bytes, from the worktree or from the index alike."""
        nonlocal scanned
        # ⭐⭐ THE SECOND HALF OF THE SELF-EXEMPTION, and it needs the BYTES, which is why it
        # cannot live beside the path test below. An INSTALLED guard is not inside the
        # repository it scans, so the path test never fires there — and the repository that
        # OWNS this engine keeps its source as an ordinary tracked file, full of synthetic
        # deny cases. This asks "are these my own bytes", which no other file can answer yes
        # to and no configuration can widen. See `_is_self`.
        if _is_self(rel, root, raw):
            return
        # ⭐⭐ ONE DECISION FOR BOTH SOURCES OF `raw` — the worktree read and the staged blob.
        # `_reading` asks, in order: does the name's binary claim hold in git's own window (skip
        # in silence), does it decode (report it if not, unless the name hints binary and git
        # would serve it as text anyway), does it carry a NUL (report it — the #242 BOM-less
        # UTF-16 posture — unless the name hints binary, in which case the NUL lines are blanked
        # and the rest is scanned, exactly as the range scan reads the same file). Both sources
        # used to answer those questions in two places, and the consumer that shipped this window
        # measured its two sources reaching opposite verdicts on identical bytes.
        read = _reading(rel, raw, absent_from_worktree=absent_from_worktree)
        if read.unreadable and not absent_from_worktree:
            # #31: a `working-tree-encoding` checkout is NUL-bearing by design; see
            # `_working_tree_encoded`. Only a worktree read can be in that state — an absent file's
            # bytes already ARE the blob.
            read = _working_tree_encoded(root, rel) or read
        if read.unreadable:
            undecodable.append(read.unreadable)
            return
        if read.partial:
            partial.append(read.partial)
        if read.text is None:
            return
        scanned += 1
        findings.extend(f"{rel}:{n}: {label}"
                        for n, label, _ in scan_text(read.text, compiled, rel))

    for path in tracked:
        rel = path.relative_to(root).as_posix()
        # ⭐ THE PATH IS SCANNED FIRST, AND FOR EVERY TRACKED FILE — before any skip, any
        # submodule check and any read (consumer#20). A filename is published content: it needs no
        # decoding, it cannot be binary, and neither the self-exemption nor the binary-suffix hint
        # has anything to say about it. Doing it here rather than inside the read means an
        # `icons/<host>.lan.png` and a `docs/<addr>/` directory are caught even though the file
        # itself is never opened. (`<host>.lan.png` is caught because the PATH surface runs a
        # LOOSER `.lan` bound than file content does — see PATH_PATTERN_OVERRIDES. It was NOT
        # caught when this comment first asserted it; the claim came before the behaviour.)
        examined += 1
        findings += [f"{rel}: <path>: {label}"
                     for label, _ in scan_path(rel)]
        if _is_self(rel, root):
            continue
        # ⛔ A GITLINK IS SKIPPED ONLY IF IT IS NOT A READABLE FILE. Trusting the index mode alone
        # would be a bypass: `git update-index --cacheinfo 160000,<sha>,<path>` marks ANY tracked
        # path as a gitlink without a real submodule, a `.gitmodules` entry, or even a written
        # blob — and the file goes on sitting in the worktree, readable and published. A genuine
        # submodule is a DIRECTORY (checked out) or absent (plain clone); either way it is not a
        # file, so this keeps real submodules skipped while a spoofed entry falls through and is
        # scanned like anything else. Fail-closed on ambiguity.
        if rel in submodules and not path.is_file():
            continue
        # ⛔⛔ A SYMLINK PUBLISHES ITS LINK TEXT, NOT ITS TARGET — and `read_bytes` FOLLOWS the
        # link, so this scan used to read whatever the link pointed at and never the one thing
        # git actually stores for it. Measured by the audit: a tracked link whose text was
        # `../<host>.lan/notes.txt`, pointing at a clean file, scanned CLEAN here while the
        # staged scan of the same index reported the host. That is a bypass through the tree
        # scan; the target being outside the repository is the false-red half of the same defect
        # (foreign content scanned as if it were this repository's).
        #
        # Fail-closed on a SPOOFED mode: `update-index --cacheinfo 120000,...` can mark a regular
        # file as a link, and on Windows with `core.symlinks=false` git itself checks a link out
        # as a regular file holding the link text. Both are ordinary files on disk, so
        # `is_symlink()` is False and they take the `read_bytes` path — the real content in the
        # first case, the link text in the second. Only a REAL symlink at a 120000 entry is read
        # as a link, and `readlink` raises the same `OSError` family the arms below handle.
        is_link = modes.get(rel, "").startswith("120000") and path.is_symlink()
        try:
            # ⚠️ READ BYTES AND DECODE — do NOT use `read_text`, which applies UNIVERSAL NEWLINES
            # and translates `\r\n` and a lone `\r` to `\n` BEFORE any splitting. That left
            # `_lines` powerless here: the tree scan counted a CR-bearing file's lines differently
            # from the range scan (raw bytes from git) and from `staged_blob` (which reads a
            # blob and translates nothing) — three reads, three answers, for one file. Reading
            # bytes makes all three agree instead of leaving one definition of "line" in `_lines`
            # and a second hidden in the reader.
            #
            # ⚠️ NOT `read_text(newline="")` either: `Path.read_text` only accepts `newline` from
            # Python 3.13, and CI pins 3.12, so that spelling raises TypeError on every file.
            #
            # ⭐ THE DECODE MOVED OUT of this `try` when the suffix stopped being trusted: the
            # answer to "it did not decode" now depends on WHICH file it is, and a bare
            # `except UnicodeDecodeError` here could not ask that. `read_bytes` still raises the
            # same FileNotFoundError and OSError subclasses (a checked-out submodule is still
            # IsADirectoryError / PermissionError), which is all this `try` ever needed to cover.
            raw = _link_text(path) if is_link else path.read_bytes()
        except FileNotFoundError:
            # ⚠️ NOT SILENT, and not `continue`. A tracked file missing from the worktree is
            # STAGED-BUT-DELETED (or mid-rebase): its content is still in the INDEX and still goes
            # into the commit, so passing over it quietly let a staged leak commit clean — exit 0,
            # and the file not even counted. Real submodules are filtered out above, so this
            # branch does not fire on an ordinary layout.
            #
            # SCAN THE STAGED BLOB rather than merely refusing to vouch for it: that reports a
            # staged leak precisely (file and line) AND stops an unstaged `rm` of a clean file
            # from reddening the commit. See `staged_blob`.
            #
            # ⛔⛔ BYTES, NOT TEXT, AND THE SAME BYTES-DECIDE RULE AS THE WORKTREE READ. This
            # branch used to decode here and report anything that would not decode — and once the
            # suffix stopped gating the loop, an ordinary tracked `icons/logo.png` DELETED from
            # the worktree without staging the deletion (an everyday mid-edit gesture) reached
            # this line, failed to decode, and REDDENED the commit. Worse, the remedy printed with
            # it was inert: it said "add its suffix to SKIP_SUFFIXES", and `.png` already is one.
            # Handing the bytes to `consume` means one rule decides "is this an asset" for both
            # sources, which is what `_skipped`'s two-scans-must-agree note has always been about.
            #
            # ⭐ BATCHED (consumer#239): collected here and read from the index in ONE
            # `git cat-file --batch` after the walk, keyed by the index's own blob SHA. It used to
            # be one `git cat-file` per absent file, ~74 ms each, so deleting a 1000-file tracked
            # directory without staging the deletion cost ~77 s on the pre-commit path.
            # `_staged_blobs` says why this batch cannot desynchronise the way the removed one did.
            absent.append(rel)
            continue
        except OSError as exc:
            # Anything else unreadable — a permission problem, a broken symlink. Reported rather
            # than raised, because a traceback here aborts the scan part-way and every file after
            # it goes unexamined.
            undecodable.append(f"{rel} (unreadable: {type(exc).__name__})")
            continue
        consume(rel, raw, False)

    absent_blobs = _staged_blobs(root, [entries[rel][1] for rel in absent])
    for rel, blob in zip(absent, absent_blobs, strict=True):
        if blob is None:
            # ⚠️ DO NOT NAME A CAUSE THIS DOES NOT KNOW: name the possibilities instead.
            undecodable.append(
                f"{rel} (absent from the worktree, and git could not serve its staged content: "
                f"an unmerged path with no stage-0 entry, two index paths that decode to this one "
                f"name, or an index entry whose object is missing or is not a blob)")
            continue
        consume(rel, blob, True)

    if undecodable:
        print(f"UNREADABLE as UTF-8 ({len(undecodable)}) - not scanned, so not cleared:")
        for u in undecodable:
            print("  " + _ascii(u))
        # ⚠️ NOT "add its suffix to SKIP_SUFFIXES". That list is a constant of the INSTALLED
        # engine — there is no per-repository way to extend it — so the old sentence told an
        # operator to edit a library, which is the fork this package exists to end. What they
        # can do is stated instead, and the list is printed so nobody has to open the module.
        print("If it is binary, keep it under one of the asset suffixes this scanner skips ("
              + " ".join(SKIP_SUFFIXES) + " - the list is fixed in the engine, not per "
              "repository); if it is text, fix the encoding; if it is staged-but-deleted, "
              "re-stage it so the scan sees what the commit will contain.\n")
    if findings:
        # ⚠️ NOT "this repo is public". That was true of the one repository this guard used to be
        # vendored into and is false for most of the repositories it now scans — and a message
        # that states a falsehood about the reader's own repository is the sentence they use to
        # decide the finding does not apply to them. What IS true everywhere is the reason the
        # guard exists at all: a private repository is not a secret store, and a commit is
        # permanent.
        print(f"INTERNAL INFO FOUND in {len(findings)} place(s) - a commit is permanent:\n")
        for f in findings:
            print("  " + _ascii(f))
        print("\nReplace with a placeholder (<your-unraid-host>, your-domain.example, "
              "/mnt/POOL/..., RFC5737 addresses) or take the value from an env Variable.")
        print("If a hit is genuinely legitimate, add the literal to `allow_literals` in this "
              f"repository's {CONFIG_FILENAME}, with the `why` the format requires.")
    if partial:
        # ⚠️ NOT A FAILURE, and printed anyway. These files WERE scanned, on every line this could
        # read — so refusing them would be the false red with an inert remedy that `_reading`
        # exists to remove. But a partial read is not a clean bill of health either, and saying
        # nothing is how "0 files scanned, no internal info found" happened in the first place.
        # Printed LAST, after the findings, so a reader (or a test) can take everything from
        # this heading down as disclosure rather than as a refusal.
        print(f"\nPARTLY read ({len(partial)}) - a binary-suffixed file whose NUL-bearing lines "
              f"could not be read; the rest of each was scanned:")
        for p in partial:
            print("  " + _ascii(p))
    autorun = _autorun_findings(root, [(rel, mode, sha) for rel, (mode, sha) in entries.items()],
                                functools.partial(_tree_commit, root))
    if autorun:
        _report_autorun(autorun)
    if findings or undecodable or autorun:
        return 1
    # ⛔⛔ THE ZERO-FILE FLOOR IS RETIRED, AND THIS COMMENT IS WHAT REMAINS OF IT (consumer#22,
    # second half — and the half its own consumer then measured and deliberately did NOT ship).
    #
    # This used to REFUSE a tree with tracked files but `scanned == 0`: "a run that read nothing
    # is not a clean run". True of the run it was written for — a `.pdf`-named ASCII runbook that
    # the suffix list kept every scan from opening — and that case is closed by `_reading` above,
    # which reads such a file. What the floor was left catching was a repository whose tracked
    # files are ALL genuine assets: an icon-only tree, a fonts package. That is a CORRECT tree,
    # and reddening it — with "add a README" as the remedy — is exactly how a guard gets switched
    # off; the consumer that first shipped the floor measured that false red and keyed its floor
    # on PATHS EXAMINED instead. Since every tracked path is scanned above, such a run has not
    # looked at nothing: it examined every name and declined every body, for a reason the design
    # states and the verdict below now prints.
    #
    # And "paths examined == 0" is the EMPTY tree, which this scanner passes on purpose one branch
    # down (`git commit --allow-empty -m initial` is the standard way to start a repository, and
    # the floor once blocked it) — the one decision here the consumer made the other way, and
    # made knowingly. So nothing is left for a floor to refuse. The counts stay in the verdict,
    # both of them, because a clean answer that says what it examined is one a reader can check.
    if not tracked:
        # ⚠️ NAME THE ROOT WHEN THERE WAS NOTHING TO SCAN. An empty tracked list is legitimate (a
        # fresh repository, `git commit --allow-empty`), so it is not an error — but it is also
        # what a mis-aimed `--repo` looks like, and `no internal info found (0 ...)` is
        # indistinguishable from a real clean run. Saying WHICH repository was empty makes the
        # wrong-directory case visible without reddening the right one.
        where = _ascii(str(root), strict=True)
        print(f"no internal info found (0 tracked text files scanned; {where} has no "
              f"tracked files at all - check --repo if that is a surprise)")
        return 0
    print(f"no internal info found ({scanned} tracked text files scanned, {examined} tracked "
          f"path(s) examined)")
    return 0


def staged_blob(root: Path, rel: str) -> bytes | None:
    """The BYTES `git commit` would record for a tracked file that is NOT in the worktree, or None.

    ⭐ THIS IS THE ANSWER TO THE STAGED-BUT-DELETED CASE, and it is strictly better than the
    "cannot read it, cannot vouch for it" report it replaces — in BOTH directions:

      * SECURITY. A staged leak is now IDENTIFIED, with its file and line, instead of being
        reported as an unreadable path the operator has to go and inspect by hand.
      * FALSE-RED. `rm <tracked-file>` without staging the deletion is an ordinary thing to do
        mid-edit, and the index still holds the file, so the blanket report BLOCKED THE COMMIT on
        a tree that publishes nothing internal — and the advice it printed ("re-stage it") was
        the wrong instruction for someone whose intent was to keep the deletion. Reading the blob
        answers the real question, which is what the COMMIT will contain.

    ⛔ RETURNS BYTES, NOT TEXT, and that is the second half of the same false-red story. It used to
    decode here and return None for a blob that is not UTF-8 — so once the binary SUFFIX stopped
    gating the loop, `rm icons/logo.png` (without staging the deletion) reddened the commit, with a
    remedy that was inert because `.png` was already in SKIP_SUFFIXES. Handing the caller the bytes
    lets ONE rule decide "is this an asset", for the worktree read and the staged blob alike.

    None now means only that git refused the path — an UNMERGED path, which has no stage-0 entry,
    or a name that is not the index's own (a non-UTF-8 path arrives here decoded).

    ⛔⛔ `:0:<path>`, NOT `:<path>` — THE STAGE PREFIX IS WHAT MAKES THE REST A PATH (consumer
    PR99). `:<rev>` is a git REVISION expression, and `:0:`/`:1:`/`:2:`/`:3:` inside one name a
    merge STAGE. So a file whose NAME begins with one of those prefixes resolved to a different
    file entirely:

        staged_blob(root, "cfg.env")     -> b"HOST=placeholder.example\\n"
        staged_blob(root, "0:cfg.env")   -> b"HOST=placeholder.example\\n"   <- the WRONG file

    A path named `0:cfg.env` carrying a leak was therefore vouched for by `cfg.env`'s bytes, and
    the scan reported clean. That is exactly the "one file's content mis-attributed to another"
    failure this file refused `cat-file --batch` to avoid, re-entering through the argument rather
    than the protocol. `1:`/`2:`/`3:` fail closed on an ordinary path but resolve to a real, other
    blob when the target IS unmerged. With the explicit stage the remainder is unambiguously a
    path: `git cat-file blob :0:0:cfg.env` -> `fatal: path '0:cfg.env' does not exist`.

    ⚠️ Not reachable on Windows, where git refuses `:` in a filename outright — which is precisely
    why it had to be ported rather than waited for: CI and most contributors are not on Windows.
    """
    try:
        return subprocess.run(["git", "cat-file", "blob", f":0:{rel}"], cwd=root,
                              capture_output=True, check=True, timeout=_GIT_TIMEOUT_S).stdout
    except (subprocess.CalledProcessError, subprocess.TimeoutExpired):
        return None


def _staged_blobs(root: Path, shas: list[str]) -> list[bytes | None]:
    """The bytes of each BLOB SHA, in order, from ONE `git cat-file --batch` (consumer#239).

    `None` for an empty SHA (an unmerged or a colliding path — `_index_entries`), a missing
    object, or anything
    that is not a blob.

    ⛔⛔ WHY THIS BATCH CANNOT DESYNCHRONISE, when the one removed before it did. That one asked for
    `:<path>`: a gitlink answered with a COMMIT whose body the parser did not consume, a path
    holding a newline split one request into two, and `:0:`-shaped NAMES resolved to other files
    (`staged_blob`). This asks for object IDS taken from `ls-files -s` — hex, no newline, nothing
    to interpret — and consumes EVERY announced body by its byte count whatever its type, so a
    response can never be read as the next one's header. A stream shorter than it announced fails
    the whole batch closed (every answer `None`), never a partial or shifted one.
    """
    wanted = [sha for sha in shas if sha]
    if not wanted:
        return [None] * len(shas)
    try:
        out = subprocess.run(["git", "cat-file", "--batch"], cwd=root,
                             input="".join(f"{sha}\n" for sha in wanted).encode("ascii"),
                             capture_output=True, check=True, timeout=_GIT_TIMEOUT_S).stdout
    except (subprocess.CalledProcessError, subprocess.TimeoutExpired):
        return [None] * len(shas)
    got: list[bytes | None] = []
    pos = 0
    try:
        for sha in wanted:
            nl = out.index(b"\n", pos)
            header = out[pos:nl].decode("ascii", errors="replace").split(" ")
            pos = nl + 1
            if header[0] != sha:
                raise ValueError(header)
            if header[1:] == ["missing"]:
                got.append(None)
                continue
            size = int(header[2])
            body = out[pos:pos + size]
            if len(body) != size:
                raise ValueError(size)
            got.append(body if header[1] == "blob" else None)
            pos += size + 1
    except (ValueError, IndexError):
        return [None] * len(shas)
    answers = iter(got)
    return [next(answers) if sha else None for sha in shas]


def _working_tree_encoded(root: Path, rel: str) -> Reading | None:
    """The INDEX's text for a `working-tree-encoding`-converted worktree file, or None.

    ⭐ #31 (the consumer#73 shape). `working-tree-encoding=UTF-16LE` stores an ordinary UTF-8 BLOB
    and checks it out as UTF-16LE; every byte of UTF-16LE-of-ASCII is under 0x80, so it decodes as
    valid UTF-8 with a NUL after every character and tripped the #242 refusal on a tree whose
    committed content is clean — with "fix the encoding" as the remedy for nothing wrong. When git
    says the attribute is set, the BLOB is what a commit records, so that is what is scanned, the
    same fallback the unraid-templates guard ships. Fail-closed: no attribute, an unreadable blob,
    or a blob that is itself not NUL-free UTF-8 returns `None` and the refusal stands.

    ⚠️ SO FOR SUCH A FILE THE TREE SCAN READS THE INDEX, NOT THE WORKTREE: an unstaged edit to
    its checked-out copy is not seen here. It is seen by `--staged` and `--range` once it is
    added, which is the only way it can be committed.
    """
    attr = _git(root, "check-attr", "working-tree-encoding", "--", rel).strip()
    if attr.rpartition(": ")[2] in ("", "unspecified", "unset"):
        return None
    blob = staged_blob(root, rel)
    try:
        text = blob.decode("utf-8") if blob is not None else None
    except UnicodeDecodeError:
        return None
    return None if text is None or "\x00" in text else Reading(text, None, None)


def staged_diff(root: Path) -> tuple[ParsedDiff, list[str]]:
    """(what the INDEX would commit, the paths it introduces) — `git diff --cached`.

    ⭐ THIS IS THE ANSWER TO #33 / consumer#23. The tree scan reads the WORKTREE, so a leak that
    is `git add`ed and then tidied in the worktree without re-staging is invisible to the
    pre-commit layer: the index — and therefore the commit — still carries it, and the hook exits
    0 while `git show HEAD:<file>` returns the leak. The range scan on the push path did catch it,
    so it could not reach the remote; the gap was that the layer running at COMMIT time answered a
    question about a different tree from the one being committed.

    ⛔ `git diff --cached` THROUGH `parse_diff`, and NOT a per-file `cat-file` of every staged
    blob. Both of the other shapes were written and REMOVED from this file already, and their
    failures are recorded in the module docstring: reading each blob made the hook take 78 s on a
    1000-file worktree, and a batched `cat-file --batch` DESYNCHRONISED on a gitlink — `:<path>`
    on a submodule returns a COMMIT object whose body the parser must skip — mis-attributing one
    file's content to another and exiting 0 on a staged leak it never read. `--cached` asks git
    exactly "what will this commit ADD" and needs no new protocol parser: it reuses the
    well-tested `parse_diff`, the allow-spans, the binary/NUL posture and the marker machinery
    that the range scan has been exercising all along.

    ⚠️ THE BASE IS THE EMPTY TREE WHEN THERE IS NO HEAD. On the very first commit of a repository
    `git diff --cached` has no `HEAD` to resolve and dies 128 — and the initial commit is exactly
    when a whole tree is staged at once, so failing there would leave the first and largest commit
    unscanned by this layer.
    """
    base = "HEAD" if resolves(root, "HEAD") else _EMPTY_TREE
    # ⛔ `--` AFTER THE BASE. `HEAD` here is a NAME, and git resolves a name against the working
    # tree as well as the refs — anything called `HEAD` beside the repository root made this die
    # 128 with "ambiguous argument" and a traceback (consumer PR99). See `changed_paths`.
    parsed = parse_diff(_git(root, *_DIFF_CONFIG, "diff", *_DIFF_FLAGS, "--cached", base, "--"))
    # ⛔ THE SAME `--text` RESOLUTION THE RANGE SCAN DOES, and not an optional refinement: without
    # it an ordinary `.gitattributes`-marked lockfile — git reports `Binary files … differ` for a
    # `-diff` attribute — would be reported "not scanned, so NOT CLEARED" and BLOCK the commit,
    # a false red on correct work in the layer a developer meets most often.
    return resolve_unscannable(root, parsed, ("--cached", base)), changed_paths(
        root, "--cached", base)


def _scan_staged(root: Path, compiled: list[tuple[str, re.Pattern[str]]]) -> int:
    """Scan the INDEX. Same reporting posture as the range scan: unread is never cleared."""
    parsed, paths = staged_diff(root)
    findings, unscannable, partial = scan_added("", parsed, compiled, root)
    # `scan_added` prefixes each finding with `sha[:10] ` and there is no sha here, so the prefix
    # is empty and the lines read `<file>:<line>: ...`. Same for the path findings below.
    findings += scan_paths("", paths)
    base = "HEAD" if resolves(root, "HEAD") else _EMPTY_TREE
    autorun = _autorun_findings(root, _raw_entries(root, "--cached", base),
                                functools.partial(_named_commit, "(staged, not committed)"))
    if autorun:
        _report_autorun(autorun)
    if unscannable:
        print(f"BINARY / UNREADABLE in {len(unscannable)} staged file(s) - not scanned, so NOT "
              f"CLEARED:")
        for u in unscannable:
            print("  " + _ascii(u.strip()))
        # The same correction as the tree scan's banner: the suffix list cannot be extended per
        # repository, so the remedy names the suffixes that exist rather than an edit to a library.
        print("If it is an asset, keep it under a suffix this scanner skips ("
              + " ".join(SKIP_SUFFIXES) + "); otherwise stage the file as UTF-8 text.\n")
    if findings:
        # ⚠️ NOT "this repo is public" — the SAME correction the tree and range banners carry, and
        # this surface was missed when they were fixed: the instance, not the class, in an edit
        # whose whole subject was a false claim. The sentence is true of at most two repositories
        # in this fleet and is read by every consumer of the guard.
        print(f"INTERNAL INFO FOUND in {len(findings)} place(s) STAGED FOR COMMIT - a commit is "
              "permanent:\n")
        for f in findings:
            print("  " + _ascii(f.strip()))
        print("\nThis is what the INDEX holds, which is what the commit will record - tidying the "
              "working copy without re-staging does NOT remove it.")
        print("Replace with a placeholder (<your-unraid-host>, your-domain.example, "
              "/mnt/POOL/..., RFC5737 addresses), then `git add` the corrected file.")
        print("A `<path>` finding is the FILE NAME, not its contents: `git mv` it to a neutral "
              "name and stage the rename.")
    if partial:
        # #27: the same "PARTLY read" disclosure the tree scan and the range scan print now.
        print(f"\nPARTLY read ({len(partial)}) - a NUL-bearing added line could not be read; "
              f"the rest of each was scanned:")
        for p in partial:
            print("  " + _ascii(p.strip()))
    if findings or unscannable or autorun:
        return 1
    print(f"no internal info staged ({len(parsed.added)} added line(s), "
          f"{len(paths)} path(s) checked)")
    return 0


def is_shallow(root: Path) -> bool:
    """Is this a truncated clone? `--is-shallow-repository` prints `true`/`false`.

    ⛔ ANYTHING BUT A PLAIN `false` IS SHALLOW. A git that cannot answer (one predating the flag,
    2.15) used to be read as "complete", which is the fail-open direction: a range scan of a
    truncated history prints a clean verdict over commits it cannot see.
    """
    try:
        return _git(root, "rev-parse", "--is-shallow-repository").strip() != "false"
    except subprocess.CalledProcessError:
        return True


def _scan_commits(root: Path, rev_range: str,
                  compiled: list[tuple[str, re.Pattern[str]]]) -> int:
    if is_shallow(root):
        # ⛔ A SHALLOW CLONE DOES NOT FAIL LOUDLY ON ITS OWN. `git rev-list` succeeds against the
        # truncated history and returns the truncated count, and the boundary commit's missing
        # parent falls into the empty-tree branch — so the scan degenerates to "this one commit's
        # whole tree", prints a cheerful `no internal info added across 1 commit(s)`, and exits 0
        # having never seen the history the range names. The workflows pin `fetch-depth: 0`, so
        # this is not live; the point is that the safety net has to exist rather than be asserted,
        # or the day someone drops that line the guard fails OPEN and silently.
        print("REFUSING to scan a SHALLOW clone: the history is truncated, so a range scan here "
              "would report on commits it cannot see.")
        print("Fetch the full history first (CI: `fetch-depth: 0`, locally: "
              "`git fetch --unshallow`).")
        return 1
    rev_range, widened = widen_unreachable_base(root, rev_range)
    if widened:
        print(_ascii(widened, strict=True))
    try:
        result = scan_range(root, rev_range, compiled)
    except subprocess.CalledProcessError as exc:
        # A range git cannot resolve is NOT a pass. A shallow clone, an unfetched base or a typo
        # would otherwise scan zero commits and print a clean result — the one failure mode a
        # guard must never have.
        print(_ascii(f"could not scan {rev_range!r}: git exited {exc.returncode}. ", strict=True)
              + "Fetch the base ref (CI needs fetch-depth: 0) or check the range.")
        return 1
    if result.autorun:
        _report_autorun(list(result.autorun))
        print("Removing the file in a later commit does not clear the range: it stays in "
              "history.\n")
    if result.unscannable:
        # Same posture as the tree scan's `undecodable` list: a blob this cannot read is a blob
        # it cannot vouch for.
        print(f"BINARY / UNREADABLE in {len(result.unscannable)} added file(s) - not "
              f"scanned, so NOT CLEARED:")
        for u in result.unscannable:
            print("  " + _ascii(u))
        # ⚠️ THE ADVICE MUST MATCH THE CAUSE, and this one line covered two unrelated ones. For an
        # UNPARSEABLE HEADER both halves of it are wrong — the file is neither binary nor
        # mis-encoded — so it left the operator chasing a problem that does not exist. Each marker
        # now CARRIES its own remediation (see `_unparsed_header`) rather than
        # having this site try to recognise one after the sigil has been stripped for display.
        print("For an ordinary path above: if it is an asset, keep it under a suffix this "
              "scanner skips (" + " ".join(SKIP_SUFFIXES) + "); otherwise commit the file as "
              "UTF-8 text. A file that DECODES but carries a NUL byte is refused here too - "
              "BOM-less UTF-16/UTF-32 is valid UTF-8 and would scan as nothing, so it is not "
              "cleared. A `<tag object>` entry is a TAG git could not read - none of the above "
              "applies; re-fetch it, or re-cut it with `git tag -a -f`, and re-run.\n")
    if result.findings:
        # ⚠️ `_ascii` HERE TOO. This is the line that ANNOUNCES a real leak, and with a non-ASCII
        # branch name in `rev_range` it died mid-sentence under a hook's cp1252 stdout — the guard
        # crashing at the exact moment it had something to say. The finding LIST was made
        # ASCII-safe and these three `rev_range` sites were missed: the instance, not the class.
        print(_ascii(f"INTERNAL INFO FOUND in {len(result.findings)} place(s) published by "
                     f"{rev_range} ", strict=True)
              + "- pushing publishes HISTORY:\n")
        for f in result.findings:
            print("  " + _ascii(f))
        # ⚠️ THE ADVICE MUST MATCH THE CAUSE — the same rule `_unparsed_header` exists for, applied
        # to the surfaces added since. "Rewrite the offending commits" is right for a leaked LINE
        # and for the identity, and WRONG for the other two: a `<tag object>` finding is cleared by
        # deleting the tag, and a `<path>` finding by renaming the file. Printing one remedy for
        # five surfaces sent the operator to rewrite history over a scratch tag.
        print("\nRemoving it in a LATER commit does not help: the value stays readable at "
              "the commit that added it. Rewrite the offending commits (git rebase -i / "
              "filter-repo) BEFORE pushing, then re-run this.")
        print("A `<author email>` / `<committer email>` finding is the COMMIT'S OWN identity, "
              "not its diff: fix `git config user.email` (the fleet identity is the GitHub "
              "noreply address), then rewrite the commits so the metadata is corrected too.")
        print("A `<commit message>` finding is the message, not the diff - it needs the same "
              "rewrite (`git commit --amend` for the tip, `git rebase -i` further back).")
        print("A `<tag object>` finding needs NO history rewrite: the tag is a ref. "
              "`git tag -d <name>` (and `git push origin --delete <name>` if it is already out) "
              "clears it, or re-cut it with `git tag -a -f`.")
        print("A `<path>` finding is the FILE NAME, not its contents: `git mv` it to a neutral "
              "name in the offending commit.")
    if result.partial:
        # #27: the same disclosure the tree scan prints as "PARTLY read" — NOT a failure (the
        # NUL-free lines of each path WERE scanned; see `scan_added`), but not a silent clean
        # bill of health either, printed after the findings so it reads as disclosure, not refusal.
        print(f"\nPARTLY read ({len(result.partial)}) - a NUL-bearing added line could not be "
              f"read; the rest of each was scanned:")
        for p in result.partial:
            print("  " + _ascii(p))
    if result.findings or result.unscannable or result.autorun:
        return 1
    # ⚠️ `_ascii` HERE TOO — this is the FOURTH `rev_range` site and the only one on the SUCCESS
    # path. The first repair covered the three failure/finding messages and missed this, so a
    # perfectly clean range scan on a branch with a non-ASCII name still died with a traceback
    # under a hook's cp1252 stdout. A guard that crashes when it has nothing to report is the
    # purest form of the false-red it exists to avoid. The instance, not the class, twice.
    print(_ascii(f"no internal info added across {result.commits} commit(s) in {rev_range}",
                 strict=True))
    return 0


# ------------------------------------------------------------------------------- the hooks
# ⭐⭐ #17: A HOOK THAT A CHECKOUT CAN REMOVE IS A HOOK THAT CAN SILENTLY BE ABSENT. The fleet's
# hooks lived in a TRACKED `.githooks/` with `core.hooksPath .githooks`, which git resolves inside
# the working tree — so checking out a branch, a tag or a worktree that predates the hook left no
# hook and no warning, and its absence looked exactly like a pass.
#
# So `--install-hooks` writes them into the repository's own git directory (`git rev-parse
# --git-path hooks`), which no checkout touches and every linked worktree shares, and REFUSES while
# `core.hooksPath` is set at any scope (git would ignore that directory). Each hook is a four-line
# shim that `exec`s the interpreter which installed it: if that interpreter or this package is
# later removed, the hook FAILS and git refuses the commit or push — loud, never a silent pass.
# `--check-hooks` answers "will git run them" for a setup script or an adoption check, and CI runs
# the same scans regardless, so a clone that never installed them is still caught at the PR.
_HOOK_MARK = "# installed by kw-leak-guard --install-hooks"
_HOOK_ARGS = {"pre-commit": "--pre-commit", "pre-push": '--pre-push "$1"'}


def _sh_quote(text: str) -> str:
    """`text` as ONE single-quoted sh word: `$`, a backtick or `"` in an interpreter path must not
    be expanded by the hook's shell."""
    return "'" + text.replace("'", "'\"'\"'") + "'"


def _hook_text(name: str, python: str) -> str:
    # ⛔ `-I`, ISOLATED MODE: git runs a hook from the worktree root, and `-m` would otherwise put
    # that directory first on `sys.path` — so a `kw_common/` package committed to the repository
    # would REPLACE the guard and run on every commit. Isolated mode also ignores `PYTHON*`
    # variables and the user site, so the package must be installed in the interpreter's own
    # environment (a venv), which is how `--install-hooks` is meant to be run.
    return (f"#!/bin/sh\n{_HOOK_MARK} - re-run it to update this file.\n"
            f"# Fails closed: if the interpreter below is gone, git refuses the {name}.\n"
            f"exec {_sh_quote(python)} -I -m kw_common.leakguard {_HOOK_ARGS[name]}\n")


def _hooks_dir(root: Path) -> tuple[Path | None, str]:
    """(the directory git runs this repository's hooks from, "") — or (None, why not)."""
    # ⛔ THE EXIT CODE, NOT THE VALUE: `core.hooksPath` set to an EMPTY string at any scope turns
    # every hook off, and `--git-path hooks` then answers the worktree root. A blank value is set.
    configured = subprocess.run(["git", "config", "--get", "core.hooksPath"], cwd=root,
                                capture_output=True, text=True, timeout=_GIT_TIMEOUT_S)
    if configured.returncode == 0:
        return None, (f"core.hooksPath is set ({configured.stdout.strip()!r}), so git does not "
                      f"run hooks from this repository's git directory (an EMPTY value runs none "
                      f"at all). If it points into the working tree it is the #17 trap: a "
                      f"checkout can remove it. Remove the setting with `git config --unset "
                      f"core.hooksPath` (add --global if that is where it is), then install again.")
    hooks = Path(_git(root, "rev-parse", "--git-path", "hooks").strip())
    return (hooks if hooks.is_absolute() else root / hooks).resolve(), ""


def install_hooks(root: Path) -> int:
    """Write the pre-commit and pre-push shims into the git directory. See `_HOOK_MARK`."""
    hooks, why = _hooks_dir(root)
    if hooks is None:
        print(_ascii(f"NOT INSTALLED: {why}", strict=True))
        return 1
    # ⚠️ `absolute()`, NOT `resolve()`: a POSIX venv's `bin/python` is a SYMLINK to the base
    # interpreter, and only the unresolved path activates the venv that has this package in it.
    python = Path(sys.executable).absolute().as_posix()
    for name in _HOOK_ARGS:
        target = hooks / name
        if target.exists() and _HOOK_MARK not in target.read_text("utf-8", errors="replace"):
            # ⛔ Never overwrite somebody else's hook: merging two is a decision, not a default.
            print(_ascii(f"NOT INSTALLED: {target} exists and was not written by this command. "
                         f"Move it aside (or call `{python} -I -m kw_common.leakguard "
                         f"{_HOOK_ARGS[name]}` from it), then install again.", strict=True))
            return 1
    hooks.mkdir(parents=True, exist_ok=True)
    for name in _HOOK_ARGS:
        target = hooks / name
        target.write_bytes(_hook_text(name, python).encode("utf-8"))
        target.chmod(0o755)
        print(_ascii(f"installed {target}", strict=True))
    return check_hooks(root)


_SHIM_EXEC = re.compile(r"^exec '((?:[^']|'\"'\"')*)' -I -m kw_common\.leakguard ", re.MULTILINE)


def check_hooks(root: Path) -> int:
    """0 only if git will run both hooks EXACTLY as installed, and each reaches an interpreter
    that has the guard. A shim edited after install (an `exit 0` added, a flag changed) is not
    active: the file must be byte-for-byte what `--install-hooks` writes for its interpreter."""
    hooks, why = _hooks_dir(root)
    if hooks is None:
        print(_ascii(f"HOOKS NOT ACTIVE: {why}", strict=True))
        return 1
    bad: list[str] = []
    for name in _HOOK_ARGS:
        target = hooks / name
        # ⛔ BYTES, not `read_text`: universal newlines would read a lone CR as `\n`, and to `sh` a
        # CR is an ordinary character — the `exec` line folded into the comment above it runs
        # nothing, while a text comparison called the shim intact.
        raw = target.read_bytes() if target.is_file() else b""
        text = raw.decode("utf-8", errors="replace")
        found = _SHIM_EXEC.search(text)
        python = found.group(1).replace("'\"'\"'", "'") if found else ""
        if not found or raw != _hook_text(name, python).encode("utf-8"):
            bad.append(f"{name}: not exactly as --install-hooks writes it ({target})")
            continue
        if os.name != "nt" and not os.access(target, os.X_OK):
            bad.append(f"{name}: not executable, so git skips it ({target})")
            continue
        # ⛔ THE HOOK'S OWN COMMAND LINE, not a stand-in for it: `-I -m kw_common.leakguard`, the
        # hook's flag, and `--probe`. An import check passed an interpreter whose installed engine
        # predates the hook's flag, or whose module does not run as `__main__` - both of which
        # fail every commit under git.
        probe_argv = ["--pre-commit"] if name == "pre-commit" else ["--pre-push", ""]
        try:
            ran = subprocess.run([python, "-I", "-m", "kw_common.leakguard", *probe_argv,
                                  "--probe"], cwd=root, capture_output=True, text=True,
                                 stdin=subprocess.DEVNULL, timeout=_GIT_TIMEOUT_S)
            answer = ran.stdout.strip() if ran.returncode == 0 else ""
        except (OSError, subprocess.TimeoutExpired):
            answer = ""  # a hung interpreter is an inactive hook, not a traceback
        if not answer.startswith("hook probe ok"):
            bad.append(f"{name}: {python} cannot run `-I -m kw_common.leakguard "
                       f"{_HOOK_ARGS[name]}` (kw_common.leakguard missing, too old for this "
                       f"hook, or not runnable as __main__)")
    if bad:
        print("HOOKS NOT ACTIVE - run `kw-leak-guard --install-hooks`:")
        for b in bad:
            print("  " + _ascii(b, strict=True))
        return 1
    print(_ascii(f"hooks active: pre-commit and pre-push in {hooks}", strict=True))
    return 0


def _pre_commit(root: Path, compiled: list[tuple[str, re.Pattern[str]]]) -> int:
    """The tree scan, then the index scan — both always run, so both verdicts are printed."""
    tree = _scan_tree(root, compiled)
    return max(tree, _scan_staged(root, compiled))


def _names_a_configured_remote(root: Path, remote: str) -> bool:
    """Whether `remote` is a plain name git has a configured URL for.

    ⛔ `--remotes=<pattern>` TAKES A GLOB, not a name, and git hands a hook whatever string the push
    named: a raw URL or path, or a remote hand-written into the config. A pattern with `*`, `?`, `[`
    or `\\` in it matches other remotes' tracking refs, and everything those refs reach is then
    excluded from the first-push scan - the commits the target does NOT have are never read.
    Whitespace would split into extra revision arguments. So the exclusion narrows only for a name
    with none of those that also has `remote.<name>.url`; for anything else the answer is False and
    the caller scans the whole history, which is wider and never narrower.
    """
    if not remote or any(c.isspace() or c in "*?[\\" for c in remote):
        return False
    try:
        return bool(_git(root, "config", "--get", f"remote.{remote}.url").strip())
    except (subprocess.CalledProcessError, subprocess.TimeoutExpired):
        return False  # unset (exit 1) or unanswerable: the wider scan is the safe reading


PRIVATE_GUARD_KEY = "kw.privateGuard"
_PRIVATE_GUARD_TIMEOUT_S = 900   # a scan of a long history; a hung guard must still end the push


def _private_guard(root: Path) -> tuple[Path | None, str]:
    """(the project-side guard to run, "") - (None, "") when none is configured - or (None, why).

    ⛔ THE ONLY PLACE THE GUARD IS NAMED IS GIT CONFIG, NEVER A TRACKED FILE. This runs a program on
    every push, so a path a pull request could change (`.leakguard.json`, anything in the tree)
    would let a contributor run code on the maintainers' machines. `git config` is local to the
    clone and to the user: the same trust as `core.hooksPath`.

    ⛔ SET BUT UNUSABLE IS A REFUSAL, NOT "OFF". A guard that is silently not running looks exactly
    like a pass. Only an UNSET key (git exit 1) switches this off; an empty value, a path that is
    not a file, or a config git cannot read all refuse.
    """
    try:
        probe = subprocess.run(["git", "config", "--get", PRIVATE_GUARD_KEY], cwd=root,
                               capture_output=True, text=True, timeout=_GIT_TIMEOUT_S)
    except subprocess.TimeoutExpired:
        return None, f"git did not answer for {PRIVATE_GUARD_KEY}"
    if probe.returncode == 1:
        return None, ""
    if probe.returncode != 0:
        return None, f"git could not read {PRIVATE_GUARD_KEY} (exit {probe.returncode})"
    value = probe.stdout.strip()
    if not value:
        return None, (f"{PRIVATE_GUARD_KEY} is set to an empty value; set it to the guard's "
                      f"path or `git config --unset {PRIVATE_GUARD_KEY}`")
    guard = Path(value)
    if not guard.is_file():
        return None, f"{PRIVATE_GUARD_KEY} names a path that is not a file"
    return guard, ""


def _run_private_guard(root: Path, guard: Path, rev_range: str) -> int:
    """Run the project-side guard over one range with this interpreter. 0 only on exit 0.

    Its contract: `<python> <guard> --repo <root> --public-repo --range "<rev-range>"`, exit 0
    clean and anything else "do not push"; it prints its own findings and must not read stdin
    (git's ref list is on ours, and is already consumed). `<rev-range>` is ONE argument that may
    contain spaces. A hang is a refusal after `_PRIVATE_GUARD_TIMEOUT_S`.
    """
    try:
        ran = subprocess.run([sys.executable, str(guard), "--repo", str(root), "--public-repo",
                              "--range", rev_range], cwd=root, stdin=subprocess.DEVNULL,
                             timeout=_PRIVATE_GUARD_TIMEOUT_S)
    except subprocess.TimeoutExpired:
        print(f"pre-push REFUSED: the project-side guard did not finish in "
              f"{_PRIVATE_GUARD_TIMEOUT_S}s")
        return 1
    except OSError as exc:
        print(_ascii(f"pre-push REFUSED: the project-side guard could not be run "
                     f"({type(exc).__name__})", strict=True))
        return 1
    if ran.returncode != 0:
        # No ref or range in the line: a ref name is operator text, and its own output says which.
        print("pre-push REFUSED: the project-side guard refused what this push publishes, or "
              "could not scan it - its own output above says which.")
        return 1
    return 0


def _pre_push(root: Path, remote: str, refs: str,
              compiled: list[tuple[str, re.Pattern[str]]]) -> int:
    """Range-scan every ref git says this push publishes (`<local ref> <local sha> <remote ref>
    <remote sha>` per line on stdin).

    A deletion (all-zero local sha) publishes nothing. A ref the remote does not have yet is
    scanned as `<sha> --not --remotes=<remote>` - diffing it against nothing would scan zero
    commits - and when `remote` is not a configured remote's plain name (none, a URL or path, a
    glob-shaped or whitespace-bearing string: see `_names_a_configured_remote`), its whole
    history. A line that is not four fields is a refusal: a hook that cannot tell what a push
    publishes must not let it through.

    ⛔ A REF THAT DOES NOT PEEL TO A COMMIT IS REFUSED. A tag can point at a blob or a tree, and a
    range scan walks commits — so the content it publishes is read by nothing.

    ⭐ IF `kw.privateGuard` IS SET IN GIT CONFIG, THE PROJECT-SIDE GUARD RUNS OVER THE SAME RANGE
    after this engine's scan, and both verdicts print (#51). Off when the key is unset. See
    `_private_guard` for what counts as set but unusable: that refuses every push that publishes.
    """
    worst = 0
    private: Path | None = None
    private_why = ""
    private_checked = False
    for line in refs.splitlines():
        fields = line.split()
        if not fields:
            continue
        if len(fields) != 4:
            print(_ascii(f"pre-push REFUSED: cannot parse the ref line {line!r}", strict=True))
            worst = 1
            continue
        local_ref, local_sha, remote_ref, remote_sha = fields
        if not local_sha.strip("0"):
            continue
        # ⭐ THE NAME THE REMOTE RECEIVES, not the local one: a refspec may rename, so a clean local
        # name can publish a leaking one. The content set is the one the commit scan already uses.
        # Its refusal names the ref and the rule's label, never the matched text.
        name_hits = scan_text(remote_ref, compiled)
        if name_hits:
            print(_ascii(f"pre-push REFUSED: {remote_ref} would be published under a name that "
                         f"matches an internal-information rule ({name_hits[0][1]}). Push it under "
                         f"another name.", strict=True))
            worst = 1
        try:
            kind = _git(root, "cat-file", "-t", f"{local_sha}^{{}}").strip()
        except subprocess.CalledProcessError:
            kind = "unreadable object"
        if kind != "commit":
            print(_ascii(f"pre-push REFUSED: {local_ref} publishes a {kind}, not a commit, and "
                         f"no scan reads one. Push a tag that points at a commit.",
                         strict=True))
            worst = 1
            continue
        if remote_sha.strip("0"):
            rev_range = f"{remote_sha}..{local_sha}"
        elif _names_a_configured_remote(root, remote):
            rev_range = f"{local_sha} --not --remotes={remote}"
        else:
            rev_range = local_sha
        worst = max(worst, _scan_commits(root, rev_range, compiled))
        if not private_checked:   # asked once, and only when something is actually published
            private, private_why = _private_guard(root)
            private_checked = True
            if private_why:
                print(_ascii(f"pre-push REFUSED: {private_why}.", strict=True))
                worst = 1
        if private is not None:
            worst = max(worst, _run_private_guard(root, private, rev_range))
    return worst


def repo_root(start: str | None) -> Path:
    """The top level of the repository to scan, or a `UsageError` saying why there is none.

    ⭐ A DIRECTORY THAT IS NOT INSIDE A REPOSITORY IS A USAGE ERROR, NOT A TRACEBACK (#12). This
    used to let `CalledProcessError` escape `main`, so a mistyped `--repo` printed a stack trace
    and exited 1 — fail-closed, but `USAGE` reserves exit 2 for exactly this, and the guard is a
    console script on the PATH of every consuming repository, where a traceback is what a wrong
    path looks like to somebody who has never read this file.

    ⚠️ THE DISTINCTION THIS FILE DRAWS EVERYWHERE ELSE IS KEPT: "this is not a repository" is a
    usage error, while "git could not be run at all" is an environment failure and must not be
    reported as a verdict on the tree — so a missing `git` executable (`FileNotFoundError` from
    `subprocess` itself, when `start` IS a directory) still propagates as what it is.
    """
    if start is not None and not os.path.isdir(start):
        raise UsageError(f"--repo {start!r} is not a directory")
    try:
        out = subprocess.run(["git", "rev-parse", "--show-toplevel"], cwd=start,
                             capture_output=True, check=True, timeout=_GIT_TIMEOUT_S)
    except subprocess.CalledProcessError as exc:
        # "Has no working tree" rather than "is not a repository": a bare repository and the
        # inside of a `.git` directory ARE repositories, and git's own sentence (kept below)
        # says which. And the flag is named only when it was given.
        named = (f"--repo {start!r}" if start is not None
                 else f"the current directory {os.getcwd()!r}")
        said = exc.stderr.decode("utf-8", errors="replace").strip()
        raise UsageError(
            f"{named} has no git working tree to scan"
            + (f" (git said: {said})" if said else "")) from None
    return Path(out.stdout.decode("utf-8", errors="replace").strip())


def main(argv: list[str]) -> int:
    try:
        args = parse_args(argv)
    except UsageError as exc:
        print(f"{_ascii(str(exc), strict=True)}\n\n{USAGE}", file=sys.stderr)
        return 2
    if args.help:
        print(USAGE)
        return 0

    if args.probe:
        # `--check-hooks` runs a hook's exact command line plus this flag. It answers without
        # reading a repository, so a staged leak cannot make an active hook look inactive, and an
        # engine too old to know the flag refuses it (exit 2) and is reported inactive.
        # The distribution metadata, not `from kw_common import __version__`: this module imports
        # no sibling (tests/test_isolation.py), so it can be copied alone.
        from importlib import metadata
        try:
            version = metadata.version("kw-common")
        except metadata.PackageNotFoundError:
            version = "unknown"
        print(f"hook probe ok: kw-common {version}")
        return 0

    if args.selftest:
        # ⚠️ NO CONFIG, DELIBERATELY, and `parse_args` refuses `--selftest --config` rather than
        # letting that read as "measured". The selftest answers "do the shipped patterns still
        # bite", which is a property of this package and not of any repository.
        return selftest(compile_patterns())

    try:
        root = repo_root(args.repo)
    except UsageError as exc:
        # The same exit and the same shape as a bad flag: `USAGE` promises 2 for a usage error,
        # and pointing `--repo` at the wrong directory is one (#12).
        print(f"{_ascii(str(exc), strict=True)}\n\n{USAGE}", file=sys.stderr)
        return 2
    if args.install_hooks:
        return install_hooks(root)
    if args.check_hooks:
        return check_hooks(root)
    # ⛔ THE CONFIG IS LOADED AND APPLIED BEFORE ANY PATTERN IS COMPILED FOR A SCAN. Both steps
    # can refuse — an unreadable or self-defeating config exits 2 rather than scanning under
    # rules nobody chose. `compile_patterns()` is called AFTER `apply_config` because a scan must
    # never run against a pattern set assembled before the allowances were checked.
    try:
        apply_config(resolve_config(root, args.config))
    except ConfigError as exc:
        print(_ascii(str(exc), strict=True), file=sys.stderr)
        return 2

    compiled = compile_patterns()
    if args.rev_range is not None:
        return _scan_commits(root, args.rev_range, compiled)
    if args.staged:
        return _scan_staged(root, compiled)
    if args.pre_commit:
        return _pre_commit(root, compiled)
    if args.pre_push is not None:
        # git's ref list arrives on stdin; read in full before any scan runs.
        return _pre_push(root, args.pre_push, sys.stdin.read(), compiled)
    return _scan_tree(root, compiled)


def cli() -> int:
    """The console-script entry point (`kw-leak-guard`).

    `setuptools` calls this with no arguments and turns the return value into the exit status, so
    it reads `sys.argv` itself. `main(argv)` stays the testable form — a test that had to build a
    `sys.argv` to ask a question about argument parsing would be testing the wrong thing.
    """
    return main(sys.argv[1:])


if __name__ == "__main__":
    raise SystemExit(cli())
