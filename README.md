# kw-common

Shared, **stdlib-only** building blocks for Python services.

This library exists to end code duplication that was previously handled by copying files between
repositories. That copying was not hypothetical: one guard script and one of its test suites had
been copied into repository after repository, each copy drifting independently, and one service's
copy of the alerting module had forked outright. A copy that drifts is not one implementation
deployed several times — it is several implementations, of which at most one is current.

**Identity here is enforced by construction.** A consumer pins a version and installs it; there is
no port, no alignment audit, and no "which copy is the good one" question to answer later.

## Install

Consumers install from git at an **exact tag** — never a branch:

```
pip install git+https://github.com/sdr-ventures/kw-common@v1.21.0
```

In a `requirements.in` / `requirements.txt`:

```
kw-common @ git+https://github.com/sdr-ventures/kw-common@v1.21.0
```

⛔ **Never pin a branch.** `@main` makes every rebuild of every consumer a silent, unreviewed
upgrade — the failure this library was created to remove, arriving from the other direction.
Bumping a consumer is a deliberate pull request in that consumer's repository.

Releases follow semver. A breaking change to a name in a module's `__all__` is a MAJOR bump, and
its release notes name every exported symbol that changed, so a consumer can tell in one read
whether it is affected. ⛔ They do NOT name the consumers: this repository is public, and an
inventory of who installs the library is the operator's estate rather than the library's
documentation.

## Licence

This is **proprietary software, not open source**. The repository is public so the copyright
holder's own services can install it from tagged releases; copying, modifying or redistributing it
needs the copyright holder's prior written permission. The full notice is in [`LICENSE`](LICENSE),
and the built wheel and sdist carry it.

## What is in it

| Module | What it is |
| --- | --- |
| `kw_common.alerting` | The `notify(severity, title, message)` contract: fan-out to email + ntfy, edge-trigger vs. escalating de-duplication, and a small retrievable JSONL error log. |
| `kw_common.alerting_env` | The deployment layer `alerting` refuses to be: one shared config file plus three variables in, `AlertSettings` out — and the boot check that refuses to start when they are wrong. |
| `kw_common.bearer` | Check an `Authorization: Bearer` header against one or two accepted values, or one or two held SHA-256 verifiers, in constant time, so a credential rotates with no outage. Standard library only. |
| `kw_common.leakguard` | The internal-information leak guard: shape-based scans of the tracked tree, the index, and the commits a push publishes — plus the `kw-leak-guard` command. |

`import kw_common` pulls in nothing, and no module drags in one you did not ask for — `alerting`
and `leakguard` share not a line. (`alerting_env` is the one deliberate dependency: it RETURNS an
`AlertSettings`, so it imports `alerting` and nothing else.) Take what you need:

```python
from kw_common.alerting import (
    AlertSettings, configure, notify, warn_if_unconfigured, OK, WARN, ERROR,
)

configure(AlertSettings(
    service="my-service",
    config_file="/etc/my-service/alerting.env",       # email settings; None = no email channel
    ntfy_url="https://ntfy.example.com/my-topic",     # https only; "" = no ntfy channel
    state_file="/data/my-service/alert-state.json",   # None = de-duplication OFF
    error_log="/data/my-service/logs/errors.log",     # None = no error-log sink
    logger_name="my-service.alerts",                  # "" = this library's own logger
))

warn_if_unconfigured("my-service")   # at boot: says loudly if alerts would go nowhere

notify(ERROR, "my-service: backup failed", "rsync exited 23", escalating=True)
notify(OK, "my-service: backup ok", "12.4 GB", clears="my-service: backup failed")
```

Everything the module needs is passed in. It reads no environment variable and has no default
path — see the contract below, and the module's own docstring for the full behaviour (severities,
`escalating=`, `clears=`, and the error log's exposure warning).

Four more names are public, each under semver: `now()` reads the clock the escalation backoff
uses, and `set_clock(fn)` replaces it for a test (it returns the clock it replaced; `None` restores
`time.time`). `channel_names()` lists the channels `notify()` fans out to, in order.
`sink_problem(path, label=…, creates_directories=…, appends_in_place=…)` says why a file this
module writes cannot be created, or `""` if it can.

⭐ **`logger_name` is configuration like everything else.** A logger name is an operator-facing
surface: a per-logger level, a filter, or a log shipper's routing is written against it, so a
service that has always emitted its alerting on its own name would otherwise have every record
silently relocated to `kw_common.alerting` the day it adopted this library. Set it and the records
stay where the operator's configuration expects them. `""` — the default — means this library's
own logger, and a blank or non-string name means the same thing rather than the ROOT logger, which
is what `logging.getLogger("")` would otherwise hand back for an unset container Variable.

⚠️ **An ntfy topic URL must be `https://`.** It is a *write capability*, not an address: anyone who
observes it can page you from then on, and over cleartext the URL, the alert `Title` and the body
are all readable by anything on the path. A `http://` URL turns the channel off, loudly, at boot.
For a self-hosted endpoint on a trusted network, `AlertSettings(allow_cleartext_ntfy=True)` is the
supported way to accept that exposure deliberately. Userinfo (`https://user:pass@host/topic`) is
refused outright — `urllib` cannot send it, and its failure printed the password.

### Which check an alert is — the `check-` tag

Every push carries the ntfy tag `check-<app>.<check>[.<object>]` (lower case, at most 80
characters), so whatever reads the topic can tell that an OK closes a given alarm:

```python
from kw_common.alerting import ERROR, OK, notify

detail = "no answer for 5 minutes"
notify(ERROR, "my-service: database unreachable", detail, check="database")
notify(OK, "my-service: database is back", detail, check="database")
```

Without `check=` the tag comes from the title, and an OK that passes `clears=` carries the tag of
each title it clears. `<app>` is `AlertSettings.check_app` (the service name when empty;
`alerting_env` sets `<service>-<env>`). A service that builds its own push uses `check_tag()` and
puts the result in `AlertConfig.ntfy_check_tags`.

### A login and a fallback address

`AlertSettings(ntfy_token=..., ntfy_fallback_url=...)`: the token goes to `ntfy_url` only, as
`Authorization: Bearer`; redirects are refused; and the fallback, which gets no login, is used
only when the first address fails. Neither value is logged or shown by `repr`.

### Sending one email — `send_email`

`send_email(to, subject, body, *, alerter=None)` sends ONE plain-text message to ONE address
through the same email channel an alert uses: the same host, port, proxy, login, sender and TLS
verification, from the same settings. It is for a message that is not an operator alert, such as an
invite or a password reset. The subject goes out exactly as given; no severity prefix is added.

```python
from kw_common.alerting import EmailUnavailable, send_email

body_text = "Open the link to accept your invitation."
try:
    send_email("member@example.com", "[My Service] Your invitation", body_text)
except EmailUnavailable:
    ...  # no alerter installed, or the email channel is not configured or not usable
```

It raises `ValueError` for a recipient that is not exactly one address, or a recipient or subject
carrying a control character. Anything the SMTP exchange raises propagates unchanged. There is no
retry, as there is none on an alert. Neither the subject nor the body is logged. Call it from a
thread when on an event loop: it opens a network connection.

### Checking a caller's bearer — `kw_common.bearer`

An internal service with exactly one caller checks that caller's `Authorization: Bearer <token>`
header with `check_bearer(header, accepted)`. `accepted_bearers(current, upcoming=None)` builds the
accepted set once at boot: the current value plus, during a rotation, the next one. Both are
compared in constant time on every call, so the credential changes with no outage.

```python
from kw_common.bearer import BearerConfigError, accepted_bearers, check_bearer

current_value, next_value_or_none = "current-secret", None  # from the service's own config
ACCEPTED = accepted_bearers(current_value, next_value_or_none)  # raises BearerConfigError at boot

authorization_header = "Bearer current-secret"  # the request's Authorization header, or None
authorised = check_bearer(authorization_header, ACCEPTED)       # False, never an exception
```

A missing or malformed header, another scheme, extra parts, and an empty accepted set all return
`False` (it fails closed). Nothing is logged and no error text carries a value. The rotation
procedure is in `docs/ADOPTION.md`.

A service can hold a **verifier** (the hex SHA-256 of the bearer) instead of the bearer, so its
configuration cannot be replayed as the credential. `bearer_verifier(token)` computes it (once,
where the bearer is issued), `accepted_verifiers(current, upcoming=None)` validates the held
digests at boot, and `check_bearer_verifier(header, held)` hashes the presented token and compares
it in constant time, with the same header rules as `check_bearer`.

```python
from kw_common.bearer import accepted_verifiers, bearer_verifier, check_bearer_verifier

issued_bearer = "current-secret"  # known where the credential is issued, never to the service
current_digest = bearer_verifier(issued_bearer)  # this value goes into the service's config
HELD = accepted_verifiers(current_digest, None)  # raises BearerConfigError at boot
request_header = "Bearer current-secret"  # the request's Authorization header, or None
authorised = check_bearer_verifier(request_header, HELD)  # False, never an exception
```

## Ops alerting configuration — `kw_common.alerting_env`

`alerting` takes settings and assumes nothing about where they came from. **`alerting_env` is
where the deployment knowledge lives**, and keeping the two apart is what lets a consumer outside
this deployment use the first without inheriting the second.

The convention it makes executable: **one shared file, three variables.** One further variable is
optional: `SMTP_PROXY`, which a service sets to override the shared file's proxy for itself. A
service that keeps its own settings in a database passes them to `load_alert_settings(...,
config_values={...})`, which merges them over the file's; with no file at all, pass `None` as the
path (see `docs/alerting-setup.md`).

| variable | mode | what it is |
| --- | --- | --- |
| `SHARED_ROOT` | read-only | carries `configs/alerting.env` and nothing else |
| `CONFIG_PATH` | read-write | the app's **own** directory; it writes its boot marker here |
| `DEPLOY_ENV` | — | `prod` or `dev`, case-insensitive — lowercased inside the library |

```python
from dataclasses import replace

from kw_common.alerting import configure, warn_if_unconfigured
from kw_common.alerting_env import load_alert_settings_from_env, validate_boot_from_env

settings = replace(
    load_alert_settings_from_env("my-service"),   # reads SHARED_ROOT + DEPLOY_ENV
    state_file="/data/my-service/alert-state.json",
    error_log="/data/my-service/logs/errors.log",
)
alerter = configure(settings)
warn_if_unconfigured("my-service")
validate_boot_from_env(settings, alerter=alerter)   # raises AlertEnvError -> refuse to boot
```

What it decides, and why each is not left to the caller:

* **The topic.** `NTFY_URL_<SERVICE>` if the shared file carries one, else this environment's
  `NTFY_URL_DEV` / `NTFY_URL_PROD`.
* **The title prefix, which is a property of the TOPIC and not of the service.** On a shared topic
  nothing else says who is talking, so titles carry `[<env>][<service>]`. On a service's own topic
  the topic is already the identifier, so there is no prefix. It reaches the email subject and the
  ntfy title and **nothing else** — the de-duplication key and the error-log record keep the raw
  title, so promoting a service from dev to prod does not re-page every condition it had already
  reported.
* **What "required" means, per environment**, once, next to the loader — otherwise every app
  answers "what does prod require?" independently and they disagree the first time a key is added.
  `SMTP_USER` is optional and defaults to `EMAIL_FROM` — but only when that is a bare ASCII
  mailbox. They are the same value in this deployment today and are different things (the auth
  identity and the header), and a From header carrying a display name is not a credential: copying
  it into `SMTP_USER` would make a channel that fails every send report itself READY.

There is **no default for any of the three variables, and no default path anywhere in the module.**
A missing variable raises at boot. A default would point at the wrong deployment silently, and the
symptom of that is an incident that produced no page.

`validate_boot_from_env` checks the mount, the structure, the file, every key this environment
requires — including that none is still the template's `CHANGE-ME` — and that every configured
channel is one the library can actually SEND on. That last one matters more than it sounds:
`NTFY_URL_PROD=my-topic` (a bare topic instead of the full URL) is non-blank, and a check that
asked only "is there a value" would pass it, announce that the configuration checks out, and leave
the channel dead. It asks `alerting`'s own readiness functions rather than re-deriving the answer.

On success it sends **one** confirmation alert and writes a marker into `CONFIG_PATH` recording
two facts: the config file's **sha256** on line one, and **the service that validated it** on line
two. Later boots skip while both still match. The marker is **per environment**: with one marker
for all of them, promoting a service from dev to prod — which does not touch the shared file —
skipped validation entirely and the service came up with no topic at all. The service is recorded
for the same reason and it was the same defect: validation checks settings **derived from the
service name**, so a rename on an unchanged config used to skip a refusal it should have got.

⚠️ **Two services must not share one `CONFIG_PATH`.** That was always the rule — `marker_dir` is
the app's own read-write directory — and the cost of breaking it changed: each service now
overwrites the other's record, so both re-validate and both announce on every boot. A boot that
replaces a different service's record says so in the process log, naming both — **every boot
means a shared directory; once means a rename.**

**On failure it logs and raises and does not attempt to alert** — it cannot report a broken
alerting channel through that channel — and with no `Alerter` installed it validates but withholds
the marker, so the confirmation is not lost to a boot that could not send it.

⭐ **Contents decide, not timestamps.** The marker used to be empty and the comparison used to be
"is the marker newer than the config" — and `rsync -a`, `cp -p`, `tar -x` and volume restores all
preserve mtime, so a config restored at an older timestamp was never re-checked: a broken file
booted clean and the service came up alerting nobody. A digest answers that whatever the clock
says, in both directions — a restore with different bytes re-validates, an identical one does not.
Upgrading from a version that wrote an empty marker, or from one whose marker recorded no
service, costs exactly one re-validation — **and one confirmation alert per service**, since a
re-validation announces. That is not silent: an operator upgrading a fleet should expect that
alert to arrive on every channel the service has configured, so one email and one push per
service rather than none. ⚠️ **Rolling BACK costs the same**, and symmetry is the reason: an
older release compared the marker's whole text to a bare digest, so a two-line marker does not
match there either.

⭐ **And the marker is created `0600`, because contents that decide are contents somebody can
read.** The digest is taken over the file holding the SMTP password, so a marker the rest of a
shared volume can read lets anyone who has it test guesses at that file offline — no rate limit,
no connection to the mail provider, no log line. The first release that gave the marker contents
also gave it that exposure. It is written as a new file and renamed into place rather than
narrowed with `chmod`, so an existing wide-open marker is fixed on the next boot and the narrowing
cannot half-succeed on a bind mount whose uid does not match the service's; where the filesystem
cannot express the mode, the boot log says so and keeps the marker, because deleting it would
re-validate and re-announce on every boot forever.

📄 **Setup — the folder structure, the template and per-OS commands: [`docs/alerting-setup.md`](docs/alerting-setup.md).**
A consumer README carries a short prerequisite block and a **link** to that page, never a copy; a
prose copy per consumer is the same duplication problem relocated into documentation.

## The generic-code contract

Every module here satisfies all of the following. A module that cannot is not ready to live in a
shared library, and saying so is a better outcome than bending the rule.

1. **It imports cleanly in isolation.** Copy the module alone into an empty directory and import
   it: no consumer module appears in `sys.modules`, and nothing outside the standard library does
   either. **The "no other `kw_common` module" half binds every module EXCEPT `alerting_env`**,
   which imports `alerting` because it exists to return an `AlertSettings` — a stated, single,
   one-directional dependency, not an exception that grows. `alerting` must never import it back.
   *(Enforced for EVERY module by `tests/test_isolation.py`, which is parametrised over
   `src/kw_common/*.py` and does exactly that in a subprocess — so a module is held to the
   contract the day it is added. The one allowed edge is data in that file, and the direction is
   asserted both ways.)*
2. **Configuration is INJECTED, never assumed.** No hardcoded filename, environment-variable name,
   path, topic or service name. The caller passes what it uses. Anything a consumer must customise
   is a parameter or a registered hook — **never a constant the consumer is expected to edit after
   install**, because an edited install is a fork, which is the thing this repository exists to
   stop. *(Enforced against the AST for every module: none may read `os.environ`, and no
   module-level constant may hold an absolute path.)*
   **`alerting_env` is the deliberate exception, and it is scoped rather than waived**: reading
   the environment IS its job, so the AST check asked of it is a different one — it may read only
   the three documented variables, through one helper, and it still may not hold an absolute path.
   Injection is not "nobody reads the environment"; it is "exactly one module does, and the module
   that does the work does not."
3. **Stdlib-first.** Every third-party dependency is a supply-chain surface across the whole
   fleet at once. `dependencies` in `pyproject.toml` is empty, and a new entry needs a stated
   justification rather than a convenience argument.
4. **Python 3.10+**, tested on **3.10 and 3.12** — the split that has reddened fleet CI twice. A
   library that claims 3.10 and is only ever run on 3.12 is claiming something nobody measured.
5. **Independently importable modules.** `kw_common.alerting` must not drag in anything else, and
   `__init__.py` deliberately re-exports nothing.
6. **Tests travel with the module.** A behaviour that is not tested here becomes N untested copies
   the moment it ships.
7. **The public API is explicit** — `__all__` per module. Anything not exported may change without
   a major bump; anything exported is a contract under semver.

## Repository layout

```
src/kw_common/          the library (py.typed — the annotations are usable by a consumer's mypy)
tests/                  the suite, run on 3.10 and 3.12
docs/                   alerting-setup.md — the ONE setup page consumers point at
alerting.env.template   the annotated shared alerting config, for an operator to fill in
.leakguard.json         THIS repository's own leak-guard allowances (see below)
.githooks/pre-push      refuses a push that would publish internal information (see below)
.github/workflows/      ci.yml (PR + main) and release.yml (v* tags)
```

## Development

```
python -m pip install -e .
python -m pip install "ruff==0.16.1" "mypy==2.3.0" "pytest==9.1.1" "pytest-timeout==2.4.0"

ruff check .
mypy
python -u -m pytest
```

Branching is single-branch: `feature/*` / `fix/*` → pull request → `main`. There is no `dev`
line, no container and no registry — a release is an annotated `v*` tag, and `release.yml` builds
the wheel and sdist and attaches them to a GitHub Release.

The tag and `kw_common.__version__` must agree; the release workflow refuses the publish if they
do not. `src/kw_common/__init__.py` is the single source of the version — `pyproject.toml` reads
it dynamically.

A **release candidate** is the tag `v<version>rcN` (for example `v1.8.0rc1` while
`__version__` is `1.8.0`), cut from the PR branch before merge. It publishes as a GitHub
**pre-release** of that version, so a consumer's `dev` line can pin it; the final `v<version>` tag
is cut on `main` after the merge. Any other tag that does not equal `v<version>` is refused.

## The leak guard

`kw_common.leakguard` is the fleet's internal-information guard. It used to be a file each
repository kept its own copy of — with one of its test suites copied alongside it — so a fix made
in one reached none of the others, and four separate engine improvements had to be re-ported by
hand. It is a module here for the same reason everything else is: a consumer pins a version.

Installing the package puts `kw-leak-guard` on the path:

```
kw-leak-guard --selftest   # prove the shipped patterns still bite (reads no repository)
kw-leak-guard              # scan the tracked tree
kw-leak-guard --staged     # scan what a commit would record
kw-leak-guard --range origin/main..HEAD    # scan what a push would publish
```

`python -m kw_common.leakguard` does the same thing and is equally supported.

CI runs the self-test, the tree scan **and** a commit-range scan — different questions. The tree
scan asks "is it here now" and reads tracked files only; the range scan reads what each commit
*added*, so it also catches a value that was committed and then deleted, which stays permanently
readable at the commit that added it.

It matches **shapes**, never real values: RFC 1918 and CGNAT addresses, unique-local and
link-local IPv6 addresses, tailnet names, `.lan`/`.local`/`.home.arpa` hosts, stock Unraid pool
paths, consumer-mail addresses, Windows profile paths and UUIDs. A finding prints the shape, the
file and the line — **never the matched value**, which would otherwise be republished in the CI
log. A path, revision range or directory printed alongside it has any shape in it redacted to
`<its label>`.

It also refuses **auto-run files** - files that run code when a repository is opened in an editor
or AI tool, and one known malicious pipeline step. The list, the way to allow one exact file
(`allow_files`) and what is not covered are in
[docs/ADOPTION.md](docs/ADOPTION.md#auto-run-files).

### Configuring it — from YOUR repository, never by editing the install

A repository declares its own allowances in **`.leakguard.json`** at its root (or a path given
with `--config`). Nothing in the installed package is edited, so `pip install --upgrade` cannot
revert your rules and your rules cannot hold back an upgrade.

```json
{
  "_note": "a key prefixed with `_` is a comment - the only spelling this scanner ignores",
  "allow_literals": [
    {"literal": "github.com/<owner>", "why": "functional: this repository's own clone URL"}
  ]
}
```

* **`allow_literals`** is the whole surface for the content rules. It suppresses a hit that falls *inside* an exact
  literal — it never deletes text, never skips a line, and cannot remove or widen a pattern, so a
  permitted token cannot grant amnesty to a real leak sharing the line with it.
* **`why` is required on every entry.** "Keep each one justified" is enforced rather than
  requested.

Five properties are deliberate and worth knowing before you write one:

1. **No config means nothing is allowed.** A missing or misnamed file can only ever make the scan
   *stricter*.
2. **The guard reads the config from the INDEX, not from your working copy.** So the rules that
   govern a scan are exactly the rules a commit would record — `git add` an edit before expecting
   it to apply, and the guard says so if the two differ. A file on disk that the index does not
   have is an error rather than silence. This is what makes the allowances reviewable, which is the
   whole justification for injecting them; the earlier version asked whether the path was *tracked*
   and then read the *file*, and `git update-index --skip-worktree` drove those apart with
   `git status` staying empty. `--config <path>` is exempt: it is written out in the invocation,
   which is the visibility that matters, and may legitimately live outside the repository.
3. **A config this scanner cannot understand STOPS the scan** (exit 2) — it never degrades to "no
   config". An unknown key, a missing `why`, a `--config` path that does not exist: all errors. A
   silently ignored rule is worse than no rule, because a clean verdict looks identical either way.
   (A UTF-8 BOM is fine — Windows editors write them.)
4. **A config that stops the guard's own DENY CASES being caught is refused** — on any of the
   three surfaces: file content, file paths, commit messages. Read that literally, because it is
   narrower than it sounds and an earlier version of this bullet overstated it. The check is
   corpus-shaped: it refuses a literal that silences one of the engine's finite set of samples,
   so the pool root the corpus happens to spell is refused and *another pool name is not*.
   And an accepted literal is not narrow — allowing a pool root silences that pool everywhere,
   because the match for that pattern is the pool root itself.
   So treat this as a backstop against the careless case, not as a proof. What actually keeps an
   allow-list honest is that every entry is an exact literal, spelled out, with a required
   justification, in a file read from the index.
5. **The only file whose CONTENT the guard skips outright is its own source, recognised as its
   own.** (A `SKIP_SUFFIXES` asset whose bytes really are binary is skipped too, but that is a
   read the guard would learn nothing from — rename a text file to `.png` and it is still
   scanned.) Either the guard's own source is
   literally that file — the guard is vendored inside the repository being scanned, or installed
   in editable mode from it — or the file's *bytes* are the running guard's own bytes. Nothing
   else in your repository can claim either. (Earlier versions fell back to a hardcoded
   `scripts/check_no_internal_info.py`, which silently exempted whatever a repository happened to
   keep at that path — the path every repository in this fleet vendored its copy at.)

   ⚠️ Stated precisely, because the obvious summary of it is wrong: when the running guard IS the
   repository's own file, that file's content is skipped **unconditionally**, and appending a real
   leak to it would not be caught by this guard. That is inherent in a guard whose source carries
   its own deny corpus, it is the one exemption the engine has always had, and the layer that
   covers that file is a separate real-literal check run from outside the repository — which
   deliberately does *not* skip it.

### There is no path-exemption setting, and that is the result of two failed designs

A repository briefly could excuse one named pattern on one path regex. Both attempts to bound
that regex were fail-open, one review round apart:

* the first never measured it at all, so `{"path_regex": "."}` turned a pattern off across a whole
  tree and the config was accepted;
* the second measured the deny corpus at a list of "ordinary" probe paths — which is a nine-name
  allowlist wearing the word "property". `\.go$`, `^internal/` and `^terraform/` sailed past it and
  were total against a real repository, a negative lookahead over the nine names turned a pattern
  off everywhere in one line, and it *refused* the narrowest exemption there is (a single file)
  whenever that file was called `README.md` or `Dockerfile`.

No acceptance criterion asked for it — what was asked for is an allow-list — so it was withdrawn
rather than repaired a third time. A config naming `path_exempt` is refused with a message saying
so. `PATH_EXEMPT` survives as an engine constant for the project-side guard that shares this
engine; changing it takes an edit to the module, which is a reviewed change rather than a line of
data.

This repository's own `.leakguard.json` is the worked example, and the test suite reads the real
file rather than a fixture so that a broken config here fails a test here.

### Before you push — the pre-push hook

The shape-based guard above cannot answer one question: a **name** has no shape to match. The list
of names that must not appear in this repository cannot live in this repository either, because it
would then be published by the very artifacts it exists to keep clean — that was measured, not
theorised. So the list lives in a guard that is committed to no repository at all, and
`.githooks/pre-push` is what runs it, at the moment publication actually happens.

Install it once per clone, into the git **directory** — which no checkout can remove (#17):

```
git config --unset core.hooksPath
cp .githooks/pre-push "$(git rev-parse --git-path hooks)/pre-push"
git config kw.privateGuard "<absolute path to the project-side guard>"
```

The installed copy does not follow the checkout, so re-run the `cp` after `.githooks/pre-push`
changes.

It scans the tracked working tree (what the wheel and the sdist are built from) and the commits
each ref would publish, and it **refuses the push** on any finding — and refuses outright when
`kw.privateGuard` is unset or does not name a file, because a guard that is silently not running
looks exactly like a pass.

Two pushes are not scanned against the working tree, because they **publish nothing**: one that
only DELETES refs, and one git reports as `Everything up-to-date` (it runs the hook with an empty
ref list). Both go through even when the worktree still holds the value you are cleaning up —
which is the point, since refusing them blocks the cleanup itself. Anything either push *does*
publish is still scanned commit by commit.

⚠️ The unconfigured-guard refusal comes FIRST, before the ref list is read, so it applies to those
two as well: on a fresh clone with the hook installed and no `kw.privateGuard`, even a deletion
is refused — and the message names the config key rather than your tree.

⚠️ **Declared bounds.** A hook is a local convention. Nothing in this repository, and nothing in
CI, can assert that it ran on somebody's machine — CI must not have the list either. Do not
install it with `core.hooksPath .githooks`: that path is resolved inside the working tree, so a
checkout that predates the hook has none and git says nothing (#17).
`tests/test_leak_guard_hook.py` drives the real hook against a real `git push` and asserts whether
the remote ref moved; that is what can be checked here, and it says so rather than implying more.

### Hooks for a repository that CONSUMES the guard

A consuming repository does not copy hook scripts. The package installs them:

```
kw-leak-guard --install-hooks   # pre-commit: tree + --staged scans; pre-push: every ref's range
kw-leak-guard --check-hooks     # exit 0 only if git will run both
```

Both hooks go into the repository's git directory, which no checkout removes and every linked
worktree shares, and each `exec`s the interpreter that installed it — remove that interpreter or
the package and the hook *fails*, so git refuses the commit or push instead of skipping the check.
`--install-hooks` refuses while `core.hooksPath` is set — an empty value too, which turns every
hook off — and never overwrites a hook it did not write. The hooks run the interpreter isolated
(`-I`), so a `kw_common/` directory in the repository cannot stand in for the guard; install the
pin into a virtual environment, not with `pip install --user`, and put that environment outside
every worktree and any session scratch directory: it is shared by all of them, and deleting it
makes git refuse every commit and push until the hooks are installed again. `--check-hooks` runs
each hook's own command line (`-I -m kw_common.leakguard …`) rather than importing the module, so
an interpreter that imports the guard but cannot run the hook is reported as inactive. A push of a
tag that points at a blob or a tree is refused, because no scan reads that content.
A project's own guard (for the names this one has no shape for) can be named with
`git config kw.privateGuard <path>` and is then run by the pre-push hook over the same range;
unset it does nothing, and set but unusable it refuses the push. The contract is in
[`docs/ADOPTION.md`](docs/ADOPTION.md), which is also the full migration for each kind of repository.

### This repository is PUBLIC

Internal-information hygiene is load-bearing, and it binds this module more than any other: the
engine ships **inside the wheel**, so anything written in it is published to everyone who installs
the library.

Placeholders in code, tests, comments and documentation come from the guard's own `_MUST_PASS`
corpus — the list of shapes it is pinned to *allow*: `example.com` and `*.example` for hosts, the
RFC 5737 documentation ranges (`192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`) for addresses,
RFC 3849's `2001:db8::/32` for an IPv6 address, and `/mnt/POOL/appdata/<app>` or the container
path the code actually uses for filesystem paths.
"Realistic" is not a reason to write a real value.

⚠️ `*.invalid` is **not** in `_MUST_PASS`, and it is not a blanket-safe suffix. `example.invalid`
passes, but the freemail pattern matches on the mail *provider* and ignores the TLD — so an
address at one of the big consumer mail providers is a **denied** shape even with `.invalid`
stuck on the end, and it reddens CI on a line containing no real data.

That paragraph cannot show you the failing example, and the reason is worth knowing: the guard
scans this file too, so writing the denied literal here would redden CI on the very sentence
warning you about it. Ask the guard instead of guessing — if a placeholder is not already in
`_MUST_PASS`, check it before committing:

```
kw-leak-guard --selftest
```

```
python -c "from kw_common import leakguard as g; \
print(g.scan_text('YOUR PLACEHOLDER HERE', g.compile_patterns()) or 'allowed')"
```
