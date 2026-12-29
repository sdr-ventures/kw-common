# Adopting the leak guard

A repository adopts the guard by **pinning a kw-common version**. Nothing is copied: the engine,
its hooks and its CI job all come from the pin, and the repository's own content is reduced to
configuration — one `.leakguard.json`, one workflow job, one dependency line.

Every step below uses `vX.Y.Z` for the pin. Use the same tag everywhere it appears; a consumer
bump is one PR that changes all of them. After a bump, re-run `kw-leak-guard --install-hooks`
from the environment that now has the new pin, so the installed hooks run the new engine.

## What every repository ends up with

| Piece | Where | Contents |
|---|---|---|
| The pin | the dependency file the repository already uses (or a dev-only one) | `kw-common @ git+https://github.com/sdr-ventures/kw-common@vX.Y.Z` |
| CI | one job in an existing workflow | the reusable `leak-guard.yml` (below) |
| Hooks | the git directory, written by `kw-leak-guard --install-hooks` | a pre-commit and a pre-push shim — nothing tracked |
| Allowances | `.leakguard.json` at the root, tracked | **only if** a legitimate value trips a shape |

There is **no** tracked `.githooks/` guard hook, **no** `core.hooksPath`, and **no** vendored
`check_no_internal_info.py`.

### The CI job (all kinds)

```yaml
jobs:
  leak-guard:
    uses: sdr-ventures/kw-common/.github/workflows/leak-guard.yml@vX.Y.Z
    with:
      version: vX.Y.Z
```

Put it in a workflow that runs on `pull_request` and `push`, and on the release-tag push if the
repository has one. It needs no secrets and only `contents: read`. The job id must be
`leak-guard`, so the required status check is the same in every repository:

```
leak-guard / No internal info (leak guard)
```

It runs the self-test, the tree scan, and a range scan of what the event publishes: a pull
request's commits, a push's new commits, or — for a tag — the commits since the previous
`v[0-9]*` tag **plus the tag object** (its annotation is published on the release page). The job
is bounded at 30 minutes inside the workflow: a caller cannot set `timeout-minutes` on a job that
calls a reusable workflow, so the bound lives there.

For a tag, `with: scan_all_history: true` widens the range to every commit the tag reaches, not
only those since the previous `v[0-9]*` tag. It is off by default; with it unset nothing changes.

### Running the check on a private pool

`with: runner:` sets the job's `runs-on` as a JSON array string. It defaults to
`'["ubuntu-latest"]'`, so a caller that does not set it runs on GitHub-hosted runners exactly as
before. Opting in needs the `v1.15.0` pin or later, in both `uses:` and `version:`:

```yaml
jobs:
  leak-guard:
    uses: sdr-ventures/kw-common/.github/workflows/leak-guard.yml@v1.15.0
    with:
      version: v1.15.0
      runner: '["self-hosted","unraid","build"]'
```

⛔ **A public repository must never set `runner:`.** A self-hosted runner executes the code it
checks out, and a public repository's pull requests can be opened by anyone. Only a private
repository may opt in. Public repositories keep the default.

⚠️ **Some events scan the whole history, not just what is new.** A range is never empty-and-clean:
when there is nothing to start from, everything reachable is scanned, and the log says so
(`::notice::… scanning ALL history`). That happens for the **first `v*` tag** a repository ever
pushes (there is no earlier `v[0-9]*` tag), for the **default branch's first push**, for a new
branch when the default branch is not available to compare against, a push whose previous tip no
longer exists (a force-push or history rewrite), and a manual or scheduled run. The log says so
for each except the rewrite, which prints a `WIDENING` notice from the guard itself. A history older than the guard can hold a value the guard now rejects; that run
goes red once. Make the first tag after adopting from a repository that already has one, or review
the findings (they name the shape, file and line — never the value) and rewrite or allow them.

### The hooks (all kinds)

From an environment that has the pin installed:

```
kw-leak-guard --install-hooks
kw-leak-guard --check-hooks
```

⛔ **That environment must live outside every worktree of the repository and outside any
session's scratch directory** (a per-user virtual environment such as `~/.venvs/kw-leak-guard`).
The hooks name the interpreter that installed them, and the git directory is shared by every
linked worktree. A hook bound to a deleted interpreter fails closed: git refuses **every** commit
and push in **every** worktree until `--install-hooks` is re-run from a live environment. A
virtual environment inside a worktree, or in a directory a tool cleans up when its session ends,
is exactly that deleted interpreter waiting to happen. `--check-hooks` runs each hook's own
command line (`-I -m kw_common.leakguard …`), so it reports an interpreter that cannot run the hook
— missing, an engine too old to know the hook's flags, or not importable in isolated mode — before git does.

`pre-commit` runs the tree scan and the `--staged` scan; `pre-push` range-scans every ref the push
publishes. Both live in the git directory, so no checkout removes them and every linked worktree
shares them. Each calls the interpreter that installed it: delete that environment and the hooks
**fail** (git refuses the commit or push) rather than silently skipping — re-run
`--install-hooks` from the new environment. The command refuses while `core.hooksPath` is set (an
empty value too: it turns every hook off) and never overwrites a hook it did not write.

The hooks run the interpreter in isolated mode (`-I`), so a `kw_common/` directory in the
repository can never stand in for the guard. Install the pin into a virtual environment, not with
`pip install --user` — isolated mode does not read the user site.

A push of a tag that points at a blob or a tree is refused: no scan reads that content.

`pre-push` also checks the name each pushed ref is published under (the remote's name, which a
refspec may rename) against the same content rules, and refuses a match, naming the ref. A deletion
publishes no name and is not checked. Only the content rules are used: a name shaped like a
`<host>.lan-<suffix>` branch passes, because no rule matches a `.lan` followed by a hyphen.

### The project-side check is a separate layer

The pin's hooks and CI job know **shapes** (private address ranges, `.lan`, pool paths…). They
cannot know a literal only the owner knows: a particular hostname, container name or account.
Where a project keeps such a check of its own (outside this repository, since the list is itself
private), it is not run by the reusable workflow, and it is not run by the pin's hooks unless you
name it (below). Passing one says nothing about the other.

**Naming it, so `pre-push` runs it too.** Set it once per clone, in git config (never in a file the
repository tracks: the hook runs it, and a pull request must not be able to change what runs):

```
git config kw.privateGuard "<absolute path to the project-side guard>"
```

The pre-push hook then runs it over the same range it scans itself, after its own scan, and a
push is refused if either refuses; both verdicts print. The contract it must meet:

* a Python script, run with the hook's own interpreter: `<python> <guard> --repo <root>
  --public-repo --range "<rev-range>"`. `<rev-range>` is **one** argument and may contain spaces
  (`<sha> --not --remotes=<name>`), so a guard must take a multi-token range;
* exit 0 means clean, anything else means do not push; it prints its own findings;
* it gets no standard input, and is stopped after 15 minutes (a refusal).

Unset, nothing changes: no extra guard runs. **Set but unusable is a refusal, not "off"** (an
empty value, a path that is not a file, a config git cannot read): a guard that is silently not
running looks exactly like a pass. A push that publishes nothing (only deletions) still goes
through. It runs for `pre-push` only; the `pre-commit` hook is unchanged. A project that wants the
tree checked too runs its guard by hand.

### Allowances

Create `.leakguard.json` **only when** a legitimate value actually trips a shape (a functional
URL, a fixture UUID) — never speculatively, and never as an empty or placeholder file. With none,
nothing is excused, which is the intended state. One exact literal per entry, each with a `why`:

```json
{
  "allow_literals": [
    {"literal": "github.com/<owner>", "why": "functional: this repository's clone URL"}
  ]
}
```

`git add` it — the guard reads it from the index. The README's leak-guard section states exactly
what an allowance can and cannot do.

### Auto-run files

From `v1.21.0` the guard also refuses files that run code by themselves. **What a consumer changes:
move the pin to `v1.21.0` or later, in `uses:`, `version:` and the dependency line, then re-run
`kw-leak-guard --install-hooks`.** Nothing else, unless the repository wants one of these files.

| Refused | Where (any folder depth, any letter case) |
|---|---|
| the worm's loader | `.github/setup.js`, whatever it holds |
| a start-up hook | `.claude/settings.json`, `.claude/settings.local.json` (`SessionStart`, `Setup`, `InstructionsLoaded`), `.gemini/settings.json` (`SessionStart`) |
| a Cursor rule | every file under `.cursor/rules/`, and `.cursorrules` |
| a task that runs on folder open | `runOn: folderOpen` in `.vscode/tasks.json` or a `*.code-workspace` |
| a malicious pipeline step | a `uses:` of `deploy-pipeline-action`, any owner, in any YAML file |

A symlink or submodule in place of one of these files or folders is refused too, as is a settings or
tasks file that does not parse but names a start-up trigger. A settings file without a start-up hook, a task that runs only when
asked, and a mention in prose pass.

To keep such a file on purpose, add its exact content to `.leakguard.json`. The refusal prints the
entry, with the SHA-256 of the committed bytes. A symlink or submodule refusal has no entry: it
cannot be allowed.

```json
{
  "allow_files": [
    {"path": ".claude/settings.json", "sha256": "<64 hex>", "why": "installs the dev tools"}
  ]
}
```

* A changed file is refused again. A range scan judges every version each commit adds, so a pull
  request that changes an allowed file twice needs an entry for each version. A tag scan of all
  history needs one for each version ever committed.
* Move every pin **before** adding `allow_files`: an older guard exits 2 on a key it does not know,
  and so does anything else that reads the same file.
* A range that added a refused file stays red after a later commit removes it: the file is still in
  history.

**What this check does not see.** It refuses these forms only, and it is not a malware scanner:

* `AGENTS.md`, `CLAUDE.md`, `.mcp.json`, `package.json` scripts, `.devcontainer/`, git or package
  manager hooks, and a script such as `.claude/setup.mjs` that nothing listed above points at.
* Other settings that run a command (`statusLine`, `apiKeyHelper`), other hook events, plugin, skill
  and agent files, and other editors and AI tools.
* A pipeline step under any other name, or one spelled so only a YAML parser would read it (escapes
  inside a quoted value).
* Files inside a submodule, and Windows short (8.3) names.
* A local action used by path (`uses: ./...`, with no `@ref`) is not matched.
* This check reads what is staged or committed, so an unstaged edit is seen once it is added.
* It runs only when CI or a hook runs. A commit marked to skip CI is judged by the next scan.
* Whoever can push can also edit `.leakguard.json` or the workflow in the same push. Review and
  branch protection are the control for that.

## By kind of repository

### Python service

1. Add the pin to the dependency file. If the service already depends on kw-common for alerting,
   the guard comes with that same pin — bump it rather than adding a second line.
2. Add the CI job.
3. Install the hooks from the development environment: `kw-leak-guard --install-hooks`.

### Container (a service that builds an image)

The guard runs in CI and in the hooks, not in the image.

1. If the image's Python already installs kw-common, nothing changes there. Otherwise put the pin
   in a **development** dependency file only, so the image does not carry the guard.
2. Add the CI job. Make the image-build job `needs: leak-guard`, so an image is never built from a
   tree the guard refused.
3. Install the hooks from the development environment.

### Template or configuration repository (no Python of its own)

1. Create a development environment just for the guard, **outside every worktree** and outside
   any session scratch directory (see the warning under "The hooks"):

   ```
   python -m venv ~/.venvs/kw-leak-guard
   ~/.venvs/kw-leak-guard/bin/python -m pip install "kw-common @ git+https://github.com/sdr-ventures/kw-common@vX.Y.Z"
   ~/.venvs/kw-leak-guard/bin/kw-leak-guard --install-hooks
   ```

   (`Scripts\` instead of `bin/` on Windows.)
2. Add the CI job. The reusable workflow installs its own copy, so CI needs nothing else.

### Migrating from a vendored copy of the guard

Everything above, plus removing the fork. Do it in one PR, so there is never a commit with two
guards or none.

1. Move the fork's allowances into `.leakguard.json`. Each literal in the fork's hand-edited
   `ALLOW_LITERALS` tail becomes one entry with a `why`; a literal no shape matches any more can be
   dropped. Nothing else in the fork was configuration.
2. Delete the vendored guard and the test suite copied with it
   (`scripts/check_no_internal_info.py`, its tests).
3. Delete the tracked hooks that called it and unset the relative hooks path:

   ```
   git rm .githooks/pre-commit .githooks/pre-push      # the guard hooks only
   git config --unset core.hooksPath
   kw-leak-guard --install-hooks
   ```

   ⚠️ **`core.hooksPath` is one repository-wide setting.** It lives in the shared `.git/config`, so
   unsetting it changes the shared checkout **and every linked worktree at once**, whoever is
   working in them; from that moment git runs hooks from the git directory instead, so install the
   new hooks in the same step. (A clone has its own `.git/config`: repeat this in each clone. With `extensions.worktreeConfig`
   enabled, a worktree can carry its own `core.hooksPath` that the shared unset does not touch:
   run `git config --worktree --get core.hooksPath` in each.)

   If `.githooks/` also holds hooks unrelated to the guard, keep them and call
   `python -I -m kw_common.leakguard --pre-commit` / `--pre-push "$1"` from them instead; git runs
   only one hooks directory.
4. Replace the CI steps that ran the fork with the CI job.
5. History still contains the fork's synthetic deny corpus. Pull requests, pushes to an existing
   branch, new branches compared with the default branch, and tags with a previous `v[0-9]*` tag
   scan only new commits and never see it. A whole-history scan reports it: a repository's
   first-ever `v*` tag, a manual or scheduled run, the default branch's own first push, and a new
   branch when the default branch is not available to compare against. Run the first release
   after the migration from a repository that already has a `v*` tag, or expect such a run to
   need review.

## Verifying an adoption

Run from the repository root, in the environment that has the pin. Every line must hold.
`<base>` is the branch the adoption PR targets — the default branch for a single-branch
repository, the **integration branch** (`dev`, say) for a two-environment one that merges there
first. Compare with what the PR will publish, not with a branch it does not target.

```
python -c "import kw_common; print(kw_common.__version__)"   # X.Y.Z, the pin
kw-leak-guard --selftest                                     # selftest ok
kw-leak-guard                                                # no internal info found
kw-leak-guard --range origin/<base>..HEAD                    # no internal info added
kw-leak-guard --check-hooks                                  # hooks active
git config --get core.hooksPath; echo $?                     # exit 1 (empty counts as set)
git ls-files | grep -ci check_no_internal_info               # 0
```

Then prove the hook bites — a synthetic RFC 1918 address, on a scratch branch:

```
git switch -c leak-guard-check
echo "AGENT=192.168.$((76+1)).$((76+1))" > leak-guard-check.txt   # assembled: not a literal here
git add leak-guard-check.txt
git commit -m check            # REFUSED: leak-guard-check.txt:1: private IPv4 (RFC1918)
git rm -q --cached leak-guard-check.txt && rm leak-guard-check.txt
git switch - && git branch -D leak-guard-check
```

And in CI: the adoption PR shows `leak-guard / No internal info (leak guard)` green. Branch
protection on the default branch should require exactly that check.

## Sending alert email through an egress proxy

A service whose only way out is an HTTP proxy that admits `CONNECT <mail host>:587` (or `:465`)
sets one optional line in the shared alerting file and changes no code:

```
SMTP_PROXY=proxy.example.com:3128
```

Needs the kw-common release that carries `SMTP_PROXY` (see CHANGELOG). Unset, email connects directly as before. Certificate and host
name are verified against `SMTP_HOST`, never the proxy.

A single container can set its own proxy with the `SMTP_PROXY` environment variable, which takes
precedence over the shared file for that container only. Use this when containers on one host need
different answers, for example one on an isolated network that must tunnel and others that connect
directly. Set it to `host:port` to use a proxy, set it blank to connect directly, or leave it unset
to keep the file's value. The same rules for the value apply. Needs the kw-common release that
carries the override (see CHANGELOG).

## Alert push ordering

The push is sent before the email for every alert, so a slow or unreachable mail host no longer
holds it. One `notify()` call logs one per-alert line whatever the number of channels. A service
that already runs a push-only alerter beside a mail-only one to get that ordering can replace the
pair with a single `notify()` after moving to a release that carries it (see CHANGELOG).

## Adopting alerting and email from a database-held settings table

A service whose alert settings live in its own database, and are edited in its admin screens, does
not read a shared file. It needs no shared mount for alerting and no temporary file either. It
uses two public names and one loader call:

```python
from kw_common.alerting import configure, send_email
from kw_common.alerting_env import load_alert_settings, validate_boot

settings = load_alert_settings(None, deploy_env, "my-service", config_values=stored_values)
alerter = configure(settings)
validate_boot(settings, deploy_env, config_path, alerter=alerter)   # raises AlertEnvError

send_email("member@example.com", "[My Service] Your invitation", body_text)
```

- `stored_values` is a mapping of the file's own key names to strings: the email keys
  (`EMAIL_TO`, `EMAIL_FROM`, `SMTP_HOST`, `SMTP_PORT`, `SMTP_USER`, `SMTP_PASSWORD`, `SMTP_PROXY`)
  and the ntfy keys (`NTFY_URL_<ENV>`, and `NTFY_URL_<SERVICE>` for a service's own topic).
  Pass only the keys the database holds. A blank value is a value.
- `deploy_env` is still the one boot variable the service declares. `config_path` is the service's
  own read-write directory, where the validation marker is written. It is not the shared file.
- `validate_boot` judges the values alone. It reads no file and checks no shared layout. The
  marker records a digest of the values, so changing a stored value re-validates on the next boot,
  and an unchanged boot skips. A refusal names "the service's own settings" and the keys, never a
  value.
- Re-run `configure()` and `validate_boot` when a stored value changes. The settings object holds
  the values it was built from, so a value edited in the database takes effect at the next build.
- `send_email` sends one plain-text message to one address through the alert channel, with the
  same host, proxy, login and sender. It takes no severity prefix; put any prefix in the subject.
  It raises `EmailUnavailable` when no alerter is installed or the channel is not usable.
- Before a boot that depends on email, check the channel was built: `warn_if_unconfigured` names
  each channel that is not ready.

The shared-file path (`load_alert_settings_from_env`, `validate_boot_from_env`) is unchanged, and a
service on that path needs none of this.

## Checking a caller's bearer, and rotating it

A service that has one caller, and that caller presents one managed bearer, checks it with
`kw_common.bearer` (standard library only; it reads no environment and logs nothing).

```python
from kw_common.bearer import BearerConfigError, accepted_bearers, check_bearer

# Once, at boot. The service refuses to start without a current value.
ACCEPTED = accepted_bearers(current_from_config, next_from_config_or_none)

# On every request, before the body is read.
if not check_bearer(request_authorization_header, ACCEPTED):
    ...  # answer 401 with no detail, and read nothing further
```

- The service reads two values from its own configuration: the current bearer (required) and an
  optional next bearer. Where they come from (a variable, a mounted secret) is the service's own
  choice; the function takes strings.
- `accepted_bearers` raises `BearerConfigError` when the current value is missing or blank, or when
  either value holds whitespace, a control character or a non-ASCII character. Catch it at boot and
  stop. The message names which value, never what it held.
- `check_bearer` returns `False` for every input that is not `Bearer <accepted value>`: no header,
  another scheme, extra parts, an empty token. It never raises on header content.
- Return the same refusal for a wrong token and a missing header, and log neither the header nor
  the token.

### Rotating the credential with no outage

1. **Start.** The service holds the current value only. The caller sends it.
2. **Accept both.** Put the new value into the service's "next" setting and restart the service.
   It now accepts the current and the next value. The caller still sends the current one, so
   nothing fails.
3. **Switch the caller.** The caller starts sending the new value. It passes, because the service
   already accepts it. If the caller must be rolled back, the old value still passes.
4. **Drop the old value.** Once the caller has been sending the new value without error, make the
   new value the service's current setting, clear the "next" setting, and restart. The old
   value is now refused.
5. **Check.** A request with the old value gets the refusal; a request with the new one passes.

Do the steps in this order. Reversing steps 2 and 3 fails every request the caller makes in
between, which is the outage this avoids. If the old value is suspected stolen, run the same steps
without waiting in step 3, and treat any request refused in the gap as the cost.

### Holding a verifier instead of the bearer

A service that must not keep the credential itself holds its SHA-256 digest (hex, 64 characters)
and checks with the verifier functions. Nothing else changes: the caller still sends the bearer.

```python
from kw_common.bearer import BearerConfigError, accepted_verifiers, check_bearer_verifier

# Once, at boot. The values are digests, never bearers.
HELD = accepted_verifiers(current_digest_from_config, next_digest_from_config_or_none)

# On every request, before the body is read.
if not check_bearer_verifier(request_authorization_header, HELD):
    ...  # answer 401 with no detail, and read nothing further
```

- The digest is made where the bearer is issued, once: `bearer_verifier(bearer)` (or any
  `sha256` of the bearer's ASCII bytes, printed as lowercase hex). The service's configuration
  carries the digest only.
- `accepted_verifiers` raises `BearerConfigError` for a missing current digest or a value that is
  not 64 hex characters. A plain bearer pasted by mistake is refused at boot, and the message names
  which value, never what it held.
- The digest is unsalted by design: a managed bearer is a long random string, so there is nothing to
  guess. Do not use this for a human-chosen secret.
- The rotation is the one above, with digests: put the next bearer's digest into the "next"
  setting, switch the caller, then keep the next digest alone. Moving a service from the plain
  bearer to a verifier is a configuration change (store the digest, call the verifier pair); it can
  be done at the same restart as a rotation step.
