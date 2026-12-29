# Setting up ops alerting

One page, owned once, pointed at from everywhere. Every service that uses `kw_common.alerting_env`
reads the same shared file and declares the same three variables, so this document is written once
here rather than copied into each consumer's README — a prose copy per consumer is the same
duplication problem relocated into documentation.

**A consumer README carries a short prerequisite block and a link to this page. Never a copy.**

---

## Before you download anything

The commands below fetch one plain-text template file over HTTPS and write it to disk. Nothing is
executed, and **nothing is piped into a shell** — that is deliberate, and it is the difference
between a download you can inspect and one you cannot.

> ⚠️ **Review any file you download before you use it, and proceed at your own risk.** Open
> `alerting.env.template` in an editor and read it before you fill it in. It is a configuration
> template and should contain nothing but comments and `KEY=VALUE` lines. If it contains anything
> else, stop.

---

## 1. The three variables

Every alerting app declares exactly these, and nothing else about alerting:

| variable | mode | what it is |
|---|---|---|
| `SHARED_ROOT` | read-only | the shared root. Carries `configs/alerting.env` and nothing else. |
| `CONFIG_PATH` | read-write | the app's **own** directory. It writes its boot marker here. |
| `DEPLOY_ENV` | — | `prod` or `dev`. Case-insensitive; `kw-common` lowercases it. |

One further variable is optional and is not part of the three: `SMTP_PROXY`. Set it to override
the shared file's `SMTP_PROXY` for this service. Unset, the file decides.

There is **no default for any of them**. A missing variable is an error at boot, on purpose: a
default would point at the wrong deployment silently, and the symptom of that is an incident that
produced no page.

> ⚠️ `CONFIG_PATH` is a **directory the app owns**, not the config file. The shared root is mounted
> read-only and the app must never try to write into it.

There are no per-service ntfy, SMTP or email variables. Every such value comes from the shared
file, and `DEPLOY_ENV` selects which ntfy topic applies.

## 2. The folder structure

```
<SHARED_ROOT>/
└── configs/
    └── alerting.env        <- the one file; holds an SMTP password
```

`configs/` is the only thing under the shared root. Nothing else belongs there.

## 3. Create it, and fetch the template

Run these **in the directory you want to become `SHARED_ROOT`**. Each pair creates the structure
and downloads the template beside it; neither runs anything it downloaded.

### Windows (PowerShell)

```powershell
New-Item -ItemType Directory -Force -Path .\configs
Invoke-WebRequest -Uri https://raw.githubusercontent.com/sdr-ventures/kw-common/v1.21.0/alerting.env.template -OutFile .\configs\alerting.env
```

### macOS and Linux

```sh
mkdir -p ./configs
curl -fLo ./configs/alerting.env https://raw.githubusercontent.com/sdr-ventures/kw-common/v1.21.0/alerting.env.template
```

`-f` makes `curl` fail on an HTTP error rather than writing the error page into your config file —
measured: on a 404 it exits 22 and creates nothing. `-L` follows a redirect if one is ever served;
today `raw.githubusercontent.com` answers 200 directly, so the flag costs nothing and covers a
change you would otherwise discover as a truncated file.

The URL names a **tag**, not a branch, for the same reason a consumer pins a tag: what you download
today and what you download next month should be the same file unless you chose otherwise.

## 4. Restrict it, THEN fill it in

Lock the file down **before** you type a password into it. It holds an SMTP credential, and the
file arrives from the download world-readable:

```sh
chmod 600 ./configs/alerting.env
```

`600` grants the file's **owner** — whoever ran the download — and nobody else. If the account your
services run as is a different user, `chown` the file to that account (or to a group both are in,
and use `640`). Getting that wrong is not silent: the service refuses to boot and says the file
could not be read.

On Windows, open the file's Properties → Security, disable inheritance, and grant only the account
the services run as.

Now open `configs/alerting.env` and replace every placeholder — including `SMTP_PASSWORD`, which
ships as `CHANGE-ME` and which boot validation refuses. The template documents each key; the short
version:

* **email** — `EMAIL_TO`, `EMAIL_FROM`, `SMTP_HOST`, `SMTP_PORT`, `SMTP_PASSWORD` are required.
  `SMTP_USER` is optional and defaults to `EMAIL_FROM` **only when `EMAIL_FROM` is a plain
  `local@domain`**. A From header carrying a display name (`Alerts <box@host>`) or non-ASCII text
  is a valid header and is not a credential, so it will not be used as one — such a deployment
  must set `SMTP_USER` explicitly, and boot refuses until it does.
* **email through a proxy** — optional `SMTP_PROXY=host:port` (or `http://host:port`) sends mail via an
  HTTP CONNECT tunnel on that proxy; unset means a direct connection. A service's own `SMTP_PROXY`
  environment variable overrides the file's value for that service only: set to an address it
  replaces the file's; set but empty it means a direct connection even when the file names a proxy;
  unset it leaves the file in charge. Boot logs which of the three applied, never the value. A refused or unreachable
  proxy fails the email channel only.
* **ntfy** — `NTFY_URL_DEV` and `NTFY_URL_PROD` are the topics services share. Each is a **full
  URL**, never a bare topic name.
* **a dedicated topic** — optional, one service, `NTFY_URL_<SERVICE>`. It wins over the shared
  topic and turns the title prefix off, because the topic is already the identifier. The key is
  the service name upper-cased with each RUN of characters that are not an **ASCII** letter or
  digit replaced by a single `_` and the ends trimmed, so `backup-agent` is
  `NTFY_URL_BACKUP_AGENT`, `feed--poller` is `NTFY_URL_FEED_POLLER` (a run becomes ONE `_`), and
  `café-poller` is `NTFY_URL_CAF_POLLER` (an accented letter is not an ASCII letter). There is exactly one
  spelling: a key spelled any other way is ignored and the service quietly lands back on the
  shared topic. A service may not be named `dev` or `prod` — that would derive a shared
  environment key — and `kw_common.alerting_env.ntfy_key("<service>")` returns the answer if you
  would rather not derive it by hand.
* **a login and a fallback** — optional, per address: `NTFY_TOKEN_<x>` and `NTFY_FALLBACK_<x>`,
  where `<x>` is the suffix of the `NTFY_URL_<x>` in use (`DEV`, `PROD` or the service's). The
  token is sent as `Authorization: Bearer` to that address only, never to the fallback and never
  across a redirect. The fallback is a second full topic URL, posted to only when the first one
  fails; an alert whose first send was taken but not answered can then arrive twice.

## 5. Set the three variables

On the container (or in whatever starts the service), declare exactly:

| variable | value |
| --- | --- |
| `SHARED_ROOT` | the path the shared root is mounted at, **read-only** |
| `CONFIG_PATH` | a directory the app can WRITE, its own, for the boot marker |
| `DEPLOY_ENV` | `prod` or `dev` |

None of them has a default. If one is missing or blank the service refuses to boot and names it.

## 6. Use it from an app

```python
from dataclasses import replace

from kw_common.alerting import configure, warn_if_unconfigured
from kw_common.alerting_env import load_alert_settings_from_env, validate_boot_from_env

settings = replace(
    load_alert_settings_from_env("my-service"),
    state_file="/data/alerts.json",
    error_log="/data/logs/my-service-errors.log",
)
alerter = configure(settings)
warn_if_unconfigured("my-service")
validate_boot_from_env(settings, alerter=alerter)
```

`load_alert_settings_from_env` reads `SHARED_ROOT` and `DEPLOY_ENV` and raises `AlertEnvError` if
either is unset — and if `SHARED_ROOT` is not a directory it says so in those terms, because a
missing **mount** and a missing **file** send you to different places and the mount is the one you
check first. `validate_boot_from_env` additionally reads `CONFIG_PATH` and checks:

* the shared root is mounted and carries `configs/`;
* the file reads and is UTF-8;
* every key this environment requires carries a value, and none of them is still `CHANGE-ME`;
* every configured channel is one the library can actually send on — a bare topic instead of a
  full ntfy URL, an unusable `SMTP_PORT`, or an `EMAIL_FROM` that is not a plain mailbox **and no
  `SMTP_USER` to stand in for it** all refuse here rather than failing silently on the first real
  alert. (With `SMTP_USER` set explicitly, a display-name `EMAIL_FROM` is perfectly fine.)

Then it sends **one** confirmation alert and writes a marker into `CONFIG_PATH` recording two
facts — the config file's **sha256** on line one, `sha256:<hex>`, and the **service** that
validated it on line two, `service:"<name>"`. Later boots skip the check while both still match,
so any edit to the file is what makes the next boot re-validate. The marker is **per
environment**, so promoting a service from `dev` to `prod` re-validates even though the shared
file did not change — and it records the service, so **renaming** a service re-validates too. The
checks are not a function of the file alone: an unusable title prefix and the ntfy topic key are
both derived from the service name.

⚠️ **A marker written before v1.5.0 records no service**, so the first boot after that upgrade
re-validates and sends one confirmation alert per service. Then it stops. An operator upgrading a
fleet should expect that alert rather than read it as a configuration that broke. Rolling back
costs the same one alert per service, for the mirror-image reason: the older release compares the
marker's whole text to a bare `sha256:<hex>`, which a two-line marker cannot equal.

⛔ **Two services may not share one `CONFIG_PATH`.** That has always been the rule — the marker
directory is the app's OWN read-write directory — and since v1.5.0 breaking it is expensive
rather than merely wrong: each service overwrites the other's record, so both re-validate and
both send their confirmation alert on EVERY boot. A boot that REPLACES a different service's
record says so in the process log, naming both services: a line on every boot is a shared
directory, a line that appears once is a service that was renamed. A boot that writes no marker
— no `Alerter` installed, or a refusal — says nothing, because it has taken nothing from
anybody.

⚠️ **One blind spot, stated rather than implied away.** On a mount where the marker lands but
cannot be read back — a `file_mode` that removes the owner's read bit, which some CIFS mounts
do — the line never appears, because nothing can confirm what was written. Two services sharing
a `CONFIG_PATH` there re-announce on every boot with no line naming the second one. You are not
blind: the process log says the marker **cannot be read back** and that this service will
re-validate and re-announce on every boot. Fix that first; it is upstream of everything here.

To force a re-check without editing the file, delete the marker: `CONFIG_PATH/.alerting-validated-<env>`.

⭐ **The marker is created `0600`, and that is a security property rather than tidiness.** Its
contents are a digest of `alerting.env`, and that file holds the SMTP password — so a marker
anything else on the volume can read is an offline oracle: whoever has it can test guesses at the
config's contents with no rate limit, no connection to your mail provider and no log line. It is
written as a new file and renamed into place rather than `chmod`ed, so a marker left behind by an
older version is narrowed too, and so the narrowing cannot half-succeed on a bind mount whose uid
does not match the account the service runs as. If the volume cannot express the mode at all —
vfat, most CIFS mounts — the process log says so at boot and the marker is kept; on those mounts
`alerting.env` itself is equally readable, so that is the thing to fix.

`state_file` and `error_log` are the app's own paths under its own volume, not fleet settings, so
they are not in the shared file and the loader has nothing to say about them — hence the
`replace`.

### Settings the app holds itself (`config_values`)

A service that keeps its alert settings in its own database passes them to the loader instead of
writing a temporary file for the library to read:

```python
from kw_common.alerting_env import config_file_for, load_alert_settings

# The values below stand in for what the service read from its own database.
settings = load_alert_settings(
    config_file_for("/shared"), "prod", "my-service",
    config_values={"SMTP_HOST": "smtp.example.com", "SMTP_PASSWORD": "from-your-database"},
)
```

A service with no shared file at all passes `None` in its place. Nothing is read on the build or
on a send, and `config_file` stays `None`:

```python
from kw_common.alerting_env import load_alert_settings

settings = load_alert_settings(
    None, "prod", "my-service",
    config_values={"SMTP_HOST": "smtp.example.com", "SMTP_PASSWORD": "from-your-database"},
)
```

A service that passes `None` validates its boot from those values alone with `validate_boot`, as a
file-based service does. Its refusals name "the service's own settings" in place of a path, and the
marker it writes records the values' digest, so a changed value re-validates and an unchanged boot
skips. Settings with neither a file nor values refuse to validate.

The shared file is still read and still required when a path is passed; the mapping is merged
**over** it, key by key:

* a key present replaces the file's value for that service, including with `""`; a key absent
  leaves the file's value. Pass only the keys you actually hold;
* the keys are the file's own names: the email keys (`EMAIL_TO`, `EMAIL_FROM`, `SMTP_HOST`,
  `SMTP_PORT`, `SMTP_USER`, `SMTP_PASSWORD`, `SMTP_PROXY`) and the ntfy keys the loader resolves
  (`NTFY_URL_DEV`, `NTFY_URL_PROD`, `NTFY_URL_<SERVICE>`, with the same title-prefix rule as a
  file). A name nothing reads is logged as a warning, never silently ignored;
* the email values travel inside the returned settings and are applied on every send, on top of
  the freshly re-read file, so rotating a key **in the file** still takes effect without a
  restart for every key you did not pass. To change a value you did pass, build new settings and
  `configure()` again;
* precedence for `SMTP_PROXY`, highest first: the `SMTP_PROXY` environment variable, then
  `config_values`, then the file;
* `validate_boot` judges the **merged** values, so a required key held only in your database
  passes, and the marker's digest covers them too: changing a passed value re-validates, exactly
  as editing the file does. A service that passes none has the same digest as before.

The values are never written to a log line, a refusal message, or `repr(settings)`; the boot log
names the keys (`N value(s) supplied by the caller replace the file's: SMTP_HOST, ...`) and, for
the proxy, where it came from (`environment`, `caller`, `file` or `unset`).

**Let `AlertEnvError` stop the process.** An app that cannot alert must not come up pretending it
can, and it must not try to report the problem through the channel that is broken. Every refusal is
logged before it is raised, so the reason is in the process log even if you catch it.

## 7. What good looks like

The first boot after any change to `configs/alerting.env` delivers one confirmation to email and to
the ntfy topic, titled:

```
[OK] [<env>][<service>] Alerting configuration validated
```

— or without the `[<env>][<service>]` part if that service has its own topic. That message **is**
the proof the channel works: a channel that never fires is indistinguishable from a broken one.

If it does not arrive, the process log says which of the two channels was skipped and why; nothing
is silent.

⭐ **A restore is re-checked.** The marker used to be empty and the comparison used to be by
timestamp, so a config restored at an older mtime — `rsync -a`, `cp -p`, `tar -x`, a volume
restore, all of which preserve it — left the marker still newer and the restored file was never
checked. Since the marker records the file's digest, a restore with different contents
re-validates whatever the timestamps say, and a restore of identical contents correctly does not.

⚠️ What it still cannot see is a change **outside** the file: the ntfy endpoint going away, the
app password being revoked at the provider, DNS moving. Boot validation answers "is this
configuration well-formed and sendable-looking", never "is the far end still there" — that is what
a periodic self-test is for. The fleet standard requires one of every adopter; this library does
not implement it, and nothing in it is scheduled.

## 8. Tests: swap the alerter for one scope

Code under test that calls `notify()` reaches the process default. Install a stub or `None` for the
test with `alerter_scope`, which restores the previous default on normal exit and on an exception:

```python
from unittest.mock import Mock

from kw_common.alerting import ERROR, alerter_scope, notify


def test_outage_is_reported():
    stub = Mock()
    with alerter_scope(stub):
        notify(ERROR, "svc: outage", "database unreachable")
    stub.notify.assert_called_once_with(ERROR, "svc: outage", "database unreachable",
                                        escalating=False, clears=None)


def test_quiet_path_sends_nothing():
    with alerter_scope(None):  # alerting disabled inside the block
        notify(ERROR, "svc: outage", "database unreachable")
```

Scopes nest, and each one restores the default it found. Do not write `kw_common.alerting._default`
directly: it is private, and `configure()` cannot set it to `None`.
