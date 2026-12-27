"""The fleet's alerting CONVENTION, executable — the environment layer `alerting` refuses to be.

⭐⭐ WHY THIS IS A SEPARATE MODULE, AND WHY IT MUST STAY ONE.

`kw_common.alerting` is deliberately environment-free. v1.0.1 stripped five environment variables
and three default paths out of it, and that removal is what made it portable: it takes an
`AlertSettings` and assumes nothing about where the values came from. Putting file and environment
reading back into it would undo exactly that.

So the deployment knowledge lives HERE, in a sibling, and the split is the design:

    alerting        given settings, deliver a notification. Knows nothing about deployments.
    alerting_env    turn ONE shared file plus THREE variables into those settings.

An app imports both. An app that is not in this deployment — a consumer elsewhere, or a service
that later reads its configuration out of a database — imports only the first, calls
`load_alert_settings(...)` with explicit arguments, or builds an `AlertSettings` by hand.

⭐ THE POINT OF THE PACKAGE: THE CONVENTION IS A FUNCTION SIGNATURE, NOT PROSE.

Container templates in this deployment each declared a different shape of alerting variable, and
not one declared the variable the standard has specified since the alerting redesign. Every new
build re-invented its own configuration because the convention existed only as documentation, and
documentation is interpreted. A missing variable is now an ERROR AT BOOT rather than a silent
divergence discovered when an alert does not arrive.

⛔ NO OPERATOR PATH IS A DEFAULT HERE, IN CODE OR AS A FALLBACK. Not the shared root, not the
config directory, not the environment. All three arrive as values. A default path is one that
silently "works" in the exact deployment it is wrong for, and this library is installed on
machines this file has never seen.

## The three variables

======================  =========  =================================================
variable                mode       purpose
======================  =========  =================================================
``SHARED_ROOT``         read-only  carries ``configs/alerting.env`` and nothing else
``CONFIG_PATH``         read-write the app's OWN directory; holds the validation marker
``DEPLOY_ENV``          --         ``prod`` or ``dev``, case-insensitive
======================  =========  =================================================

⚠️ `CONFIG_PATH` IS NOT THE CONFIG FILE. `load_alert_settings`'s first parameter is called
`config_path` and is the **alerting.env file**; the `CONFIG_PATH` variable is the app's own
**read-write directory** where the marker is written. Two different things wearing one name — the
signature is fixed by the standard, so every function here says which it means, and the marker
parameter is spelled `marker_dir` rather than repeating the ambiguity.

⭐ ONE OPTIONAL VARIABLE OVERRIDES A FILE VALUE: ``SMTP_PROXY``. It is read at boot, and when it is
SET it replaces the shared file's ``SMTP_PROXY`` for this service. Set but empty means a direct
connection even when the file names a proxy. Unset means the file decides, as it always has. Only
the source is logged at boot, never the value.

## The file

    EMAIL_TO EMAIL_FROM SMTP_HOST SMTP_PORT SMTP_USER SMTP_PASSWORD
    NTFY_URL_DEV NTFY_URL_PROD NTFY_URL_<SERVICE>

`DEPLOY_ENV` selects between `NTFY_URL_DEV` and `NTFY_URL_PROD`. A per-service override
`NTFY_URL_<SERVICE>` wins when present — and the choice of key carries a second consequence that
is easy to miss:

⭐ THE TITLE PREFIX IS A PROPERTY OF THE TOPIC, NOT OF THE SERVICE. A service sharing the
environment topic with every other service gets `[<env>][<service>]` in front of its alert titles,
because on a shared topic nothing else says who is talking. A service with its OWN topic gets NO
prefix, because the topic is already the identifier and the prefix would be noise on every push
notification. Getting this backwards is invisible in a test that only checks the URL.

## Failure posture

Everything here is fail-LOUD, which is the opposite of `alerting`'s posture and is correct for
both. `alerting.notify()` never raises: an alerting failure must not take down the thing it is
reporting on. This module runs at BOOT, before anything is running, where a refusal is a startup
crash the operator sees rather than a service that comes up and quietly alerts nobody.

⛔ AND A VALIDATION FAILURE NEVER TRIES TO ALERT. It cannot report a broken alerting channel
*through* that channel; it logs and raises. `AlertEnvError` is the only exception this module
raises on purpose.
"""

from __future__ import annotations

import contextlib
import hashlib
import json
import logging
import os
import re
import stat
from collections.abc import Mapping
from pathlib import Path

from .alerting import (
    EMAIL_KEYS,
    OK,
    AlertConfig,
    Alerter,
    AlertSettings,
    _parse_env_text,
    current_alerter,
    smtp_port_fault,
)

__all__ = [
    # failure
    "AlertEnvError",
    # the convention, as names rather than prose
    "SHARED_ROOT_VAR",
    "CONFIG_PATH_VAR",
    "DEPLOY_ENV_VAR",
    "CONFIG_RELPATH",
    "MARKER_NAME",
    "marker_name",
    "ENVIRONMENTS",
    # the manifest
    "EMAIL_REQUIRED_KEYS",
    "OPTIONAL_KEYS",
    "required_keys",
    # helpers a consumer and the setup document both need
    "normalise_env",
    "ntfy_key",
    "read_config",
    "config_file_for",
    # the two layers
    "load_alert_settings",
    "load_alert_settings_from_env",
    # boot
    "validate_boot",
    "validate_boot_from_env",
]

log = logging.getLogger("kw_common.alerting_env")


class AlertEnvError(RuntimeError):
    """Refuse to boot: the alerting configuration is absent, unreadable or incomplete.

    Its own type on purpose. An adopter's `main()` catches THIS to print a final line and exit
    non-zero; catching `RuntimeError` would swallow unrelated failures, and catching `Exception`
    around a boot sequence is how a broken deployment comes up looking healthy.
    """


# --- the convention, spelled once ---------------------------------------------------------------
# ⭐ THE VARIABLE NAMES ARE CONSTANTS, NOT STRING LITERALS SPRINKLED THROUGH THE CODE. A consumer
# writing its container template reads them from here (or from the setup document, which is
# generated from the same names), so a template and the code that reads it cannot disagree about
# spelling — which is precisely how a set of templates ended up declaring different variables.
SHARED_ROOT_VAR = "SHARED_ROOT"
CONFIG_PATH_VAR = "CONFIG_PATH"
DEPLOY_ENV_VAR = "DEPLOY_ENV"
# The one OPTIONAL variable. Not in the standard's required three: unset, the shared file decides.
SMTP_PROXY_VAR = "SMTP_PROXY"

# The ONE path this module knows, and it is a RELATIVE one — the shared root it hangs off is
# always supplied. `configs/` and nothing else lives under the shared root.
CONFIG_RELPATH = "configs/alerting.env"

# Written into the app's own read-write `CONFIG_PATH`, NEVER into the read-only shared root. A
# dotfile so it does not clutter a directory an operator looks at.
#
# ⭐ THE ACTUAL FILENAME IS `.alerting-validated-<env>` — see `marker_name`. One marker for all
# environments was measured wrong: a dev→prod promotion does not touch the fleet-shared file, so
# the single marker still said "validated" and the prod topic was never checked.
#
# ⭐ ITS CONTENT IS ONE LINE, `sha256:<hex>`, being the digest of the config file that was
# validated. It used to be EMPTY, with the whole meaning carried by its modification time — and a
# timestamp cannot answer "did the contents change", so a config restored by `rsync -a` / `cp -p`
# / `tar -x` / a volume restore booted clean on a file nobody had checked (#15).
MARKER_NAME = ".alerting-validated"

ENVIRONMENTS = ("dev", "prod")

# ⭐⭐ THE REQUIRED-KEY MANIFEST LIVES HERE, NEXT TO THE LOADER, AND NOWHERE ELSE.
# Otherwise every app answers "what does prod require" independently, and they disagree the first
# time a key is added — which is the same failure as templates with differing variable shapes,
# one layer down.
#
# ⚠️ `SMTP_USER` IS ABSENT FROM THIS LIST ON PURPOSE and is listed as optional below. It defaults
# to `EMAIL_FROM`. They are the same value in this deployment today but they are different things:
# `SMTP_USER` is the AUTH IDENTITY and `EMAIL_FROM` is the HEADER. They diverge on a verified alias
# and on a relay whose user is literally `apikey`, so the key exists — it just is not required.
#
# ⚠️ `SMTP_PORT` IS REQUIRED even though `alerting.smtp_port()` has a documented default. That
# default exists so a RUNNING service degrades instead of dying mid-notification; boot is where
# being explicit costs nothing.
EMAIL_REQUIRED_KEYS = ("EMAIL_TO", "EMAIL_FROM", "SMTP_HOST", "SMTP_PORT", "SMTP_PASSWORD")

OPTIONAL_KEYS = ("SMTP_USER", "NTFY_URL_<SERVICE>", "NTFY_TOKEN_<SERVICE>",
                 "NTFY_TOKEN_<ENV>", "NTFY_FALLBACK_<SERVICE>", "NTFY_FALLBACK_<ENV>")

# The keys read by prefix. A token and a fallback belong to ONE address, so each takes the suffix
# of the `NTFY_URL_` key it goes with.
_NTFY_PREFIXES = ("NTFY_URL_", "NTFY_TOKEN_", "NTFY_FALLBACK_")


def required_keys(deploy_env: str) -> tuple[str, ...]:
    """Every key this environment's config file must carry with a non-blank value.

    ⭐ THE ENVIRONMENT TOPIC IS REQUIRED EVEN FOR A SERVICE THAT HAS ITS OWN. That looks strict
    from inside one service and is right from outside all of them: the file is FLEET-SHARED, so a
    file missing `NTFY_URL_PROD` is broken for every service that has no override — and the next
    service to adopt is exactly the one with no override. An incomplete shared file is a fleet
    fault, and the cheapest place to find it is the first boot that reads it.
    """
    env = normalise_env(deploy_env)
    return (*EMAIL_REQUIRED_KEYS, f"NTFY_URL_{env.upper()}")


# --- small, exact answers -----------------------------------------------------------------------
def normalise_env(value: object) -> str:
    """`DEPLOY_ENV` as this library uses it: stripped and lowercased, or a refusal.

    ⭐ NORMALISED HERE, INSIDE THE LIBRARY, so `Prod`, `PROD` and `prod` cannot behave differently
    across apps. Every consumer lowercasing at its own call site is one more chance to forget
    one, and the symptom of forgetting is not an error — it is a service that looks up
    `NTFY_URL_PROD` in a file whose key is `NTFY_URL_PROD` and finds it, right up until one app
    spells it `Prod` and silently lands on no topic at all.
    """
    if not isinstance(value, str):
        raise _refuse(
            f"{DEPLOY_ENV_VAR} must be a string naming one of {', '.join(ENVIRONMENTS)} — "
            f"got {type(value).__name__}")
    env = value.strip().lower()
    if env not in ENVIRONMENTS:
        raise _refuse(
            f"{DEPLOY_ENV_VAR}={value!r} is not one of {', '.join(ENVIRONMENTS)}. It is "
            f"case-insensitive, so 'Prod' and 'PROD' are fine; anything else is refused rather "
            f"than guessed, because guessing selects the WRONG ntfy topic and nothing says so.")
    return env


# A RUN of characters that are not a letter or a digit collapses to a SINGLE `_`, and leading and
# trailing ones are dropped. Service names are commonly hyphenated and a hyphen cannot appear in an
# environment key, so SOME transform is unavoidable — and an unavoidable transform that is not
# written down is where two repositories silently disagree.
_NON_KEY_CHARS = re.compile(r"[^A-Za-z0-9]+")

# The keys the shared file reserves for the ENVIRONMENT topics. A service whose name derives one of
# these would read a shared topic as though it were its own private one.
_RESERVED_KEYS = frozenset(f"NTFY_URL_{env.upper()}" for env in ENVIRONMENTS)


def ntfy_key(service: str) -> str:
    """The per-service override key for `service`: `NTFY_URL_` + its name, upper-cased.

    ⚠️ ONE RULE, NO CANDIDATES. `feed-poller` is `NTFY_URL_FEED_POLLER` — not `NTFY_URL_FEED`, not
    both. Accepting several spellings would make the file's meaning depend on which one an
    operator happened to type, and a service reading the wrong one lands on the SHARED topic with
    a prefix it should not have: a change nobody sees until an alert arrives looking different.

    Precisely: a RUN of characters that are not ASCII letters or digits becomes ONE underscore and
    the ends are trimmed, so `feed--poller` is `NTFY_URL_FEED_POLLER` rather than `FEED__POLLER`,
    and `poller-` is `NTFY_URL_POLLER`.

    ⚠️ ASCII, and the word is load-bearing. A letter with an accent is NOT a letter here:
    `café-poller` derives `NTFY_URL_CAF_POLLER`, not `CAFE_` or `CAFÉ_`. Stated because it is
    surprising, and because guessing it wrong lands the service back on the shared topic
    SILENTLY — the whole failure this rule exists to prevent. A name with no ASCII letters or
    digits at all is refused outright rather than reduced to nothing.

    ⛔ AND A SERVICE MAY NOT DERIVE A RESERVED ENVIRONMENT KEY. A service literally named `dev` or
    `prod` would otherwise read `NTFY_URL_DEV`/`NTFY_URL_PROD` — keys the fleet-shared file always
    carries — as its own dedicated override: the wrong topic, no title prefix, and a validation
    alert announcing it is "on its own ntfy topic". Refused at the only moment anyone can act on it.

    The setup document and `alerting.env.template` print this rule; the loader is the only thing
    that applies it.
    """
    if not isinstance(service, str) or not service.strip():
        raise _refuse("service must be a non-blank name")
    # ⛔ REFUSED HERE, WHERE THE CALLER IS ALREADY CATCHING `AlertEnvError`. `.strip()` removes only
    # LEADING AND TRAILING whitespace, so an INTERIOR control character survived into the title
    # prefix and was then refused by `AlertSettings.__post_init__` with a bare `ValueError` — which
    # walks straight through an adopter's `except AlertEnvError`, the one thing the setup document
    # tells them to catch. Same refusal, this module's own exception type.
    #
    # ⚠️ ASKED OF THE STRIPPED VALUE, and the first attempt asked it of the raw one — which refused
    # a name with a TRAILING newline that `.strip()` handles perfectly well. A false refusal of a
    # configuration that was fine is the worse error of the two, and the suite caught it.
    if any(ord(ch) < 32 or ord(ch) == 127 for ch in service.strip()):
        raise _refuse(
            f"service={service!r} contains a control character. It would be carried into the "
            f"alert title prefix, and from there into an HTTP header and a mail Subject — a "
            f"newline or a carriage return is refused outright by both, and the rest travel as "
            f"junk in every alert you receive. A service name is not the place for one.")
    stem = _NON_KEY_CHARS.sub("_", service.strip()).strip("_").upper()
    if not stem:
        raise _refuse(
            f"service={service!r} has no ASCII letters or digits, so it cannot name a config key")
    key = f"NTFY_URL_{stem}"
    if key in _RESERVED_KEYS:
        raise _refuse(
            f"service={service!r} derives {key}, which is the shared {stem.lower()} environment "
            f"topic rather than a per-service override. A service cannot be named after an "
            f"environment: it would read the shared topic as its own and lose its title prefix. "
            f"Rename the service.")
    return key


def config_file_for(shared_root: str | os.PathLike[str]) -> Path:
    """`<shared_root>/configs/alerting.env`, as a `Path`. No default for `shared_root`."""
    return Path(shared_root) / Path(CONFIG_RELPATH)


def read_config(config_path: str | os.PathLike[str]) -> dict[str, str]:
    """Parse the shared alerting file, or raise `AlertEnvError` saying why it could not be.

    ⭐⭐ THE PARSER IS `alerting`'s OWN, IMPORTED PRIVATELY AND ON PURPOSE. `alerting` re-reads
    this file on every DELIVERED notification, so if this module parsed it even slightly
    differently — one module honouring `export `, or quotes, or a CRLF line ending, and the other
    not — boot
    validation would pass a file the send path then read as something else. A second parser is a
    second answer to the same question. There is exactly one, and this is the seam.

    ⚠️ THE ERROR POLICY IS THE OPPOSITE ONE, AND THAT IS THE WHOLE REASON THIS WRAPPER EXISTS.
    `alerting.parse_env_file` returns `{}` for a missing or unreadable file, which is right for a
    notification in flight — the email channel is simply unconfigured and ntfy still goes. At BOOT
    that same silence is the failure: "the file is empty" and "the file is UTF-16" must not look
    alike. So the read happens here, with the errors surfaced.

    `ValueError`, NOT ONLY `OSError` — the trap the standard names explicitly. A hand-edited file
    saved as cp1252 or UTF-16 raises `UnicodeDecodeError`, which is a `ValueError` and is not an
    `OSError`; a boot check that catches only `OSError` lets one bad byte through as a traceback.
    """
    path = Path(config_path)
    try:
        # `newline=""` matches `alerting.parse_env_file` exactly: universal-newline translation
        # rewrites a lone `\r` before the parser can see it, which silently truncates a value
        # rather than rejecting it. The two readers must make the same choice or the parse they
        # share is being fed different text.
        with open(path, encoding="utf-8", newline="") as fh:
            raw = fh.read()
    except FileNotFoundError as exc:
        # ⛔ THIS FUNCTION DOES NOT DIAGNOSE THE MOUNT, AND A VERSION OF IT THAT TRIED WAS WRONG
        # IN BOTH DIRECTIONS. The standard claims a missing MOUNT and a missing FILE send an
        # operator to different places, and on the prescribed sequence nothing was drawing that
        # distinction, so an attempt was made here — deciding it from `path.parent`. It cannot be
        # decided from there: the config lives at `<shared root>/configs/alerting.env`, so the
        # file's own directory is one level BELOW the mount. A correctly mounted volume whose
        # `configs/` has not been created yet — the ordinary state between steps 1 and 2 of the
        # setup document — was accused of not being mounted; and a `configs/` baked into the image
        # at the mountpoint, with the volume NOT mounted over it, read as "the volume is mounted,
        # go and create the file", which an operator would then create in the disposable layer.
        #
        # Only the SHARED_ROOT value answers the mount question, and this function is not given it.
        # `_check_layout` has always answered it correctly from that value; what was missing was
        # anything asking BEFORE this read, which `load_alert_settings_from_env` now does.
        raise _refuse(
            f"the shared alerting config {path} does not exist. It is the file every service in "
            f"the fleet reads; see the setup document for how to create it.") from exc
    except OSError as exc:
        raise _refuse(
            f"the shared alerting config {path} could not be read ({type(exc).__name__}: {exc}). "
            f"If the mount is read-only that is expected and fine — this is a READ.") from exc
    except UnicodeDecodeError as exc:
        # Named in the message because "not UTF-8" is a thing an operator can act on immediately
        # and "ValueError" is not.
        raise _refuse(
            f"the shared alerting config {path} is not UTF-8 text ({type(exc).__name__}). A file "
            f"saved as cp1252 or UTF-16 by a desktop editor reads like this; save it as UTF-8.",
        ) from exc
    except ValueError as exc:
        # ⚠️ CAUGHT SEPARATELY FROM THE DECODE ERROR, AND THE DIAGNOSIS IS THE WHOLE POINT.
        # `UnicodeDecodeError` IS a `ValueError`, so one combined branch reported an embedded NUL
        # in the PATH — which `open()` rejects with a plain `ValueError` — as "the file is not
        # UTF-8 text". The right refusal, pointing the wrong way: an operator would go looking at
        # the file's encoding for a fault in the variable that named it.
        raise _refuse(
            f"the shared alerting config path {path!r} is not a usable path "
            f"({type(exc).__name__}: {exc}). Check the {SHARED_ROOT_VAR} value — this is a fault "
            f"in the path itself, not in the file's contents.") from exc
    return _parse_env_text(raw)


# --- layer one: pure -----------------------------------------------------------------------------
def _clean_config_values(config_values: Mapping[str, str] | None) -> dict[str, str]:
    """The caller's values as a plain `{key: stripped value}`, or a refusal naming bad KEYS only.

    ⛔ NEVER A VALUE IN A MESSAGE OR A LOG LINE: the mapping can hold the SMTP password. An
    unrecognised key is a warning rather than a refusal, because the file may carry keys this
    module does not read either; it is named because a typo (`SMTP_HOSTT`) is otherwise a setting
    that silently does nothing.
    """
    if config_values is None:
        return {}
    if not isinstance(config_values, Mapping):
        raise _refuse("config_values must be a mapping of file keys to strings, or None")
    bad = sorted(str(k) for k, v in config_values.items()
                 if not isinstance(k, str) or not isinstance(v, str))
    if bad:
        raise _refuse("config_values needs string keys and string values; not strings: "
                      + ", ".join(bad))
    cleaned = {k.strip(): v.strip() for k, v in config_values.items()}
    if "" in cleaned:
        raise _refuse("config_values has a blank key")
    unknown = sorted(k for k in cleaned
                     if k not in EMAIL_KEYS and not k.startswith(_NTFY_PREFIXES))
    if unknown:
        log.warning("alerting: config_values has keys nothing reads, so they do nothing: %s",
                    ", ".join(unknown))
    return cleaned


def load_alert_settings(config_path: str | os.PathLike[str] | None, deploy_env: str,
                        service: str, *, logger_name: str = "",
                        smtp_proxy: str | None = None,
                        config_values: Mapping[str, str] | None = None) -> AlertSettings:
    """Build `AlertSettings` from an explicit config file, environment and service name.

    Pure in the sense that matters: it reads NO environment variable and has NO default path.
    Everything it needs is an argument, which is what makes it usable outside this deployment and
    testable without touching `os.environ`.

    ⭐ `config_path` MAY BE `None`: NO FILE IS READ, and the settings are built from `config_values`
    alone. Nothing on the send path reads a file then either, because `config_file` stays `None`.
    A service that keeps every alert value in its database calls it as
    `load_alert_settings(None, deploy_env, service, config_values=...)`. `validate_boot` accepts
    those settings when they carry `config_values` (it judges the values alone; see there).

    `smtp_proxy` is the `SMTP_PROXY` environment value, or `None` when that variable is unset. It
    is passed in rather than read here, for the same reason as every other value above.
    `load_alert_settings_from_env` supplies it. Set (even to `""`) it replaces the file's value,
    and `""` means a direct connection. `None` leaves the file in charge.

    ⭐ `config_values` ARE THE CALLER'S OWN SETTINGS, MERGED OVER THE FILE'S. A service that keeps
    its alert settings in a database passes them here (`{"SMTP_HOST": ..., "SMTP_PASSWORD": ...,
    "NTFY_URL_<SERVICE>": ...}`) instead of writing a file for this package to read. The file is
    still read and still required; a key present here replaces the file's value for that key,
    including with `""`, and a key absent leaves the file's. The merge covers the ntfy keys this
    function reads AND the email keys the send path reads on every notification (they travel in
    the returned settings), and `validate_boot` judges the merged result. Precedence, highest
    first: `smtp_proxy` (for `SMTP_PROXY` only), `config_values`, the file. The values are never
    logged or put in a message; only their key names are.

    ⚠️ `config_path` IS THE alerting.env FILE, not the `CONFIG_PATH` variable (which is the app's
    own read-write directory — see the module docstring; `validate_boot` calls that one
    `marker_dir`).

    What it decides, in order:

    * the environment, normalised — `Prod`, `PROD` and `prod` all produce identical settings;
    * the ntfy topic — the per-service override if the file carries one, else this environment's
      shared topic;
    * the title prefix — EMPTY when the override won, `[<env>][<service>] ` when it did not,
      because the prefix belongs to the topic and not to the service;
    * the login and the fallback of that topic — `NTFY_TOKEN_<x>` and `NTFY_FALLBACK_<x>`, where
      `<x>` is the suffix of the `NTFY_URL_<x>` that won, so a token never goes to another address;
    * the app part of the check tag — `<service>-<env>` (see `alerting.check_tag`).

    What it deliberately does NOT decide: whether the file is COMPLETE. A missing key leaves the
    corresponding channel unconfigured, which `alerting.warn_if_unconfigured` reports and
    `validate_boot` refuses to boot on. Two responsibilities, two functions — a loader that also
    validated would have to be bypassed by any caller that wanted one without the other.

    ⭐ THE SIZING AND PATH SETTINGS ARE NOT ARGUMENTS HERE, AND THAT IS DELIBERATE. `state_file`
    and `error_log` are the app's OWN paths — they live under its read-write volume, not in the
    fleet's shared file — so this loader has nothing to say about them. An adopter that wants them
    writes one stdlib call:

        from dataclasses import replace
        settings = replace(load_alert_settings_from_env("my-service"),
                           state_file="/data/alerts.json",
                           error_log="/data/logs/my-service-errors.log")

    ⭐ `logger_name` IS PASSED THROUGH, and it has to be. It is the one piece of `AlertSettings`
    that this layer cannot leave to `replace()` with a straight face: a service adopting the
    library keeps its OWN logger name precisely so the operator's existing logging configuration
    goes on working, and this loader is the call every app in this deployment makes. A field the
    convention layer cannot set is a field the fleet cannot use. `""` — the default — means the
    library's own logger, so this is inert for every existing caller.
    """
    env = normalise_env(deploy_env)
    key = ntfy_key(service)          # validates `service` before anything else is read
    # ⛔ THIS LAYER'S REFUSAL TYPE IS `AlertEnvError`, and a pass-through must not smuggle another
    # one out. `AlertSettings.__post_init__` refuses a control character in `logger_name` with a
    # `ValueError`, which is right for the constructor and wrong here: an adopter catches
    # `AlertEnvError` at boot to print its own one-liner, and would have got a bare traceback
    # instead — the outcome `_refuse` exists to prevent. Reachable straight from a CRLF-bearing
    # environment variable. Asked BEFORE the file is read, like every other refusal here.
    if not isinstance(logger_name, str):
        raise _refuse(f"logger_name must be a string, got {type(logger_name).__name__}")
    if any(ord(ch) < 32 or ord(ch) == 127 for ch in str.__str__(logger_name)):
        raise _refuse(
            "logger_name contains a control character. It is interpolated into every log record "
            "as %(name)s, so a newline in it forges log lines, and it is not a name any logging "
            "configuration can be written against.")
    # ⭐ NORMALISED ONCE, HERE, AND USED EVERYWHERE BELOW. `AlertSettings` strips the service name
    # in its own constructor, so building the prefix from the RAW argument produced two different
    # spellings of the same service — and the prefix is the one that reaches an HTTP header and a
    # mail Subject, so a name carrying a newline killed every channel while the settings object
    # looked clean. Two normalisations of one value, disagreeing, is the shape this library keeps
    # having to fix; one is the fix.
    service = service.strip()
    caller = _clean_config_values(config_values)
    values = {**(read_config(config_path) if config_path is not None else {}), **caller}
    if caller:
        log.info("alerting: %d value(s) supplied by the caller replace the file's: %s",
                 len(caller), ", ".join(sorted(caller)))

    # ⭐ THE SOURCE IS LOGGED AND THE VALUE NEVER IS. The value is a proxy address, but a malformed
    # one can carry a credential, and a boot line that echoes it would publish that credential.
    file_proxy = values.get("SMTP_PROXY", "").strip()
    proxy_source = ("environment" if smtp_proxy is not None
                    else "caller" if "SMTP_PROXY" in caller
                    else "file" if file_proxy else "unset")
    effective = smtp_proxy.strip() if smtp_proxy is not None else file_proxy
    log.info("alerting: SMTP_PROXY from %s — email %s", proxy_source,
             "goes through a proxy" if effective else "connects directly")

    override = values.get(key, "").strip()
    if override:
        ntfy_url = override
        title_prefix = ""
        log.info("alerting: %s has its own ntfy topic (%s); alert titles carry no prefix",
                 service, key)
    else:
        shared_key = f"NTFY_URL_{env.upper()}"
        ntfy_url = values.get(shared_key, "").strip()
        # ⭐ THE PREFIX IS DECIDED BY WHICH KEY WON, NOT BY WHETHER A URL WAS FOUND. A shared
        # topic that is missing from the file is still the shared topic: the service is
        # unconfigured, not suddenly the owner of a private one. Deciding on the URL's presence
        # would silently drop the prefix for exactly the deployment that is already broken.
        title_prefix = f"[{env}][{service}] "
        log.info("alerting: %s uses the shared %s topic (%s); alert titles carry the prefix %r",
                 service, env, shared_key, title_prefix)
        # A BLANK override is treated as ABSENT above, deliberately: a container platform passes
        # every unset optional Variable as an empty string, and an operator clearing a key means
        # "stop using my own topic", not "use no topic at all".

    suffix = (key if override else shared_key).removeprefix("NTFY_URL_")
    token = values.get(f"NTFY_TOKEN_{suffix}", "").strip()
    fallback = values.get(f"NTFY_FALLBACK_{suffix}", "").strip()
    if token or fallback:
        # Which settings are there, never what they hold.
        log.info("alerting: %s's ntfy topic has %s", service, " and ".join(
            said for held, said in ((token, f"a login (NTFY_TOKEN_{suffix})"),
                                    (fallback, f"a fallback (NTFY_FALLBACK_{suffix})")) if held))

    return AlertSettings(
        service=service,
        # The FILE, not its contents. `alerting` re-reads it on every delivered notification so that
        # rotating the SMTP password or moving the inbox takes effect without a restart — a
        # property that would be thrown away by parsing the email block into the settings here.
        config_file=None if config_path is None else str(Path(config_path)),
        ntfy_url=ntfy_url,
        title_prefix=title_prefix,
        ntfy_token=token,
        ntfy_fallback_url=fallback,
        check_app=f"{service}-{env}",
        logger_name=logger_name,
        smtp_proxy=smtp_proxy,
        config_values=caller or None,
    )


# --- layer two: the convention -------------------------------------------------------------------
def _require_env(name: str) -> str:
    """One environment variable, or a refusal naming what it is for.

    ⛔ NO DEFAULT, EVER. A default here is the divergence this package exists to remove: the app
    boots, alerts land on a topic nobody is watching, and the first anyone knows is an incident
    that produced no page. A missing variable is an error at boot.
    """
    value = os.environ.get(name)
    if value is None:
        raise _refuse(
            f"{name} is not set. Every app in this fleet declares {SHARED_ROOT_VAR}, "
            f"{CONFIG_PATH_VAR} and {DEPLOY_ENV_VAR}; there is no default for any of them, "
            f"because a default would point at the wrong deployment silently.")
    if not value.strip():
        # A container platform passes an unset Variable as an EMPTY STRING, so blank is the
        # common way this arrives — and treating blank as "set" is how a template with the
        # variable declared but never filled in reads as configured.
        raise _refuse(
            f"{name} is set to an empty value, which is what an unfilled container Variable "
            f"looks like. Give it a value or remove it; blank is not a default.")
    return value.strip()


def _optional_env(name: str) -> str | None:
    """One OPTIONAL environment variable: its value, or `None` when it is not set at all.

    The second and last read site in this module. `None` and `""` mean different things to the
    caller, so this returns the raw value and never a default.
    """
    return os.environ.get(name)


def load_alert_settings_from_env(service: str, *, logger_name: str = "") -> AlertSettings:
    """The fleet convention, executable: read `SHARED_ROOT` and `DEPLOY_ENV`, build the settings.

    This is the call every app in this deployment makes. `load_alert_settings` exists for anything
    genuinely different — a consumer outside this deployment, or a service that later reads its
    configuration from a database.

    Raises `AlertEnvError` if either variable is unset or blank. It does not fall back, and it
    does not guess an environment.

    ⭐⭐ THE MOUNT IS CHECKED HERE, BEFORE THE FILE IS READ, AND THAT ORDERING IS THE WHOLE POINT.
    The standard says a missing MOUNT and a missing FILE send an operator to different places.
    `validate_boot._check_layout` has always drawn that distinction correctly — and on the sequence
    the setup document prescribes it never ran, because this function reads the config first, so
    both cases surfaced as `read_config`'s undifferentiated "does not exist". The first adopter
    measured it both ways.

    ⛔ IT IS ASKED OF `SHARED_ROOT`, NOT OF THE CONFIG PATH, because only the mount value can
    answer it. Deciding it from the config file's own directory was tried and is wrong in both
    directions — that directory is one level BELOW the mount, so a correctly mounted volume whose
    `configs/` is not yet created reads as a missing volume, and a `configs/` baked into an image
    at the mountpoint reads as a mounted one. See the note in `read_config`.

    This duplicates `_check_layout`'s first question deliberately. That one still runs, for callers
    that build settings some other way and validate afterwards; this one exists so the answer
    arrives on the path every service in this deployment actually takes.
    """
    shared_root = _require_env(SHARED_ROOT_VAR)
    deploy_env = _require_env(DEPLOY_ENV_VAR)
    if not _checked_is_dir(Path(shared_root), "the shared root"):
        raise _refuse(
            f"the shared root {shared_root} is not a directory, so there is no configuration to "
            f"read. In a container this is the MOUNT rather than the file: it reads like this when "
            f"the volume was never added to the template, was added with a host path that does not "
            f"exist, or the value names something that is not a directory at all. It is the "
            f"{SHARED_ROOT_VAR} variable.")
    # `None` when unset, so the file decides. A set-but-blank variable is `""` and clears the proxy.
    return load_alert_settings(config_file_for(shared_root), deploy_env, service,
                               logger_name=logger_name,
                               smtp_proxy=_optional_env(SMTP_PROXY_VAR))


# --- boot validation -----------------------------------------------------------------------------
def marker_name(deploy_env: str) -> str:
    """The marker filename for `deploy_env` — `.alerting-validated-<env>`.

    ⭐⭐ PER ENVIRONMENT, AND THAT IS A FIX RATHER THAN A FLOURISH. With ONE marker for every
    environment, promoting a service dev -> prod — a routine operation that does not touch the
    fleet-shared file — left the marker already saying "validated", so validation NEVER RAN in the
    new environment. `NTFY_URL_PROD` was never checked; the service came up with an empty topic
    URL and did not refuse. Measured exactly that way, against the mtime rule this predates the
    digest of; the digest does not fix it, because a promotion does not change the file either.

    The environment is what the check is ABOUT — `required_keys` differs per environment and so
    does the topic — so "this configuration has been validated" is not a fact about the file alone.
    It is not a fact about the file and the environment alone either, which is #18: the SERVICE is
    the third thing the check depends on, and it is recorded in the marker's CONTENTS rather than
    in its name — see `_marker_body`.

    ⚠️ THE FILENAME IS THE STANDARD'S, NOT THIS FUNCTION'S. The ops-alerting standard fixes it at
    `.alerting-validated-<env>` in `CONFIG_PATH`, so the fix for #18 could not go here even though
    the environment's did. What the standard does not constrain is how many facts the file holds.
    """
    return f"{MARKER_NAME}-{normalise_env(deploy_env)}"


def _config_digest(config: str | os.PathLike[str] | None,
                   caller: Mapping[str, str] | None = None) -> str:
    """`sha256:<hex>` for the config file's RAW BYTES, or `""` if it cannot be read.

    ⭐ WITH `caller` VALUES (`AlertSettings.config_values`), THEY ARE HASHED IN, in a canonical
    order after a separator the file cannot produce, so a change to a database-held setting
    re-validates exactly as an edit to the file does. With none the digest is the file's alone,
    byte for byte what it was, so an upgrade does not re-validate a service that passes none.

    ⭐ `config` MAY BE `None` (a values-only service): the file's bytes are then empty and the
    digest is the caller's values alone. A values-only service with no values has nothing to
    digest, and `validate_boot` refuses it before asking.

    ⚠️ BYTES, NOT PARSED TEXT, and not decoded text either. A file re-saved in another encoding
    parses to the same keys and is a different file — cp1252 is the encoding this module refuses
    at boot, so a silent re-encode is precisely a change worth re-validating. Hashing the bytes
    also means the digest can be taken before anything has decided the file is readable.

    `""` on failure rather than a raise: the caller's question is "may this boot skip validation",
    and the answer to "I could not read the config" is no. Whatever went wrong is then reported
    properly by `_check_layout` / `read_config`, which say WHICH thing was wrong.
    """
    try:
        body = b"" if config is None else Path(config).read_bytes()
        if caller:
            # NUL cannot appear in the text file the parser reads, so no file can fake the suffix.
            body += b"\0config_values\0" + json.dumps(dict(caller), sort_keys=True).encode("utf-8")
        return "sha256:" + hashlib.sha256(body).hexdigest()
    except (OSError, ValueError):
        # `ValueError` too — an embedded NUL in the path raises it from `open`, and it used to
        # travel straight out of `validate_boot` as a bare exception with no refusal logged: the
        # same "a predicate that looks total is not" class `_checked_is_dir` closes. `""` here
        # means "cannot skip", and `read_config` then refuses with the NUL named (its own
        # `ValueError` arm), which is the diagnosis an operator can act on.
        return ""


def _marker_body(digest: str, service: str) -> str:
    """The marker's contents: the config digest, then the service that validated it (#18).

    ⭐⭐ THE SERVICE IS PART OF WHAT WAS VALIDATED, SO IT IS PART OF WHAT IS RECORDED.
    `_check_usable` validates settings DERIVED FROM THE SERVICE NAME — the ntfy key that is
    looked up, and the title prefix that becomes an HTTP header — so "this configuration has
    been validated" was never a fact about the file and the environment alone. Rename the
    service while `CONFIG_PATH`, `DEPLOY_ENV` and the config's bytes stay put and the marker
    still matched, so a refusal a fresh marker directory produces was skipped: the service came
    up with a prefix that fails every ntfy send. The environment fix (`marker_name`) and this
    one are the same defect with `service` in the place of `env`.

    ⭐ IN THE CONTENTS, NOT IN THE FILENAME, and that is the ops-alerting standard's own
    direction rather than a choice made here. The standard fixes the marker's NAME at
    `.alerting-validated-<env>` in `CONFIG_PATH`; it says nothing about how many facts the file
    inside may carry. Line one is still `sha256:<hex>` and nothing else, so anything that reads
    the FIRST LINE reads the digest correctly.

    ⚠️ THAT IS NOT THE SAME AS BACKWARD COMPATIBLE, and the first version of this docstring said
    it was. The only reader that exists is this module's own, and 1.3.0-1.4.1 compared the WHOLE
    stripped text to `sha256:<hex>` — see the comment in `_marker_matches` — so a marker written
    here does not match there. A ROLLBACK therefore costs exactly what the upgrade costs: one
    re-validation and one confirmation alert per service, once. Symmetric and cheap, but a cost
    rather than the absence of one, and it was worth measuring rather than asserting.

    ⚠️ THE NAME IS JSON-ENCODED, WHICH IS NOT DECORATION. `AlertSettings` requires `service` to
    be a non-blank string and strips it; it does NOT refuse control characters the way
    `title_prefix` does, because a service name is not a header value. So a name carrying a
    newline would split into a line this parser could not put back together — and a marker that
    can never match again is the loud failure `_write_marker` documents: re-validate and
    re-announce on EVERY boot, forever. `json.dumps` escapes it to one ASCII line that round
    trips exactly, so the pathological name costs nothing and the ordinary one stays readable
    (`service:"feed-poller"`) to an operator who opens the file.
    """
    return f'{digest}\nservice:{json.dumps(service)}'


def _recorded_service(recorded: str) -> str | None:
    """The service name a marker records, or `None` if it records none this parser trusts.

    `None` for every unparseable shape — an older release's digest-only marker, a truncated
    line, a payload that is not a JSON string — and `None` never equals a real service name, so
    every one of those re-validates. That is the safe direction and it is the SAME migration
    the digest change itself made: one validation and one confirmation alert per service on the
    first boot after the upgrade, then silence.

    ⛔ THE PAYLOAD MUST OPEN WITH A QUOTE BEFORE `json.loads` SEES IT, and that guard is a
    REFUSAL rather than a shortcut. `json.loads` is a recursive-descent parser: a payload of two
    thousand `[` raises `RecursionError`, which is NOT a `ValueError` — so it walked out of a
    function documented to answer `None` for anything malformed, out of `validate_boot`, which
    is documented to raise `AlertEnvError` and nothing else, past the `except AlertEnvError` the
    setup document tells every adopter to write, and out as a bare traceback at boot. Measured:
    depth 1000 answered `None`, depth 2000 raised, and the threshold moves with whatever stack
    the caller has already used — so it is not a depth to pick a limit against. `_marker_body`
    only ever writes `json.dumps(<str>)`, which always opens with `"`, so nothing this module
    writes is refused by the guard, and nothing that opens with `"` can nest.

    ⚠️⚠️ `RecursionError` IS CAUGHT AS WELL, AND IT IS LOAD-BEARING RATHER THAN REDUNDANT. An
    earlier version of this docstring declared the two halves mutually redundant; a
    verification pass falsified that, and the correction matters more than the original claim
    did. `json.loads` runs in PYTHON frames, so its recursion check trips as a function of the
    CALLER'S remaining stack rather than of the payload — and with a few frames of headroom the
    perfectly ordinary payload this module itself writes, `service:"feed-poller"`, raises
    inside `json.loads`. Measured on CPython 3.12: at a depth 993 frames into a 997-frame
    budget it answered, at 994 it raised. The quote guard cannot help there — the payload DOES
    open with a quote. So this arm is what keeps a bare traceback out of `validate_boot` for a
    WELL-FORMED marker read by a deep caller, and it has its own tests.

    The quote guard is the half that no test can distinguish today: removing it alone changes
    no observable behaviour, because everything it refuses `json.loads` also refuses. It is
    kept because it answers a different question — is this payload the SHAPE we write — and
    because it makes the pathological case cheap instead of merely survivable. That asymmetry
    is stated rather than smoothed over: one arm is pinned, one is declared.
    """
    for line in recorded.splitlines()[1:]:
        head, sep, payload = line.strip().partition("service:")
        if head or not sep:
            continue
        if not payload.startswith('"'):
            return None
        try:
            value = json.loads(payload)
        except (ValueError, RecursionError):
            return None
        # A payload that opened with a quote and parsed is a `str` by construction. The check
        # stays because it is what narrows `json.loads`' `Any` to this function's return type,
        # and because it is the invariant the guard above exists to keep.
        return value if isinstance(value, str) else None
    return None


def _service_the_marker_records(marker: Path) -> str | None:
    """The service a marker on disk records, or `None` for absent, unreadable or unparseable.

    Split out because it is asked TWICE per validating boot, once before the marker is written
    and once after, and the pair is what makes `_report_a_replaced_service` accurate.
    """
    try:
        return _recorded_service(marker.read_text(encoding="utf-8", errors="replace").strip())
    except (OSError, ValueError):
        return None


def _report_a_replaced_service(marker: Path, was: str | None, service: str) -> None:
    """Say so when this boot has just written ITS name over a DIFFERENT service's record.

    ⚠️ TWO SERVICES POINTED AT ONE `CONFIG_PATH` RE-ANNOUNCE ON EVERY BOOT, and that is what
    this line exists to name. `validate_boot` requires `marker_dir` to be the app's OWN
    read-write directory and always has; sharing one used to be quietly wrong — the second
    service skipped on the first's marker, so its own service-derived settings were never
    checked, which is #18 arriving from the other side — and since #18 it is loudly wrong: each
    service rewrites the other's record, so both re-validate and both announce, every boot.
    Measured at four alerts per boot for two services.

    ⛔ NOTHING HERE CAN TELL A SHARED DIRECTORY FROM A LEGITIMATE RENAME. They produce the
    identical marker state and both must re-validate, so this changes no decision; it reports
    what happened. The REPEAT COUNT is what separates them, and that is why this is asked AFTER
    the write rather than before it.

    ⭐⭐ AFTER THE WRITE, AND THE FIRST VERSION ASKED BEFORE IT — which made the line a lie in
    every state where the marker is NOT rewritten. `validate_boot` documents two of those as
    ordinary: no `Alerter` installed withholds the marker deliberately, and a refusal raises
    before the write. Asked beforehand, ONE rename in either state accused the operator of a
    shared `CONFIG_PATH` on every boot forever, and the line told them to go and split a
    directory layout that was not the problem. Measured at five boots, five accusations.
    Asked here, the count means what it says: a rename replaces the record once and is silent
    afterwards, a shared directory replaces it on every boot, and a boot that wrote nothing
    says nothing — it has taken nothing from anybody.

    ⛔ AND IT IS ASKED OF THE FILE, not of whether `_write_marker` was called. That function
    cannot fail a boot and does not raise, so "we called it" is not "it landed" — an
    unwritable `CONFIG_PATH` would otherwise produce the same false accusation from the other
    direction. It has its own warning for that; this one stays quiet.

    ⚠️ WHICH BUYS ITS ACCURACY WITH ONE BLIND SPOT, stated because a diagnostic that implies
    coverage it lacks is worse than none. On a mount where the marker LANDS but cannot be read
    back — the `file_mode=0200` CIFS shape `_can_be_read_back` exists for — two services really
    sharing one `CONFIG_PATH` replace each other's record and announce on every boot, and this
    line never appears, because the read-back cannot confirm what was written. The operator is
    not blind there: `_write_marker` says the marker cannot be read back and that this service
    will re-validate and re-announce on EVERY boot. What is missing is the second service's
    name. Measured, not reasoned about.

    Silent for the migration case, a marker recording no service at all, which is every
    service's first boot after this release and is not a mistake.
    """
    if was is None or was == service:
        return
    if _service_the_marker_records(marker) != service:
        return
    log.warning(
        "alerting: this boot replaced service %r with %r in %s. A RENAME does that once and "
        "this line will not appear again. If it appears on EVERY boot, two services share this "
        "CONFIG_PATH, which is not supported: each overwrites the other's record, so both "
        "re-validate and both send their confirmation alert every time they start. Give each "
        "service its own CONFIG_PATH directory.",
        was, service, marker)


def _marker_matches(marker: Path, config: Path | None, service: str,
                    caller: Mapping[str, str] | None = None) -> bool:
    """Whether this exact config file has already been validated BY THIS SERVICE (#18).

    ⭐⭐ THE DIGEST, NOT THE TIMESTAMP (#15). The marker used to be empty and the question used to
    be "is the marker NEWER than the config". `rsync -a`, `cp -p`, `tar -x` and a volume restore
    all PRESERVE mtime, so a config restored at an older timestamp left the marker still newer: a
    broken configuration booted clean, announced nothing, and the service came up alerting nobody.
    Measured exactly that way. A timestamp cannot answer "did the contents change"; a digest can,
    and it answers it whatever the clock says.

    Three things fall out of the change, all of them wanted:

      * the ORDER of the two writes stops mattering, so the whole coarse-filesystem problem goes
        away — a one-second-granularity ext4 made the old marker unable to outrank the config at
        all, and every boot re-alerted forever. That fix (`_outrank`) is deleted, not kept.
      * the one-second window it left — a config edited in the second AFTER a boot was dated no
        later than the marker and got skipped — closes too. Any edit changes the digest.
      * a marker written by 1.2.0 is EMPTY, so it matches nothing and the first boot after the
        upgrade validates once, ANNOUNCES ONCE, and rewrites it. That is the correct migration and
        it needs no operator step — but it is not silent, and an operator upgrading a fleet should
        expect one confirmation per service rather than none.

    ⚠️ AND A MARKER WRITTEN BY 1.3.0-1.4.1 RECORDS NO SERVICE, so it matches nothing either and
    the same one-off migration happens again on the first boot after THIS upgrade. Stated here
    rather than left to be discovered: an operator who reads a confirmation alert per service
    after a bump is seeing the marker format change, not a configuration that broke.

    Anything unreadable, absent, empty or malformed answers False: the safe reading of "I cannot
    establish that this file was validated" is to validate it.
    """
    try:
        recorded = marker.read_text(encoding="utf-8", errors="replace").strip()
    except (OSError, ValueError):
        # `ValueError` for a NUL in `CONFIG_PATH`, for the reason `_config_digest` gives.
        return False
    if not recorded.startswith("sha256:"):
        return False
    # ⭐ ASKED BEFORE THE FILE IS HASHED, because it is the cheaper question and it is the one
    # that is false on every marker an older release wrote. A rename answers here.
    if _recorded_service(recorded) != service:
        return False
    current = _config_digest(config, caller)
    # ⚠️ `and` on a non-empty current, because `_config_digest` answers `""` for an unreadable
    # config — and `"" == ""` would make an unreadable config match an unreadable marker. It
    # cannot happen through the branch above, which already required the `sha256:` prefix, and it
    # is written out anyway: this is the comparison that decides whether validation runs at all.
    # ⭐ THE FIRST LINE, not the whole text: the marker carries a `service:` line below the
    # digest now, and comparing the whole body to a bare `sha256:<hex>` would never match.
    return bool(current) and recorded.splitlines()[0].strip() == current


def validate_boot(settings: AlertSettings, deploy_env: str,
                  marker_dir: str | os.PathLike[str], *,
                  shared_root: str | os.PathLike[str] | None = None,
                  alerter: Alerter | None = None) -> bool:
    """Verify the alerting configuration at startup. Refuse to boot if it is not usable.

    Returns `True` if this boot validated (and therefore alerted and wrote the marker), `False` if
    it skipped because the marker records the digest of this exact config file. Raises
    `AlertEnvError` on any failure — the caller's `main()` is expected to let that stop the
    process.

    `marker_dir` is the directory the marker is written to, and it must be the app's OWN
    read-write directory — the `CONFIG_PATH` variable. ⚠️ That is a REQUIREMENT ON THE CALLER, not
    something this function can enforce: point it at the shared root and it will try to write
    there, and the shared root is mounted read-only precisely so that fails.

    `shared_root`, when given, is checked to be a directory — that is the "is the mount actually
    there" question, and it is worth asking separately because a missing MOUNT and a missing FILE
    send an operator to different places.

    ⚠️ THIS CHECK IS NOT WHERE MOST CALLERS MEET THAT DISTINCTION, and for a while it was where
    nobody met it. On the sequence the setup document prescribes, `load_alert_settings_from_env`
    reads the config BEFORE this function runs, so a missing mount surfaced from `read_config` as
    an undifferentiated "does not exist" and this refusal never fired — measured both ways by the
    first adopter. That loader now asks the mount question itself, of `SHARED_ROOT`, before the
    read. `read_config` does NOT: it is given a config path and nothing else, and the mount cannot
    be decided from that (see the note there). So the diagnosis arrives when the loader runs first,
    and this check is what answers it for a caller that builds settings some other way and reaches
    validation with a `shared_root` of its own.

    ⭐ A VALUES-ONLY SERVICE — settings from `load_alert_settings(None, ..., config_values=...)`,
    which keeps every alert value in its own database — validates with NO shared file: nothing is
    read from disk, `shared_root` is not needed, and the marker records the digest of the values
    alone (`_config_digest`). Its refusals name "the service's own settings", never a path. The
    settings must carry `config_values`; with neither a file nor values there is nothing to check
    and the call refuses.

    `alerter` is the `Alerter` the success notification goes through; `None` uses the process
    default installed by `alerting.configure()`. With NO alerter available the marker is NOT
    written, so the confirmation is not lost — see `_announce`.

    ⛔ A FAILURE NEVER NOTIFIES. Not once, not "best effort". Every path below that raises has
    logged first and sent nothing: the channel being validated is the one that would carry the
    report, so an attempt to alert about it either goes nowhere or, worse, appears to succeed.

    ⚠️ WHAT THE MARKER CANNOT SEE, stated because a check that implies coverage it lacks is worse
    than none. It records the digest of the CONFIG FILE, so any change to that file re-validates,
    whatever the file's timestamp says (#15). What it does not cover is a change OUTSIDE the file:
    the ntfy endpoint going away, the SMTP password being revoked at the provider, DNS moving. A
    boot check answers "is this configuration well-formed and sendable-looking", never "is the
    remote end still there" — a periodic self-test is what answers that one, and the standard
    requires one of every adopter; this library does not implement it.
    """
    env = normalise_env(deploy_env)
    config = Path(settings.config_file) if settings.config_file else None
    # The caller's own values (`AlertSettings.config_values`) are part of what is validated: they
    # complete or replace the file's, and a change to them must re-validate like a file edit.
    caller = dict(getattr(settings, "config_values", None) or {})
    if config is None and not caller:
        raise _refuse(
            "these settings carry neither a config_file nor config_values, so there is nothing to "
            "validate. Build them with load_alert_settings() or load_alert_settings_from_env(), or "
            "pass the values the service keeps in its database as config_values=.")

    # ⭐ A VALUES-ONLY SERVICE (`config_file` None, `config_values` set) is validated from those
    # values alone: no file is read, no shared layout is checked, and the marker digest is the
    # values' digest. The file path below is unchanged for every service that has a file.
    marker = Path(marker_dir) / marker_name(env)
    if _marker_matches(marker, config, settings.service, caller):
        log.info("alerting: %s configuration validated on an earlier boot (%s records the current "
                 "digest of %s); skipping. Any edit to the config file forces a re-check; delete "
                 "the marker to force one without editing it.",
                 env, marker, config)
        # ⭐⭐ THE SKIP PATH IS WHERE AN UPGRADE ARRIVES, WHICH IS WHY THE NARROWING HAPPENS HERE
        # TOO. Every service already running the previous release has a matching marker sitting in
        # its config directory at 0644 — so the marker MATCHES, this returns, and `_write_marker`
        # is never reached. Fixing only the write path would have left every deployed marker
        # exposed until somebody happened to edit the shared config, which is the "fixed the
        # instance, not the class" shape: the release notes would have been true about new
        # installations and false about every existing one.
        _reharden(marker)
        return False

    # ⭐ TAKEN BEFORE ANYTHING IS WRITTEN and reported after, so the line below can say what
    # this boot REPLACED rather than what it merely found. See `_report_a_replaced_service`.
    was = _service_the_marker_records(marker)
    _check_layout(config, shared_root)
    # ⭐ THE FILE'S TEXT IS EMPTY FOR A VALUES-ONLY SERVICE: `values` is then the caller's alone.
    # ⭐⭐ THE DIGEST IS TAKEN HERE AND CARRIED TO THE MARKER — before anything whose RESULT is
    # used to validate has read the file. Not before every read: `_marker_matches` above may hash
    # it, to answer whether to skip at all, and `_check_layout` stats directories. What must not
    # get in front of this line is `read_config` and everything after it.
    #
    # Taking it at WRITE time instead was a defect with #15's own outcome. `_announce` is an SMTP
    # round-trip plus an HTTP POST, so the gap between validating and marking is SECONDS of wall
    # clock — and the file it spans is the FLEET-SHARED one, which a config push rewrites while
    # services restart. Recording the bytes on disk at the end of that window records a file
    # nobody checked as validated, and then no later boot re-checks it: a broken configuration
    # boots clean and the service alerts nobody. Measured exactly that way.
    #
    # The remaining window is between this line and `read_config` below, two adjacent reads, and
    # it fails in the SAFE direction: a file that changes in between is validated as its new
    # contents and marked as its old ones, so the next boot re-validates. Stated rather than
    # called atomic, because it is not.
    digest = _config_digest(config, caller)
    # read_config raises AlertEnvError, naming why
    values = {**(read_config(config) if config is not None else {}), **caller}
    _check_required(values, env, config)
    _check_usable(settings, config)

    # ⭐ ALERT FIRST, MARKER SECOND, in that order. A crash between the two re-validates and
    # re-alerts on the next boot; the reverse order would mark a boot validated whose alert never
    # left, which is silence — the one failure this whole standard exists to prevent.
    if not _announce(settings, env, values, config, alerter):
        # ⛔ AND NO ALERTER IS THAT SAME FAILURE, so the marker is withheld. Writing it anyway
        # recorded the boot as validated with the confirmation never sent — and then no LATER boot
        # would send one either, because the marker suppresses them, so the proof was lost until
        # somebody edited the file. The next boot after `configure()` validates and announces.
        return True
    _write_marker(marker, _marker_body(digest, settings.service),
                  consequence=_WROTE_NOTHING_AFTER_VALIDATING)
    _report_a_replaced_service(marker, was, settings.service)
    return True


def validate_boot_from_env(settings: AlertSettings, *,
                           alerter: Alerter | None = None) -> bool:
    """`validate_boot` reading `DEPLOY_ENV`, `CONFIG_PATH` and `SHARED_ROOT` from the environment.

    The same reason `load_alert_settings_from_env` exists: if the app reads those three variables
    itself in order to call `validate_boot`, the divergence this package removes reopens at the
    validation call site — one app spelling the marker directory variable differently is a marker
    written somewhere nothing looks for it, and validation that runs on every boot instead of once.
    """
    deploy_env = _require_env(DEPLOY_ENV_VAR)
    marker_dir = _require_env(CONFIG_PATH_VAR)
    shared_root = _require_env(SHARED_ROOT_VAR)
    return validate_boot(settings, deploy_env, marker_dir,
                         shared_root=shared_root, alerter=alerter)


def _refuse(message: str) -> AlertEnvError:
    """Log the refusal, then hand back the exception for the caller to `raise`.

    ⭐ THE LOG IS PART OF THE CONTRACT, NOT DECORATION. The standard says a failure "logs loudly
    and refuses to boot", and the README, the CHANGELOG and this module's own docstrings all say
    "logs and raises". Before this existed the raising half was true and the logging half was not:
    `read_config`, `_check_layout` and `_check_required` all raised having emitted NOTHING. An
    adopter that catches `AlertEnvError` to print its own one-liner then had no record of which
    check failed anywhere.

    Returned rather than raised so every call site still reads `raise _refuse(...)` — the control
    flow stays visible at the point it happens, and a function that raises from inside a helper is
    exactly the shape that makes a traceback point at the wrong line.
    """
    log.error("alerting: refusing to boot — %s", message)
    return AlertEnvError(message)


def _checked_is_dir(path: Path, description: str) -> bool:
    """`path.is_dir()`, but it cannot raise anything except `AlertEnvError` out of this module.

    ⭐⭐ `Path.is_dir()` IS NOT THE TOTAL PREDICATE IT LOOKS LIKE. On the interpreters this package
    supports it swallows `ENOENT`, `ENOTDIR`, `EBADF` and `ELOOP` (plus three Windows error codes,
    and `ValueError` in its own body); `EACCES`, `EPERM` and `ESTALE` are re-raised. So a
    shared root under a directory this process may not traverse — `/mnt` at 0700, a stale NFS
    handle, an unreachable SMB share — turns a mount CHECK into a bare `OSError` escaping a
    function whose contract is that `AlertEnvError` is the only exception it raises on purpose,
    with no refusal logged anywhere. Measured: the same condition used to arrive as a logged,
    catchable `AlertEnvError` naming the file, and became an unlogged traceback.

    "Could not check" is reported as its own refusal rather than folded into "is not a directory",
    because they send an operator to different places — one is a missing volume, the other is a
    permission on the path leading to it.
    """
    try:
        return path.is_dir()
    except (OSError, ValueError) as exc:
        # ⚠️ `ValueError` TOO, and not because it is reachable today. An embedded NUL in the path
        # raises it, and `pathlib` currently absorbs that in `is_dir`'s own body — so on 3.10 and
        # 3.12 this arm is belt over braces. It is here because the defect being closed is "a
        # predicate that looks total is not", and catching only the errors that happen to escape
        # THIS interpreter would leave the same class open the next time the standard library
        # changes its mind about which ones those are.
        raise _refuse(
            f"{description} {path} could not be checked ({type(exc).__name__}: {exc}). That is not "
            f"the same as it being absent: something on the way to it either refused this process "
            f"or could not answer. The exception above says which — a permission on a directory "
            f"leading to it, a mount that is no longer alive, or the path itself being unusable."
        ) from exc


def _check_layout(config: Path | None, shared_root: str | os.PathLike[str] | None) -> None:
    """The mount and the structure, asked as separate questions from "is the file readable"."""
    if shared_root is not None:
        root = Path(shared_root)
        if not _checked_is_dir(root, "the shared root"):
            raise _refuse(
                f"the shared root {root} is not a directory. In a container this is a MOUNT: it "
                f"reads like this when the volume was never added to the template, was added with "
                f"a host path that does not exist, or the value names something that is not a "
                f"directory at all.")
    if config is None:
        return      # a values-only service has no file, so it has no structure to check
    parent = config.parent
    if not _checked_is_dir(parent, "the shared config directory"):
        raise _refuse(
            f"{parent} does not exist, so the shared root is mounted but its structure is not "
            f"there. The shared root must contain {CONFIG_RELPATH!r} — see the setup document.")


# ⭐ THE ONE PLACEHOLDER MARKER, AND IT IS DELIBERATELY NOT `example.com`.
# `alerting.env.template` asserts that a file left as-is will refuse to boot, and before this the
# claim was FALSE: every placeholder is non-blank, so the untouched template validated, announced
# that the configuration "checks out", and wrote the marker — so no later boot re-validated
# either. The key it mattered most for is `SMTP_PASSWORD`, the one most likely to survive an edit
# pass.
#
# ⛔ REFUSING `example.com` INSTEAD WOULD BE THE OBVIOUS FIX AND IT IS THE WRONG ONE. The reserved
# documentation domains are this repository's APPROVED synthetic vocabulary — its leak guard's own
# must-pass corpus is built from them and every fixture in the suite uses them — so a check that
# refused them would refuse the very values the internal-info rules require. One unmistakable
# marker, spelled in the template, is the version that cannot collide.
_PLACEHOLDER = "CHANGE-ME"


def _is_placeholder(value: str) -> bool:
    """Whether this value is still the template's marker rather than a setting.

    ⚠️ THE BOUNDARY IS A HYPHEN, NOT A BARE PREFIX. The template spells several of its markers
    `CHANGE-ME-to-your-...`, so an exact match is not enough — but a bare `startswith` FALSE-
    REFUSED a real value that merely begins the same way (`CHANGE-MEMORABLE` as a password was
    measured refused). A boot check that refuses a CORRECT configuration is worse than one that is
    slightly permissive: it gets switched off, and net safety goes down.
    """
    text = value.strip().upper()
    return text == _PLACEHOLDER or text.startswith(_PLACEHOLDER + "-")


def _where(config: Path | None) -> str:
    """Where the values came from, for a message: the file, or the caller's values for a
    values-only service. Names the source only, never a value."""
    return "the service's own settings (config_values)" if config is None else str(config)


def _check_required(values: dict[str, str], env: str, config: Path | None) -> None:
    """Every key this environment requires carries a real value — not blank, not a placeholder."""
    required = required_keys(env)
    missing = [k for k in required if not values.get(k, "").strip()]
    if missing:
        # ⭐ NAMES ONLY, NEVER VALUES. One of these keys is the SMTP password, and this message is
        # the line an operator pastes into a bug report.
        raise _refuse(
            f"{_where(config)} is missing or blank for: {', '.join(missing)}. Those are the keys "
            f"{env!r} requires; {', '.join(OPTIONAL_KEYS)} are optional. Refusing to boot rather "
            f"than starting a service whose alerts go nowhere.")
    unfilled = [k for k in required if _is_placeholder(values.get(k, ""))]
    if unfilled:
        raise _refuse(
            f"{_where(config)} still carries the {_PLACEHOLDER} placeholder for: "
            f"{', '.join(unfilled)}. That is the template as it ships, not a configuration — fill "
            f"those in.")


def _check_usable(settings: AlertSettings, config: Path | None) -> None:
    """Every configured channel is one `alerting` can actually send on.

    ⭐⭐ ASKED OF `alerting`'s OWN READINESS FUNCTIONS, never re-implemented here. A second answer
    to "is this channel usable" is a second thing to keep in step, and the whole point of this
    module is to stop two places disagreeing about one convention.

    Why it is worth asking at all: `_check_required` establishes that a key carries a VALUE, and a
    value is not a working channel. `NTFY_URL_PROD=my-topic` — a bare topic instead of the full
    URL, and the single likeliest operator typo — is non-blank, so validation used to pass, the
    confirmation alert went out saying the configuration "checks out", and the ntfy channel was
    dead the whole time. `validate_boot`'s own refusal text promises "rather than starting a
    service whose alerts go nowhere"; this is what makes that sentence true.
    """
    cfg = AlertConfig.load(settings)
    dead = []
    if settings.ntfy_url and not cfg._primary_ready():
        dead.append(
            "the ntfy URL is set but unusable — it must be the FULL topic URL "
            "(https://<host>/<topic>), not a bare topic, it may not carry userinfo, and its "
            "token, if it has one, is printable ASCII with no space")
    if cfg.ntfy_fallback_url and not cfg._address_ready(cfg.ntfy_fallback_url, "fallback "):
        dead.append(
            "the ntfy fallback URL is set but unusable — the process log line above says why")
    if not cfg.email_ready():
        dead.append(
            "the email settings are present but unusable — the process log line above names "
            "which one, and SMTP_USER defaults to EMAIL_FROM only when that is a bare mailbox")
    if settings.ntfy_url and settings.title_prefix:
        # ⭐ ASKED ONLY WHEN ntfy IS CONFIGURED, and that scoping is the point. `http.client`
        # encodes a header value as LATIN-1, so a prefix carrying (say) a currency sign fails every
        # ntfy send with a `UnicodeEncodeError` while email is perfectly fine — which is why this
        # cannot be a refusal in `AlertSettings.__post_init__`, where it would reject a legitimate
        # non-ASCII prefix for an email-only deployment. The constructor refuses CONTROL characters,
        # which break both channels; this refuses what breaks only the one that is configured.
        try:
            settings.title_prefix.encode("latin-1")
        except UnicodeEncodeError:
            dead.append(
                "the alert title prefix contains a character ntfy's Title header cannot carry "
                "(it is encoded latin-1), so every ntfy send would fail — the prefix is built "
                "from the service name, so rename the service or give it its own topic")
    # ⭐ `smtp_port_fault` EXISTS FOR EXACTLY THIS CALL — pure, logs nothing, sends nothing,
    # and documented as the way to ask "is this port acceptable" at BOOT rather than by provoking
    # a send-time ERROR that logs on every notification and pages on none.
    fault = smtp_port_fault((cfg.email or {}).get("SMTP_PORT", ""))
    if fault:
        dead.append(f"SMTP_PORT is unusable: {fault}")
    if dead:
        # ⚠️ THE CLOSING SENTENCE IS BRANCH-DEPENDENT, because the blanket one was FALSE for the
        # port. `smtp_port()` falls back to the documented default and `email_ready()` deliberately
        # does not consult the port, so a port fault alone would still have delivered on both
        # channels: "your alerts go nowhere" would have been a claim-inflated reason for a refusal
        # that is really about being explicit at boot. The refusal stays; the reason gets honest.
        goes_nowhere = len(dead) > 1 or not dead[0].startswith("SMTP_PORT")
        why = ("Refusing to boot rather than starting a service whose alerts go nowhere."
               if goes_nowhere else
               "Refusing to boot: the port would fall back to the default and mail would very "
               "likely still be delivered, but a setting this file states and states wrongly is "
               "fixed at boot, not discovered later.")
        raise _refuse(
            f"{config} parses and carries every required key, but: " + "; ".join(dead) + ". "
            + why)


def _announce(settings: AlertSettings, env: str, values: dict[str, str], config: Path | None,
              alerter: Alerter | None) -> bool:
    """Send the one-time validation alert. Returns whether there was anything to send it through.

    Best effort by construction once an `Alerter` exists — `notify` never raises.
    """
    target = alerter or current_alerter()
    if target is None:
        # ⛔ NOT A CONFIG FAILURE, BUT NOT A SUCCESS EITHER, AND THE CALLER MUST KNOW. The
        # configuration IS valid. What is missing is the channel to say so through, and if the
        # marker were written anyway this boot would be recorded as validated with the
        # confirmation never sent — after which no later boot would send one either, because the
        # marker suppresses them. That is the "marked validated, alert never left" state the
        # ordering comment in `validate_boot` exists to prevent, arrived at from the other side.
        log.warning("alerting: configuration validated, but no Alerter is installed, so the "
                    "one-time validation alert was NOT sent and the marker was NOT written — the "
                    "next boot will validate again. Call alerting.configure(settings) before "
                    "validate_boot(), or pass alerter=.")
        return False
    dedicated = bool(values.get(ntfy_key(settings.service), "").strip())
    source = "the service's own settings" if config is None else config.name
    # ⛔ NO VALUES IN THE BODY. This message goes to email and to a push topic; the file it is
    # describing holds an SMTP password. It says which KEYS were used, never what they hold.
    target.notify(
        OK,
        "Alerting configuration validated",
        f"{settings.service} started in {env} and its alerting configuration checks out: "
        f"{source} carries every key {env} requires, and this service "
        f"is on {'its own ntfy topic' if dedicated else f'the shared {env} topic'}. "
        f"This message is the proof that the channel works; it is sent once per configuration "
        f"change, not on every boot.",
    )
    return True


def _discard(path: Path) -> None:
    """Remove a scratch path if it is there. Never raises, never reports — it is housekeeping.

    Already gone is the common case and is not worth a line. Anything else — a directory of that
    name, a permission fault — surfaces one statement later as the `O_EXCL` failure, which IS
    reported, so a warning here would only ever be the same news said twice.
    """
    with contextlib.suppress(OSError, ValueError):
        path.unlink()


def _exposed_bits(path: Path) -> int:
    """The group/other permission bits this path actually carries; `0` when it carries none.

    ⚠️ ANSWERS `0` OFF POSIX ON PURPOSE, rather than reporting what `os.stat` invents. Windows
    synthesises `st_mode` from the read-only attribute alone — every ordinary file reads as 0o666 —
    so a check that trusted it would warn about an exposure on every write while the actual access
    control (the ACL) went unexamined. A guard that fires on a correct system is one an operator
    switches off, and this one is here to be believed on the platform the fleet deploys to.
    """
    if os.name != "posix":
        return 0
    try:
        return stat.S_IMODE(path.stat().st_mode) & 0o077
    except (OSError, ValueError):
        # The mode of a file we have just written and cannot now stat is not a question worth
        # failing a boot over, and the caller has already logged anything that went wrong.
        return 0


def _can_be_read_back(path: Path) -> bool:
    """Whether THIS PROCESS can read the marker it has just written.

    ⭐⭐ THE OTHER HALF OF THE MODE, AND THE ONE WITH THE WORSE FAILURE. Checking only that nobody
    else can read the marker verifies the property this release wanted and not the property it
    needs. A `umask` of `0477`, or a CIFS mount with `file_mode=0200`, produces a marker nothing
    can match — so the service validates and ANNOUNCES on every single boot, forever, with nothing
    logged. That is the "obvious wrong fix" outcome arrived at from the opposite side, and
    silently, which is worse than the exposure it was guarding.

    ⚠️ IT PERFORMS THE READ. It does not consult `S_IRUSR`, and it does not ask `os.access`; both
    were tried and both are PROXIES that disagree with the real thing in exactly the cases this
    check exists for.

    * `S_IRUSR` is a fact about the FILE, when the question is about the file AND this process. It
      is wrong in both directions: a container running as root reads a 0200 marker perfectly well,
      so the bit says "unreadable" while the skip works and every clause of the warning is false;
      and on a `uid=`-mismatched mount a 0600 marker owned by somebody else has the owner bit SET
      while this process is "other" and the read is denied — the silent runaway, missed entirely.
    * `os.access` uses the REAL uid and gid, not the effective ones, so a process that dropped
      privilege with `seteuid` alone gets `True` where the open will fail — the runaway again,
      unreported. CPython's own documentation warns that `access` and `open` can disagree
      "particularly on network filesystems", which is the CIFS/NFS class this check was written
      for in the first place.

    A 72-byte read is cheaper than either argument, runs once per boot, and is not a proxy at all:
    it is the same operation `_marker_matches` will perform on the next boot, so it cannot answer
    differently. No platform gate is needed — reading a file means the same thing everywhere.
    """
    try:
        path.read_bytes()
    except (OSError, ValueError):
        return False
    return True


def _reharden(marker: Path) -> None:
    """Re-write an already-correct marker that is readable beyond its owner, keeping its contents.

    A marker that MATCHES is a marker `_write_marker` never reaches, so the write that would
    narrow it never runs and an exposed one stays exposed. Rewriting it here costs one file
    write, changes nothing about what the marker says, and does not re-validate or re-announce.

    ⚠️ THIS WAS WRITTEN AS "THE UPGRADE PATH AND NOTHING ELSE" AND THAT IS NO LONGER TRUE, which
    is worth a sentence rather than a silent edit. It was reached by a marker an earlier release
    wrote at 0644: the digest was right, so it matched, so it skipped. Since #18 a marker written
    before 1.5.0 records no service and matches nothing, so it never gets here — it re-validates,
    and `_write_marker` creates a fresh 0600 file, which closes the same exposure by the other
    door. What is left for this function is a marker THIS release wrote whose mode was widened
    afterwards: a volume restore, an archive unpacked with a permissive umask, a hand-edit. That
    is rarer than the upgrade it was written for and it is not hypothetical, so the repair stays.

    Does nothing at all when the marker is already restricted, which is every boot after the
    first, and on every platform where these bits are not the access-control mechanism.

    ⚠️ ON A FILESYSTEM THAT IGNORES THE MODE this runs on every boot and `_write_marker` warns
    every time. That is the correct outcome rather than a loop worth suppressing: the exposure is
    real and unresolved, and the alternative — remembering the failure — would need state on the
    same volume that cannot hold a permission bit.
    """
    if not _exposed_bits(marker):
        return
    try:
        # ⚠️ `errors="replace"`, MATCHING `_marker_matches`. A strict decode raises
        # `UnicodeDecodeError`, which is a `ValueError` and NOT an `OSError` — so it would travel
        # straight out of `validate_boot`, a function documented to raise `AlertEnvError` and
        # nothing else, and turn a cosmetic permission repair into a boot crash. The two readers of
        # this file must also decode it the same way or they can disagree about its contents.
        recorded = marker.read_text(encoding="utf-8", errors="replace").strip()
    except (OSError, ValueError):
        # It was readable a moment ago, in `_marker_matches`. If it is not now, the next boot
        # re-validates, which is the safe direction and needs no announcement here.
        return
    log.info("alerting: narrowing the validation marker %s, which an earlier release created "
             "readable by anything with this volume mounted. Its contents do not change and this "
             "boot is not re-validated.", marker)
    _write_marker(marker, recorded, consequence=_COULD_NOT_NARROW_AN_EXISTING_MARKER)


# ⭐⭐ THE CONSEQUENCE OF A FAILED MARKER WRITE DEPENDS ENTIRELY ON WHY IT WAS BEING WRITTEN, AND
# ONE SENTENCE FOR BOTH WAS FALSE FOR ONE OF THEM. `_write_marker` was written for the validation
# path and its message says "the configuration is valid and was announced, but every boot will
# re-validate and re-announce". Reused verbatim by the upgrade repair, every clause of that is
# wrong: nothing was announced on that boot, and no later boot re-validates — the marker still
# matches, so the skip keeps firing — while the thing that IS true, that the marker could not be
# narrowed and is still readable, went unsaid. So the caller supplies the consequence, because the
# caller is the only one that knows it.
_WROTE_NOTHING_AFTER_VALIDATING = (
    "The configuration is valid and was announced, but every boot will re-validate and re-announce "
    "until this directory is writable.")
_COULD_NOT_NARROW_AN_EXISTING_MARKER = (
    "Nothing else changed: the marker still records the right digest, and this boot correctly "
    "skipped validation. What did not happen is the narrowing — it is still readable by anything "
    "with this volume mounted, and it records a digest of the file holding the SMTP password.")


def _write_marker(marker: Path, body: str, *, consequence: str) -> None:
    """Record a marker body in the app's own read-write directory, restricted to this process.

    ⭐ LINE ONE IS `sha256:<hex>` AND NOTHING ELSE; `_marker_body` builds what goes below it.
    The marker used to be empty and its whole meaning lived in its modification time; it now
    carries the answer itself, so nothing about the ORDER of these two writes matters any
    more. That deleted a real defect rather than a nicety:
    on a one-second-granularity filesystem — an ext4 with 128-byte inodes, which several CI
    runners' scratch disks are — the config and the marker landed on the same second, the marker
    could never be strictly newer, and every boot re-validated and re-alerted forever. Measured
    green on NTFS and red on both Linux jobs at the same commit. A digest has no such failure mode.

    ⛔ THE DIGEST IS A PARAMETER, NOT RE-READ HERE, AND THAT IS THE WHOLE POINT. An earlier version
    hashed the file at this moment — after the checks and after an SMTP round-trip — so a config
    rewritten during that window was recorded as validated although nothing had looked at it, and
    no later boot re-checked. That reproduced #15's outcome through a narrower door. What is
    recorded must be what was CHECKED; `validate_boot` takes it before anything reads the file.

    ⚠️ AND THE CALLER NOW OWNS THE FORMAT, which the old signature guaranteed by computing it. A
    body not opening with the `sha256:` prefix would be written happily and then match nothing —
    a marker that re-validates and re-announces on EVERY boot, silently, which is precisely the
    failure the deleted `_outrank` existed to prevent. So it is checked here rather than trusted.

    ⚠️ A FAILURE HERE IS NOT A BOOT FAILURE. Refusing to start over a marker would turn a
    missing read-write volume into an outage of the service itself, which is a far worse trade
    than the noise a missing marker costs. ⛔ WHAT that noise IS depends on WHO CALLED, which is
    why the failure message takes `consequence` from the caller rather than asserting one: after
    validation an unwritable `CONFIG_PATH` costs one redundant validation and one duplicate alert
    per boot, while for the upgrade repair it costs nothing at all — the marker still matches, the
    skip keeps working, and the only thing lost is the narrowing. Stating the first for both was a
    message that was false in every clause for one of them.

    ⭐⭐ THE MARKER IS CREATED 0600, AND THE MODE DOES NOT COME FROM A `chmod`. Its content is a
    digest of the shared config, and that file holds `SMTP_PASSWORD` — so a world-readable marker
    inside a shared volume is an OFFLINE VERIFICATION ORACLE: a party who can guess the rest of the
    file can confirm a candidate password against the digest with no rate limit, no SMTP
    connection and no log line anywhere. v1.3.0 introduced that when it gave the marker contents;
    the empty marker it replaced had nothing to leak.

    The write is temp-then-`os.replace`, and the temp is created by `os.open` with mode 0600, for
    two reasons that a `chmod` afterwards does not cover:

    * a `chmod` on a marker some EARLIER version wrote is exactly the call that fails silently on a
      uid-mismatched bind mount. `os.replace` needs only the DIRECTORY to be writable, and this
      directory is `CONFIG_PATH` — the app's own read-write directory, which it must already be
      able to write or there would be no marker at all. So the narrowing cannot half-happen.
    * it is atomic, so a concurrent reader never sees a half-written digest and treats a truncated
      one as a mismatch.

    A umask cannot widen this: `os.open` masks the mode it is given, so the result is always a
    subset of 0600.

    ⛔ AN HMAC INSTEAD OF A DIGEST DOES NOT SOLVE THIS, and the reason is written down so it is not
    re-opened as an improvement. A keyed MAC only helps if the reader cannot obtain the key, and
    every candidate key lives in the same volume as the marker — a key file beside it, a salt
    inside it, or the config's own bytes. A salt defeats precomputation, not guessing. The only
    property that removes the oracle is the marker's own unreadability, which is what this does.

    ⚠️ AND WHERE THE MODE CANNOT BE APPLIED THE MARKER IS STILL KEPT, deliberately. Deleting it
    would fail open into re-validating and re-announcing on EVERY boot, which is the loud wrong
    answer to a quiet problem. It warns instead — and on a filesystem that does not model these
    bits at all (vfat, most CIFS mounts) the marker is not the weak link anyway: `alerting.env`
    itself is equally readable there, and it holds the password in the clear rather than a digest
    of it.
    """
    if not body.startswith("sha256:"):
        # Empty means the CONFIG could not be read when the digest was taken, one statement before
        # `read_config` read it successfully — a flap on the shared mount. Anything else means a
        # caller passed a shape this file does not write. Both end the same way: no marker, one
        # more validation on the next boot, and a line saying so rather than silence.
        log.warning("alerting: the digest taken for this boot is unusable (%r), so no validation "
                    "marker was written to %s. Whatever the marker held before is unchanged, so "
                    "the next boot decides for itself whether to validate. An empty digest means "
                    "the shared config could not be read at the moment it was hashed; anything "
                    "else is a caller passing a shape this file does not write.", body, marker)
        return
    tmp = marker.with_name(marker.name + ".tmp")
    try:
        marker.parent.mkdir(parents=True, exist_ok=True)
        # ⚠️ REMOVED FIRST, THEN `O_EXCL`. `O_TRUNC` onto a temp left behind by a killed process
        # would reuse THAT file's mode — so a stale 0644 temp would be renamed into place as the
        # marker, 0600 asked for and not applied, which is the whole defect one layer down.
        _discard(tmp)
        fd = os.open(tmp, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(body + "\n")
        os.replace(tmp, marker)
    except (OSError, ValueError) as exc:
        # `ValueError` too: a NUL in `CONFIG_PATH` raises it from `mkdir` and `os.open`, and it
        # used to escape `validate_boot` bare — the same class `_config_digest` closes.
        _discard(tmp)
        log.warning("alerting: could not write the validation marker %s (%s). %s It is the "
                    "%s variable.", marker, type(exc).__name__, consequence, CONFIG_PATH_VAR)
        return
    exposed = _exposed_bits(marker)
    if exposed:
        log.warning("alerting: the validation marker %s ended up with group/other permission bits "
                    "%s instead of none. It records a digest of the shared alerting config, so "
                    "anything that can read it can test guesses at that file's contents offline. "
                    "A filesystem that ignores these bits (vfat, most CIFS mounts) reads like "
                    "this, and on such a mount the config file itself is just as readable.",
                    marker, oct(exposed))
    if not _can_be_read_back(marker):
        # ⭐⭐ THE FAILURE THAT IS OTHERWISE SILENT. Nothing here can repair it — the mode asked for
        # was 0600 and the filesystem narrowed it further — so the only thing to do is say so, and
        # saying so is the entire difference between a diagnosable fleet and a service that
        # re-announces every boot while every check reports success.
        log.warning("alerting: the validation marker %s cannot be read back by this process. "
                    "Nothing can match it, so this service will re-validate and send its "
                    "confirmation alert on EVERY boot. A umask that removes the owner's read bit, "
                    "or a mount whose file_mode does, reads like this.", marker)
