"""A Dockerfile linter for the mistakes that don't fail the build.

They just make it slow, huge, or unsafe: the unpinned base image that
changes under you on a Tuesday, the ``COPY . .`` before the dependency
install that busts the layer cache on every commit, the apt lists that
ship in the final image, the container that quietly runs as root.

This is not a hadolint replacement and it does not shellcheck your RUN
lines. It is a short, opinionated list of traps, each explained in terms
of what it actually costs you. Standard library only.
"""

import argparse
import json
import os
import re
import shlex
import sys
from collections import namedtuple

__version__ = "0.1.0"

Finding = namedtuple("Finding", ["line", "severity", "rule", "message"])
Instruction = namedtuple(
    "Instruction", ["name", "args", "line", "stage", "ignore"]
)
# ignore: None = suppress nothing, "*" = suppress all, else a set of rule ids


# --------------------------------------------------------------------------
# Parsing
# --------------------------------------------------------------------------

IGNORE_RE = re.compile(r"#\s*dockerfile-traps:\s*ignore\b([^\n]*)", re.IGNORECASE)
DIRECTIVE_RE = re.compile(r"#\s*(syntax|escape|check)\s*=", re.IGNORECASE)


def _parse_ignore(text):
    """Return '*', a set of rule ids, or None for an ignore comment body."""
    ids = [t.strip(",") for t in text.split() if t.strip(",")]
    ids = [t for t in ids if re.fullmatch(r"[a-z0-9][a-z0-9-]*", t)]
    return set(ids) if ids else "*"


def parse(text):
    """Parse Dockerfile text into a list of Instructions.

    Handles line continuations, whole-line comments (including comment
    lines inside a continuation, which Docker strips), parser directives,
    case-insensitive instruction names, and multi-stage builds. Stage
    indexes start at 0; instructions before the first FROM (usually ARG)
    get stage -1.
    """
    lines = text.splitlines()
    instructions = []
    pending_ignore = None
    stage = -1
    i = 0
    while i < len(lines):
        raw = lines[i]
        stripped = raw.strip()
        if not stripped:
            i += 1
            continue
        if stripped.startswith("#"):
            if DIRECTIVE_RE.match(stripped):
                i += 1
                continue
            m = IGNORE_RE.search(stripped)
            if m:
                pending_ignore = _parse_ignore(m.group(1))
            i += 1
            continue

        start_line = i + 1
        logical = raw.rstrip()
        # Join continuations. A trailing backslash continues the line;
        # comment-only lines inside the continuation are dropped, matching
        # how Docker reads it.
        while logical.endswith("\\") and not logical.endswith("\\\\"):
            logical = logical[:-1].rstrip()
            i += 1
            while i < len(lines) and lines[i].strip().startswith("#"):
                i += 1
            if i >= len(lines):
                break
            logical = logical + " " + lines[i].strip()
            logical = logical.rstrip()
        i += 1

        # Same-line trailing suppression comment.
        ignore = pending_ignore
        pending_ignore = None
        m = IGNORE_RE.search(logical)
        if m:
            ignore = _parse_ignore(m.group(1))
            logical = logical[: m.start()].rstrip()

        parts = logical.strip().split(None, 1)
        if not parts:
            continue
        name = parts[0].upper()
        args = parts[1].strip() if len(parts) > 1 else ""
        if name == "FROM":
            stage += 1
        instructions.append(Instruction(name, args, start_line, stage, ignore))
    return instructions


def _tokens(args):
    """Split instruction args, honoring JSON-array form and quotes."""
    args = args.strip()
    if args.startswith("["):
        try:
            value = json.loads(args)
            if isinstance(value, list):
                return [str(v) for v in value]
        except ValueError:
            pass
    try:
        return shlex.split(args)
    except ValueError:
        return args.split()


def _from_parts(args):
    """Return (image, stage_name_or_None) for a FROM instruction."""
    tokens = [t for t in _tokens(args) if not t.startswith("--")]
    if not tokens:
        return "", None
    image = tokens[0]
    name = None
    for idx, tok in enumerate(tokens):
        if tok.upper() == "AS" and idx + 1 < len(tokens):
            name = tokens[idx + 1]
    return image, name


def _copy_parts(args):
    """Return (flags_dict, sources, dest) for COPY/ADD."""
    args = args.strip()
    flags = {}
    # Flags come before the JSON array or the first source.
    while args.startswith("--"):
        head, _, rest = args.partition(" ")
        if "=" in head:
            key, value = head[2:].split("=", 1)
            flags[key.lower()] = value
        else:
            flags[head[2:].lower()] = True
        args = rest.strip()
    tokens = _tokens(args)
    if len(tokens) < 2:
        return flags, tokens, ""
    return flags, tokens[:-1], tokens[-1]


def _run_text(args):
    """RUN body as a plain shell string (JSON form joined with spaces)."""
    if args.strip().startswith("["):
        return " ".join(_tokens(args))
    return args


def _env_pairs(args):
    """Parse ENV/ARG into a list of (name, value_or_None)."""
    tokens = _tokens(args)
    if not tokens:
        return []
    if "=" not in tokens[0]:
        # Legacy form: ENV NAME the rest of the line is the value.
        name = tokens[0]
        value = args.strip()[len(name):].strip() or None
        return [(name, value)]
    pairs = []
    for tok in tokens:
        if "=" in tok:
            name, value = tok.split("=", 1)
            pairs.append((name, value))
        else:
            pairs.append((tok, None))
    return pairs


# --------------------------------------------------------------------------
# Rules
# --------------------------------------------------------------------------

DEPS_INSTALL_RE = re.compile(
    r"\b(pip3?|python3?\s+-m\s+pip)\s+install\b"
    r"|\bnpm\s+(ci|install|i)\b"
    r"|\b(yarn|pnpm)\s+(install|add)\b|\byarn\s*($|&&|;)"
    r"|\bbundle\s+install\b"
    r"|\bgo\s+mod\s+download\b"
    r"|\bcargo\s+(build|fetch)\b"
    r"|\bapt(-get)?\s+install\b"
    r"|\b(composer|poetry|uv)\s+(install|sync)\b"
    r"|\b(mvn|gradle|gradlew)\b[^&;|]*\b(install|build|dependencies)\b"
)

SENSITIVE_PARTS = {"password", "passwd", "pwd", "secret", "token", "private"}
SENSITIVE_PAIRS = {("api", "key"), ("access", "key"), ("private", "key"),
                   ("client", "secret")}
PLACEHOLDER_VALUES = {
    "", "changeme", "change-me", "example", "placeholder", "redacted",
    "todo", "xxx", "xxxx", "***", "your-password", "your_password",
    "your-secret", "your_secret", "your-token", "your_token",
    "your-api-key", "your_api_key", "none", "null",
}
SECRET_FILE_RE = re.compile(
    r"(^|/)(\.env(\.(?!example$|sample$|template$|dist$)[^/]*)?"
    r"|[^/]*\.(pem|key|p12|pfx)"
    r"|id_(rsa|ed25519|ecdsa|dsa)(\.pub)?)$",
    re.IGNORECASE,
)
# A .pub file is the public half; only the private key is a secret.
SECRET_FILE_OK_RE = re.compile(r"\.pub$", re.IGNORECASE)

TAR_RE = re.compile(r"\.(tar|tar\.gz|tgz|tar\.xz|tar\.bz2|tar\.zst)$", re.I)
URL_RE = re.compile(r"^(https?|ftp)://|^git@", re.I)


def _name_is_sensitive(name):
    parts = [p.lower() for p in re.split(r"[_\-]+", name) if p]
    if any(p in SENSITIVE_PARTS for p in parts):
        return True
    return any(pair in SENSITIVE_PAIRS for pair in zip(parts, parts[1:]))


def _is_literal_secret(value):
    if value is None:
        return False
    v = value.strip().strip("\"'")
    if v.lower() in PLACEHOLDER_VALUES:
        return False
    # A reference to a build arg / env var is not a baked-in literal.
    if re.fullmatch(r"\$\{?[A-Za-z_][A-Za-z0-9_]*\}?", v):
        return False
    return True


def lint_text(text):
    """Lint Dockerfile text, return a list of Findings sorted by line."""
    instructions = parse(text)
    findings = []

    def add(inst, severity, rule, message):
        findings.append(Finding(inst.line, severity, rule, message))

    stages = {}          # stage index -> FROM instruction
    stage_names = {}     # lower-case stage name -> stage index
    stage_base = {}      # stage index -> base image string
    for inst in instructions:
        if inst.name == "FROM":
            image, name = _from_parts(inst.args)
            stages[inst.stage] = inst
            stage_base[inst.stage] = image
            if name:
                stage_names[name.lower()] = inst.stage
    final_stage = max(stages) if stages else -1

    # Env vars set per stage, for rules that a setting can defuse.
    stage_env = {}
    for inst in instructions:
        if inst.name == "ENV":
            for key, value in _env_pairs(inst.args):
                stage_env.setdefault(inst.stage, {})[key.upper()] = value

    seen_stage_names = set()
    for pos, inst in enumerate(instructions):
        name, args = inst.name, inst.args

        if name == "FROM":
            image, stage_name = _from_parts(args)
            low = image.lower()
            if (
                image
                and "$" not in image
                and low != "scratch"
                and low not in seen_stage_names
                and "@" not in image
            ):
                last = image.rsplit("/", 1)[-1]
                tag = last.rsplit(":", 1)[-1] if ":" in last else None
                if tag is None or tag.lower() == "latest":
                    shown = image if tag else image + " (no tag)"
                    add(inst, "warn", "unpinned-base",
                        "%s floats: the same Dockerfile can build a "
                        "different image next week, and rollbacks stop "
                        "meaning anything. Pin a version tag, or a digest "
                        "for full reproducibility." % shown)
            if stage_name:
                seen_stage_names.add(stage_name.lower())

        elif name == "MAINTAINER":
            add(inst, "warn", "maintainer-deprecated",
                "MAINTAINER is deprecated and does nothing useful. Use a "
                "LABEL instead, e.g. LABEL org.opencontainers.image.authors=...")

        elif name in ("ENV", "ARG"):
            for key, value in _env_pairs(args):
                if _name_is_sensitive(key) and _is_literal_secret(value):
                    add(inst, "error", "secret-in-image",
                        "%s is set to a literal value in the %s. It ends up "
                        "in the image config and layer history, readable by "
                        "anyone who can pull the image, forever. Pass it at "
                        "runtime, or use a BuildKit secret mount "
                        "(--mount=type=secret) if the build needs it."
                        % (key, name))

        elif name in ("COPY", "ADD"):
            flags, sources, _dest = _copy_parts(args)
            for src in sources:
                if SECRET_FILE_RE.search(src) and not SECRET_FILE_OK_RE.search(src):
                    add(inst, "error", "secret-in-image",
                        "%s is copied into the image. Deleting it in a later "
                        "layer does not help; it stays in this layer for "
                        "anyone who pulls the image. Keep it out with "
                        ".dockerignore and inject secrets at runtime." % src)
            if name == "ADD":
                for src in sources:
                    if not URL_RE.search(src) and not TAR_RE.search(src):
                        add(inst, "warn", "add-instead-of-copy",
                            "ADD %s for a plain local file. ADD also unpacks "
                            "tar archives and fetches URLs, so readers (and "
                            "future you) have to guess which behavior you "
                            "meant. Use COPY for local files." % src)
            # Cache-busting copy of the whole context before deps install.
            if "from" not in flags and any(
                s in (".", "./", "*", "./*") for s in sources
            ):
                later = instructions[pos + 1:]
                busts = any(
                    other.stage == inst.stage
                    and other.name == "RUN"
                    and DEPS_INSTALL_RE.search(_run_text(other.args))
                    for other in later
                )
                if busts:
                    add(inst, "warn", "copy-all-before-deps",
                        "Copying the whole build context before installing "
                        "dependencies means every source change, even a "
                        "README typo, invalidates the dependency layer and "
                        "reinstalls everything. Copy only the manifest "
                        "files first (requirements.txt, package.json, ...), "
                        "install, then copy the rest.")

        elif name == "RUN":
            body = _run_text(args)
            env = stage_env.get(inst.stage, {})

            if re.search(r"\b(curl|wget)\b[^|]*\|\s*(sudo\s+(-\S+\s+)*)?"
                         r"(sh|bash|zsh)\b", body):
                add(inst, "error", "curl-pipe-shell",
                    "Piping a downloaded script straight into a shell runs "
                    "whatever that server feels like serving today, with no "
                    "chance to look at it and no checksum. Download the "
                    "file, verify a pinned checksum or signature, then run it.")

            if re.search(r"(^|[;&|]\s*)sudo\b", body):
                add(inst, "warn", "sudo-in-run",
                    "sudo inside a build is a smell: builds already run as "
                    "root unless you changed USER, and sudo usually is not "
                    "even installed in slim images. Run the command "
                    "directly, or switch USER for that step.")

            if re.search(r"\bchmod\b[^&;|]*(\b0?777\b|\ba\+rwx\b)", body):
                add(inst, "warn", "chmod-777",
                    "chmod 777 makes the file writable by every user and "
                    "process in the container. If something needs write "
                    "access, chown it to the app user or use a narrower "
                    "mode like 755 or 775.")

            if re.search(r"(^|[;&|]\s*)cd\s+\S+\s*(&&|;)", body):
                add(inst, "warn", "cd-in-run",
                    "cd in a RUN only lasts for that one shell; the next "
                    "RUN starts back in the WORKDIR. Set WORKDIR once and "
                    "drop the cd, so paths stop depending on which layer "
                    "you are in.")

            # --- apt family ---
            apt_install = re.search(r"\bapt(-get)?\b([^&;|]*?)\binstall\b([^&;|]*)", body)
            apt_update = re.search(r"\bapt(-get)?\b[^&;|]*\bupdate\b", body)
            if apt_update and not apt_install:
                add(inst, "warn", "apt-update-separate",
                    "apt-get update in its own layer goes stale: Docker "
                    "caches it, and a later install layer can run against "
                    "weeks-old package lists and fail or install old "
                    "versions. Put update and install in the same RUN.")
            if apt_install:
                before, after = apt_install.group(2), apt_install.group(3)
                has_yes = bool(
                    re.search(r"(^|\s)(--yes|-[a-zA-Z]*y[a-zA-Z]*)(\s|$)",
                              before + " " + after)
                )
                noninteractive = (
                    "DEBIAN_FRONTEND=noninteractive" in body
                    or env.get("DEBIAN_FRONTEND") == "noninteractive"
                )
                if not has_yes and not noninteractive:
                    add(inst, "error", "apt-no-yes",
                        "apt-get install without -y waits for a confirmation "
                        "that will never come in a build, so it hangs or "
                        "fails. Add -y (and set "
                        "DEBIAN_FRONTEND=noninteractive).")
                if "--no-install-recommends" not in body:
                    add(inst, "warn", "apt-install-recommends",
                        "Without --no-install-recommends, apt pulls in "
                        "recommended packages you probably do not need, "
                        "which is how a slim image quietly gains a few "
                        "hundred MB. Add the flag and list what you "
                        "actually need.")
                if not re.search(r"rm\s+-[a-zA-Z]*r[a-zA-Z]*f[a-zA-Z]*\s+"
                                 r"[^&;|]*/var/lib/apt/lists", body):
                    add(inst, "warn", "apt-no-cleanup",
                        "The apt package lists stay in this layer and ship "
                        "in the image. End the same RUN with rm -rf "
                        "/var/lib/apt/lists/* (a later layer cannot shrink "
                        "this one).")

            # --- pip / npm ---
            if re.search(r"\b(pip3?|python3?\s+-m\s+pip)\s+install\b", body):
                if "--no-cache-dir" not in body and "PIP_NO_CACHE_DIR" not in env \
                        and "PIP_NO_CACHE_DIR" not in body:
                    add(inst, "warn", "pip-no-cache",
                        "pip keeps a download cache inside the image that "
                        "nothing at runtime will ever use. Add "
                        "--no-cache-dir (or set PIP_NO_CACHE_DIR=1).")
            npm = re.search(r"\bnpm\s+(install|i)\b([^&;|]*)", body)
            if npm and "-g" not in npm.group(2) and "--global" not in npm.group(2):
                add(inst, "warn", "npm-install",
                    "npm install can rewrite package-lock.json and resolve "
                    "newer versions than you tested. If the project has a "
                    "lockfile, use npm ci, which installs exactly what the "
                    "lockfile says and fails if it is out of sync.")

        elif name in ("CMD", "ENTRYPOINT"):
            if inst.stage != final_stage and inst.stage >= 0:
                # Inherited only if the final stage builds on this one.
                base = stage_base.get(final_stage, "").lower()
                this_name = None
                for sname, sidx in stage_names.items():
                    if sidx == inst.stage:
                        this_name = sname
                if base != this_name:
                    add(inst, "warn", "dead-cmd",
                        "%s in a non-final stage never runs: only the final "
                        "stage ships, and it does not inherit from this one. "
                        "Move it to the final stage or delete it." % name)
                    continue
            if not args.strip().startswith("["):
                add(inst, "warn", "shell-form-cmd",
                    "%s in shell form runs under /bin/sh -c, so your process "
                    "is not PID 1 and SIGTERM from docker stop never reaches "
                    "it; shutdowns hang until the kill timeout. Use exec "
                    "form, %s [\"...\"], and add tini if you need proper "
                    "init behavior. (Shell form is fine when you really "
                    "need pipes or env expansion, just know the trade.)"
                    % (name, name))

    # Duplicate CMD / ENTRYPOINT within one stage: only the last counts.
    for kind in ("CMD", "ENTRYPOINT"):
        by_stage = {}
        for inst in instructions:
            if inst.name == kind:
                by_stage.setdefault(inst.stage, []).append(inst)
        for group in by_stage.values():
            for inst in group[:-1]:
                add(inst, "warn", "multiple-cmd",
                    "This %s is overridden by a later %s in the same stage; "
                    "only the last one takes effect. Delete the dead one so "
                    "nobody edits the wrong line." % (kind, kind))

    # Final stage must not run as root.
    if final_stage >= 0:
        users = [i for i in instructions
                 if i.name == "USER" and i.stage == final_stage]
        if not users:
            add(stages[final_stage], "error", "runs-as-root",
                "The final stage has no USER, so the container runs as "
                "root. A bug or a compromised dependency then owns the "
                "container, and any mounted volume too. Create an app "
                "user and add USER <name> before the CMD.")
        else:
            last_user = users[-1]
            who = _tokens(last_user.args)[0] if _tokens(last_user.args) else ""
            who = who.split(":")[0]
            if who in ("root", "0"):
                add(last_user, "error", "runs-as-root",
                    "USER %s means the container runs as root. A bug or a "
                    "compromised dependency then owns the container, and "
                    "any mounted volume too. Create an app user and switch "
                    "to it." % who)

    # Apply suppressions.
    ignore_by_line = {i.line: i.ignore for i in instructions if i.ignore}
    kept = []
    for finding in findings:
        ignore = ignore_by_line.get(finding.line)
        if ignore == "*" or (isinstance(ignore, set) and finding.rule in ignore):
            continue
        kept.append(finding)

    kept.sort(key=lambda f: (f.line, 0 if f.severity == "error" else 1, f.rule))
    return kept


# --------------------------------------------------------------------------
# CLI
# --------------------------------------------------------------------------

def _resolve_paths(paths):
    """Expand directories to the Dockerfiles inside them.

    Returns (files, error_message_or_None).
    """
    if not paths:
        paths = ["Dockerfile"]
    files = []
    for path in paths:
        if os.path.isdir(path):
            found = []
            for entry in sorted(os.listdir(path)):
                full = os.path.join(path, entry)
                if not os.path.isfile(full):
                    continue
                if entry == "Dockerfile" or (
                    entry.startswith("Dockerfile.")
                    and not entry.endswith(".dockerignore")
                ):
                    found.append(full)
            if not found:
                return None, "no Dockerfile found in directory: %s" % path
            files.extend(found)
        elif os.path.isfile(path):
            files.append(path)
        else:
            return None, "no such file: %s" % path
    return files, None


def main(argv=None):
    parser = argparse.ArgumentParser(
        prog="dockerfile-traps",
        description="Lint a Dockerfile for the mistakes that don't fail "
                    "the build, they just make it slow, huge, or unsafe.",
    )
    parser.add_argument("files", nargs="*", metavar="FILE",
                        help="Dockerfile(s) or directories containing them "
                             "(default: ./Dockerfile)")
    parser.add_argument("--json", action="store_true",
                        help="print findings as JSON")
    parser.add_argument("--strict", action="store_true",
                        help="exit 1 on warnings too, not just errors")
    parser.add_argument("--version", action="version",
                        version="dockerfile-traps " + __version__)
    args = parser.parse_args(argv)

    files, error = _resolve_paths(args.files)
    if error:
        print("dockerfile-traps: %s" % error, file=sys.stderr)
        return 2

    results = []  # (path, [Finding])
    for path in files:
        try:
            with open(path, "r", encoding="utf-8", errors="replace") as fh:
                text = fh.read()
        except OSError as exc:
            print("dockerfile-traps: cannot read %s: %s" % (path, exc),
                  file=sys.stderr)
            return 2
        results.append((path, lint_text(text)))

    errors = sum(1 for _, fs in results for f in fs if f.severity == "error")
    warnings = sum(1 for _, fs in results for f in fs if f.severity == "warn")

    if args.json:
        payload = {
            "files": [path for path, _ in results],
            "findings": [
                {"file": path, "line": f.line, "severity": f.severity,
                 "rule": f.rule, "message": f.message}
                for path, fs in results for f in fs
            ],
            "summary": {"errors": errors, "warnings": warnings,
                        "files": len(results)},
        }
        print(json.dumps(payload, indent=2))
    else:
        for path, fs in results:
            for f in fs:
                print("%s:%d [%s] %s %s"
                      % (path, f.line, f.severity, f.rule, f.message))
        if errors or warnings:
            print("%d error(s), %d warning(s) in %d file(s)"
                  % (errors, warnings, len(results)))
        else:
            print("No traps found in %d file(s)." % len(results))

    if errors or (args.strict and warnings):
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
