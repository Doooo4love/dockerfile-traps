# dockerfile-traps

The build works. It has always worked. The image is 2.3GB, every rebuild
takes 9 minutes because changing one source file reinstalls every
dependency, and the container runs as root. None of that fails the build,
so none of it ever gets fixed.

dockerfile-traps is a small linter for exactly that category of mistake:
the ones that don't break anything today, they just make the image slow
to build, huge to ship, or unsafe to run. Each finding explains what the
trap actually costs you and how to get out of it, not just which style
rule you broke. Standard-library Python, no dependencies.

```bash
git clone https://github.com/Doooo4love/dockerfile-traps
cd dockerfile-traps
pip install .
dockerfile-traps            # lints ./Dockerfile
dockerfile-traps path/to/project   # or a directory, or several files
```

It's not on PyPI. The clone-and-install route above is the install.

Here's what it says about the deliberately awful Dockerfile in
`examples/Dockerfile.bad`:

```
$ dockerfile-traps examples/Dockerfile.bad
examples/Dockerfile.bad:2 [warn] unpinned-base node:latest floats: the same Dockerfile can build a different image next week, and rollbacks stop meaning anything. Pin a version tag, or a digest for full reproducibility.
examples/Dockerfile.bad:3 [warn] maintainer-deprecated MAINTAINER is deprecated and does nothing useful. Use a LABEL instead, e.g. LABEL org.opencontainers.image.authors=...
examples/Dockerfile.bad:5 [warn] copy-all-before-deps Copying the whole build context before installing dependencies means every source change, even a README typo, invalidates the dependency layer and reinstalls everything. Copy only the manifest files first (requirements.txt, package.json, ...), install, then copy the rest.
examples/Dockerfile.bad:6 [warn] npm-install npm install can rewrite package-lock.json and resolve newer versions than you tested. If the project has a lockfile, use npm ci, which installs exactly what the lockfile says and fails if it is out of sync.
examples/Dockerfile.bad:7 [warn] dead-cmd CMD in a non-final stage never runs: only the final stage ships, and it does not inherit from this one. Move it to the final stage or delete it.
examples/Dockerfile.bad:9 [error] runs-as-root The final stage has no USER, so the container runs as root. A bug or a compromised dependency then owns the container, and any mounted volume too. Create an app user and add USER <name> before the CMD.
examples/Dockerfile.bad:9 [warn] unpinned-base python (no tag) floats: the same Dockerfile can build a different image next week, and rollbacks stop meaning anything. Pin a version tag, or a digest for full reproducibility.
examples/Dockerfile.bad:10 [error] secret-in-image DATABASE_PASSWORD is set to a literal value in the ENV. It ends up in the image config and layer history, readable by anyone who can pull the image, forever. Pass it at runtime, or use a BuildKit secret mount (--mount=type=secret) if the build needs it.
examples/Dockerfile.bad:12 [warn] copy-all-before-deps Copying the whole build context before installing dependencies means every source change, even a README typo, invalidates the dependency layer and reinstalls everything. Copy only the manifest files first (requirements.txt, package.json, ...), install, then copy the rest.
examples/Dockerfile.bad:13 [error] secret-in-image .env is copied into the image. Deleting it in a later layer does not help; it stays in this layer for anyone who pulls the image. Keep it out with .dockerignore and inject secrets at runtime.
examples/Dockerfile.bad:14 [warn] add-instead-of-copy ADD server.py for a plain local file. ADD also unpacks tar archives and fetches URLs, so readers (and future you) have to guess which behavior you meant. Use COPY for local files.
examples/Dockerfile.bad:15 [warn] apt-update-separate apt-get update in its own layer goes stale: Docker caches it, and a later install layer can run against weeks-old package lists and fail or install old versions. Put update and install in the same RUN.
examples/Dockerfile.bad:16 [error] apt-no-yes apt-get install without -y waits for a confirmation that will never come in a build, so it hangs or fails. Add -y (and set DEBIAN_FRONTEND=noninteractive).
examples/Dockerfile.bad:16 [warn] apt-install-recommends Without --no-install-recommends, apt pulls in recommended packages you probably do not need, which is how a slim image quietly gains a few hundred MB. Add the flag and list what you actually need.
examples/Dockerfile.bad:16 [warn] apt-no-cleanup The apt package lists stay in this layer and ship in the image. End the same RUN with rm -rf /var/lib/apt/lists/* (a later layer cannot shrink this one).
examples/Dockerfile.bad:17 [error] curl-pipe-shell Piping a downloaded script straight into a shell runs whatever that server feels like serving today, with no chance to look at it and no checksum. Download the file, verify a pinned checksum or signature, then run it.
examples/Dockerfile.bad:17 [warn] sudo-in-run sudo inside a build is a smell: builds already run as root unless you changed USER, and sudo usually is not even installed in slim images. Run the command directly, or switch USER for that step.
examples/Dockerfile.bad:18 [warn] cd-in-run cd in a RUN only lasts for that one shell; the next RUN starts back in the WORKDIR. Set WORKDIR once and drop the cd, so paths stop depending on which layer you are in.
examples/Dockerfile.bad:18 [warn] pip-no-cache pip keeps a download cache inside the image that nothing at runtime will ever use. Add --no-cache-dir (or set PIP_NO_CACHE_DIR=1).
examples/Dockerfile.bad:19 [warn] chmod-777 chmod 777 makes the file writable by every user and process in the container. If something needs write access, chown it to the app user or use a narrower mode like 755 or 775.
examples/Dockerfile.bad:21 [warn] shell-form-cmd CMD in shell form runs under /bin/sh -c, so your process is not PID 1 and SIGTERM from docker stop never reaches it; shutdowns hang until the kill timeout. Use exec form, CMD ["..."], and add tini if you need proper init behavior. (Shell form is fine when you really need pipes or env expansion, just know the trade.)
5 error(s), 16 warning(s) in 1 file(s)
```

And `examples/Dockerfile.good` is the same app with the traps removed. It
passes clean, including under `--strict`:

```bash
$ dockerfile-traps --strict examples/Dockerfile.good
No traps found in 1 file(s).
```

## What it catches

| Rule | Severity | The trap |
| --- | --- | --- |
| `unpinned-base` | warn | `FROM python` or `:latest` floats, so the same Dockerfile builds a different image next week. Pin a tag or a digest. |
| `copy-all-before-deps` | warn | `COPY . .` before the dependency install means every source change busts the dependency layer. Copy the manifests first, install, then copy the rest. |
| `apt-update-separate` | warn | `apt-get update` in its own layer goes stale in the cache, and the install layer runs against old package lists. |
| `apt-no-cleanup` | warn | The apt package lists ship in the image. End the same `RUN` with `rm -rf /var/lib/apt/lists/*`. |
| `apt-no-yes` | error | `apt-get install` without `-y` waits for a confirmation that never comes in a build. |
| `apt-install-recommends` | warn | Without `--no-install-recommends`, apt quietly adds packages you never asked for. |
| `runs-as-root` | error | The final stage has no `USER`, or `USER root`. A compromised dependency then owns the container. |
| `shell-form-cmd` | warn | `CMD python app.py` runs under `/bin/sh -c`, so your process is not PID 1 and SIGTERM never reaches it. Use exec form, add tini if you need an init. |
| `secret-in-image` | error | A literal password/token in `ENV` or `ARG`, or `COPY .env` / `*.pem` / `id_rsa`. It lives in the image history for anyone who can pull it. |
| `curl-pipe-shell` | error | `curl ... \| sh` runs whatever that server serves today. Download, verify a checksum, then run. |
| `add-instead-of-copy` | warn | `ADD` for a plain local file. ADD also unpacks tarballs and fetches URLs, so nobody can tell which you meant. |
| `chmod-777` | warn | World-writable files in the image. Chown to the app user instead. |
| `pip-no-cache` | warn | pip's download cache ships in the image and nothing at runtime uses it. `--no-cache-dir`. |
| `npm-install` | warn | `npm install` can rewrite the lockfile and resolve newer versions than you tested. If you have a lockfile, `npm ci` installs exactly what it says. |
| `cd-in-run` | warn | `cd` in a `RUN` dies with that shell; the next layer starts back in the `WORKDIR`. Set `WORKDIR` once. |
| `dead-cmd` | warn | A `CMD` in a non-final stage that the final stage doesn't inherit from never runs. |
| `multiple-cmd` | warn | Two `CMD`s in one stage: only the last counts, and someone will eventually edit the dead one. |
| `sudo-in-run` | warn | Builds already run as root, and slim images usually don't even have sudo. |
| `maintainer-deprecated` | warn | `MAINTAINER` is deprecated. Use a `LABEL`. |

A few things it deliberately leaves alone: a base image pinned by digest,
`FROM scratch`, building `FROM` an earlier stage, an `ARG`-templated tag
it can't resolve, copying only manifest files before the install (that's
the good pattern), `ADD` of a URL or a tar archive, `.env.example`, and
public keys.

## Usage

```
dockerfile-traps [FILE...] [--json] [--strict]
```

With no arguments it lints `./Dockerfile`. Arguments can be files or
directories; a directory is searched for `Dockerfile` and `Dockerfile.*`.
Findings print as `file:line [severity] rule-id message`, sorted by line,
with a summary at the end. `--json` prints the same findings as JSON for
CI tooling.

Exit codes: `0` when there are no errors, `1` when there are errors (or
any warnings at all under `--strict`), `2` for a missing file or a
directory with no Dockerfile in it. Warnings alone don't fail the build
unless you ask them to, which makes it easy to adopt on a Dockerfile that
already has history: fix the errors first, then turn on `--strict` when
you're ready.

## Suppressing a finding

Sometimes the trap is intentional. Shell-form `CMD` is the classic case,
when you really do need pipes or environment expansion. Say so in a
comment directly above the instruction:

```dockerfile
# dockerfile-traps: ignore shell-form-cmd
CMD python app.py | tee /var/log/app.log
```

Leave the rule id off to suppress everything on that instruction, or list
several ids separated by spaces. A trailing comment on the instruction
line itself works too.

## What it isn't

This is not a hadolint replacement. hadolint has a much bigger rule set
and shellchecks your `RUN` lines; if you want comprehensive coverage, use
it, it's good. dockerfile-traps is the short opinionated list: the traps
that cost real time, real gigabytes, or real security, explained in
plain language. It also doesn't parse your shell beyond pattern matching,
doesn't know whether `package-lock.json` exists (the `npm-install`
finding is phrased conditionally for that reason), and can't see your
`.dockerignore`.

## Development

```bash
python -m unittest discover -s tests -v
```

Python 3.8 or newer, standard library only.

## License

MIT
