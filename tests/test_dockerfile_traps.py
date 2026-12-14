import io
import json
import os
import sys
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from dockerfile_traps.cli import lint_text, main, parse

CLEAN_TAIL = "USER app\nCMD [\"python\", \"app.py\"]\n"


def rules(text):
    return [f.rule for f in lint_text(text)]


def dockerfile(body, base="python:3.12-slim"):
    return "FROM %s\n%s\n%s" % (base, body, CLEAN_TAIL)


class TestUnpinnedBase(unittest.TestCase):
    def test_no_tag(self):
        self.assertIn("unpinned-base", rules(dockerfile("", base="python")))

    def test_latest_tag(self):
        self.assertIn("unpinned-base", rules(dockerfile("", base="python:latest")))

    def test_pinned_tag_ok(self):
        self.assertNotIn("unpinned-base", rules(dockerfile("")))

    def test_digest_ok(self):
        text = dockerfile("", base="python@sha256:" + "a" * 64)
        self.assertNotIn("unpinned-base", rules(text))

    def test_scratch_ok(self):
        text = "FROM scratch\nCOPY app /app\nUSER 1000\nCMD [\"/app\"]\n"
        self.assertEqual(rules(text), [])

    def test_stage_reference_ok(self):
        text = ("FROM python:3.12-slim AS builder\nRUN echo hi\n"
                "FROM builder\n" + CLEAN_TAIL)
        self.assertNotIn("unpinned-base", rules(text))

    def test_arg_templated_tag_skipped(self):
        text = "ARG TAG=3.12\nFROM python:${TAG}\n" + CLEAN_TAIL
        self.assertNotIn("unpinned-base", rules(text))

    def test_registry_with_port_no_tag(self):
        text = dockerfile("", base="localhost:5000/myimage")
        self.assertIn("unpinned-base", rules(text))


class TestCopyAllBeforeDeps(unittest.TestCase):
    def test_copy_all_then_pip(self):
        text = dockerfile("COPY . .\nRUN pip install --no-cache-dir -r requirements.txt")
        self.assertIn("copy-all-before-deps", rules(text))

    def test_manifest_first_is_the_good_pattern(self):
        text = dockerfile(
            "COPY requirements.txt .\n"
            "RUN pip install --no-cache-dir -r requirements.txt\n"
            "COPY . ."
        )
        self.assertNotIn("copy-all-before-deps", rules(text))

    def test_copy_all_without_deps_install_ok(self):
        text = dockerfile("COPY . .\nRUN python -m compileall .")
        self.assertNotIn("copy-all-before-deps", rules(text))

    def test_copy_all_in_other_stage_ok(self):
        text = ("FROM node:20-slim AS builder\nCOPY . .\n"
                "FROM python:3.12-slim\n"
                "RUN pip install --no-cache-dir flask\n" + CLEAN_TAIL)
        self.assertNotIn("copy-all-before-deps", rules(text))

    def test_package_json_first_ok(self):
        text = dockerfile(
            "COPY package.json package-lock.json ./\nRUN npm ci\nCOPY . .",
            base="node:20-slim",
        )
        self.assertEqual(rules(text), [])


class TestApt(unittest.TestCase):
    def test_no_cleanup(self):
        text = dockerfile(
            "RUN apt-get update && apt-get install -y --no-install-recommends curl")
        self.assertIn("apt-no-cleanup", rules(text))

    def test_cleanup_same_run_ok(self):
        text = dockerfile(
            "RUN apt-get update && apt-get install -y --no-install-recommends curl "
            "&& rm -rf /var/lib/apt/lists/*")
        self.assertEqual(rules(text), [])

    def test_cleanup_in_later_layer_still_flagged(self):
        text = dockerfile(
            "RUN apt-get update && apt-get install -y --no-install-recommends curl\n"
            "RUN rm -rf /var/lib/apt/lists/*")
        self.assertIn("apt-no-cleanup", rules(text))

    def test_update_separate_from_install(self):
        text = dockerfile(
            "RUN apt-get update\n"
            "RUN apt-get install -y --no-install-recommends curl "
            "&& rm -rf /var/lib/apt/lists/*")
        self.assertIn("apt-update-separate", rules(text))

    def test_missing_yes_is_error(self):
        findings = lint_text(dockerfile(
            "RUN apt-get update && apt-get install --no-install-recommends curl "
            "&& rm -rf /var/lib/apt/lists/*"))
        hit = [f for f in findings if f.rule == "apt-no-yes"]
        self.assertEqual(len(hit), 1)
        self.assertEqual(hit[0].severity, "error")

    def test_combined_short_flags_count_as_yes(self):
        text = dockerfile(
            "RUN apt-get update && apt-get install -qy --no-install-recommends curl "
            "&& rm -rf /var/lib/apt/lists/*")
        self.assertNotIn("apt-no-yes", rules(text))

    def test_noninteractive_env_counts(self):
        text = dockerfile(
            "ENV DEBIAN_FRONTEND=noninteractive\n"
            "RUN apt-get update && apt-get install --no-install-recommends curl "
            "&& rm -rf /var/lib/apt/lists/*")
        self.assertNotIn("apt-no-yes", rules(text))

    def test_recommends_warned(self):
        text = dockerfile(
            "RUN apt-get update && apt-get install -y curl "
            "&& rm -rf /var/lib/apt/lists/*")
        self.assertIn("apt-install-recommends", rules(text))


class TestRunsAsRoot(unittest.TestCase):
    def test_no_user(self):
        text = "FROM python:3.12-slim\nCMD [\"python\", \"app.py\"]\n"
        hit = [f for f in lint_text(text) if f.rule == "runs-as-root"]
        self.assertEqual(len(hit), 1)
        self.assertEqual(hit[0].severity, "error")
        self.assertEqual(hit[0].line, 1)

    def test_user_root(self):
        text = "FROM python:3.12-slim\nUSER root\nCMD [\"python\"]\n"
        self.assertIn("runs-as-root", rules(text))

    def test_user_zero(self):
        text = "FROM python:3.12-slim\nUSER 0:0\nCMD [\"python\"]\n"
        self.assertIn("runs-as-root", rules(text))

    def test_user_app_ok(self):
        self.assertNotIn("runs-as-root", rules(dockerfile("")))

    def test_user_only_in_builder_stage_still_root(self):
        text = ("FROM python:3.12-slim AS builder\nUSER app\n"
                "FROM python:3.12-slim\nCMD [\"python\"]\n")
        self.assertIn("runs-as-root", rules(text))

    def test_switching_back_to_root_flagged(self):
        text = "FROM python:3.12-slim\nUSER app\nUSER root\nCMD [\"python\"]\n"
        self.assertIn("runs-as-root", rules(text))


class TestShellFormCmd(unittest.TestCase):
    def test_shell_cmd(self):
        text = "FROM python:3.12-slim\nUSER app\nCMD python app.py\n"
        self.assertIn("shell-form-cmd", rules(text))

    def test_shell_entrypoint(self):
        text = "FROM python:3.12-slim\nUSER app\nENTRYPOINT python app.py\n"
        self.assertIn("shell-form-cmd", rules(text))

    def test_json_cmd_ok(self):
        self.assertNotIn("shell-form-cmd", rules(dockerfile("")))


class TestSecrets(unittest.TestCase):
    def test_env_password_literal(self):
        self.assertIn("secret-in-image",
                      rules(dockerfile("ENV DB_PASSWORD=hunter2")))

    def test_arg_token_default(self):
        text = "ARG API_TOKEN=abc123\nFROM python:3.12-slim\n" + CLEAN_TAIL
        self.assertIn("secret-in-image", rules(text))

    def test_env_referencing_arg_ok(self):
        text = dockerfile("ARG DB_PASSWORD\nENV DB_PASSWORD=${DB_PASSWORD}")
        self.assertNotIn("secret-in-image", rules(text))

    def test_placeholder_ok(self):
        self.assertNotIn("secret-in-image",
                         rules(dockerfile("ENV API_KEY=changeme")))

    def test_ordinary_env_ok(self):
        self.assertNotIn("secret-in-image",
                         rules(dockerfile("ENV APP_ENV=production")))

    def test_copy_dotenv(self):
        self.assertIn("secret-in-image", rules(dockerfile("COPY .env /app/.env")))

    def test_copy_pem_and_id_rsa(self):
        self.assertIn("secret-in-image",
                      rules(dockerfile("COPY certs/server.pem /app/")))
        self.assertIn("secret-in-image",
                      rules(dockerfile("COPY id_rsa /root/.ssh/")))

    def test_copy_env_example_ok(self):
        self.assertNotIn("secret-in-image",
                         rules(dockerfile("COPY .env.example /app/")))

    def test_copy_public_key_ok(self):
        self.assertNotIn("secret-in-image",
                         rules(dockerfile("COPY id_rsa.pub /app/")))


class TestRunTraps(unittest.TestCase):
    def test_curl_pipe_shell(self):
        text = dockerfile("RUN curl -fsSL https://example.com/i.sh | sh")
        hit = [f for f in lint_text(text) if f.rule == "curl-pipe-shell"]
        self.assertEqual(hit[0].severity, "error")

    def test_wget_pipe_sudo_bash(self):
        text = dockerfile("RUN wget -qO- https://example.com/i.sh | sudo bash")
        self.assertIn("curl-pipe-shell", rules(text))
        self.assertIn("sudo-in-run", rules(text))

    def test_download_then_verify_ok(self):
        text = dockerfile(
            "RUN curl -fsSLO https://example.com/tool.tar.gz "
            "&& echo \"abc  tool.tar.gz\" | sha256sum -c -")
        self.assertNotIn("curl-pipe-shell", rules(text))

    def test_chmod_777(self):
        self.assertIn("chmod-777", rules(dockerfile("RUN chmod -R 777 /app")))

    def test_chmod_755_ok(self):
        self.assertNotIn("chmod-777", rules(dockerfile("RUN chmod 755 /app/run.sh")))

    def test_sudo_in_run(self):
        self.assertIn("sudo-in-run", rules(dockerfile("RUN sudo apt-get update")))

    def test_cd_in_run(self):
        self.assertIn("cd-in-run", rules(dockerfile("RUN cd /app && make")))

    def test_workdir_ok(self):
        self.assertNotIn("cd-in-run", rules(dockerfile("WORKDIR /app\nRUN make")))

    def test_pip_no_cache(self):
        self.assertIn("pip-no-cache", rules(dockerfile("RUN pip install flask")))

    def test_pip_no_cache_dir_flag_ok(self):
        text = dockerfile("RUN pip install --no-cache-dir flask")
        self.assertNotIn("pip-no-cache", rules(text))

    def test_pip_cache_env_ok(self):
        text = dockerfile("ENV PIP_NO_CACHE_DIR=1\nRUN pip install flask")
        self.assertNotIn("pip-no-cache", rules(text))

    def test_npm_install_warned(self):
        self.assertIn("npm-install",
                      rules(dockerfile("RUN npm install", base="node:20-slim")))

    def test_npm_ci_ok(self):
        self.assertNotIn("npm-install",
                         rules(dockerfile("RUN npm ci", base="node:20-slim")))

    def test_npm_global_install_not_flagged(self):
        text = dockerfile("RUN npm install -g typescript@5.4.0", base="node:20-slim")
        self.assertNotIn("npm-install", rules(text))


class TestMiscRules(unittest.TestCase):
    def test_add_local_file(self):
        self.assertIn("add-instead-of-copy",
                      rules(dockerfile("ADD app.py /app/")))

    def test_add_url_ok(self):
        text = dockerfile("ADD https://example.com/tool.tar.gz /opt/")
        self.assertNotIn("add-instead-of-copy", rules(text))

    def test_add_tarball_ok(self):
        self.assertNotIn("add-instead-of-copy",
                         rules(dockerfile("ADD bundle.tar.gz /opt/")))

    def test_maintainer(self):
        self.assertIn("maintainer-deprecated",
                      rules(dockerfile("MAINTAINER a@example.com")))

    def test_dead_cmd_in_builder(self):
        text = ("FROM python:3.12-slim AS builder\nCMD [\"python\", \"build.py\"]\n"
                "FROM python:3.12-slim\n" + CLEAN_TAIL)
        self.assertIn("dead-cmd", rules(text))

    def test_cmd_inherited_from_base_stage_ok(self):
        text = ("FROM python:3.12-slim AS base\nCMD [\"python\", \"app.py\"]\n"
                "FROM base\nUSER app\n")
        self.assertNotIn("dead-cmd", rules(text))

    def test_multiple_cmd(self):
        text = ("FROM python:3.12-slim\nUSER app\n"
                "CMD [\"python\", \"a.py\"]\nCMD [\"python\", \"b.py\"]\n")
        hit = [f for f in lint_text(text) if f.rule == "multiple-cmd"]
        self.assertEqual(len(hit), 1)
        self.assertEqual(hit[0].line, 3)


class TestParser(unittest.TestCase):
    def test_continuation_and_case_insensitive(self):
        text = ("from python:3.12-slim\n"
                "run apt-get update \\\n"
                "    && apt-get install -y --no-install-recommends curl \\\n"
                "    && rm -rf /var/lib/apt/lists/*\n"
                "user app\ncmd [\"python\"]\n")
        self.assertEqual(rules(text), [])

    def test_comment_inside_continuation(self):
        text = ("FROM python:3.12-slim\n"
                "RUN echo one \\\n"
                "# a comment Docker strips\n"
                "    && echo two\n"
                + CLEAN_TAIL)
        inst = [i for i in parse(text) if i.name == "RUN"][0]
        self.assertIn("echo two", inst.args)
        self.assertEqual(inst.line, 2)

    def test_parser_directives_ignored(self):
        text = "# syntax=docker/dockerfile:1\n# escape=\\\n" + dockerfile("")
        self.assertEqual(rules(text), [])

    def test_line_numbers(self):
        text = "# comment\n\nFROM python\n" + CLEAN_TAIL
        hit = [f for f in lint_text(text) if f.rule == "unpinned-base"][0]
        self.assertEqual(hit.line, 3)


class TestSuppression(unittest.TestCase):
    def test_ignore_all_above(self):
        text = "# dockerfile-traps: ignore\nFROM python\n" + CLEAN_TAIL
        self.assertNotIn("unpinned-base", rules(text))

    def test_ignore_one_rule_above(self):
        text = ("FROM python:3.12-slim\nUSER app\n"
                "# dockerfile-traps: ignore shell-form-cmd\n"
                "CMD python app.py\n")
        self.assertEqual(rules(text), [])

    def test_ignore_wrong_rule_does_not_suppress(self):
        text = ("FROM python:3.12-slim\nUSER app\n"
                "# dockerfile-traps: ignore chmod-777\n"
                "CMD python app.py\n")
        self.assertIn("shell-form-cmd", rules(text))

    def test_ignore_same_line(self):
        text = ("FROM python:3.12-slim\nUSER app\n"
                "CMD python app.py # dockerfile-traps: ignore shell-form-cmd\n")
        self.assertNotIn("shell-form-cmd", rules(text))


class TestCli(unittest.TestCase):
    def run_cli(self, argv, cwd=None):
        out, err = io.StringIO(), io.StringIO()
        old = os.getcwd()
        try:
            if cwd:
                os.chdir(cwd)
            with redirect_stdout(out), redirect_stderr(err):
                code = main(argv)
        finally:
            os.chdir(old)
        return code, out.getvalue(), err.getvalue()

    def write(self, directory, name, text):
        path = os.path.join(directory, name)
        with open(path, "w") as fh:
            fh.write(text)
        return path

    def test_clean_file_exit_0(self):
        with tempfile.TemporaryDirectory() as d:
            path = self.write(d, "Dockerfile", dockerfile(""))
            code, out, _ = self.run_cli([path])
            self.assertEqual(code, 0)
            self.assertIn("No traps found", out)

    def test_error_exit_1(self):
        with tempfile.TemporaryDirectory() as d:
            path = self.write(d, "Dockerfile",
                              "FROM python:3.12-slim\nCMD [\"python\"]\n")
            code, out, _ = self.run_cli([path])
            self.assertEqual(code, 1)
            self.assertIn("[error] runs-as-root", out)

    def test_warning_only_exit_0_unless_strict(self):
        with tempfile.TemporaryDirectory() as d:
            path = self.write(d, "Dockerfile", dockerfile("", base="python"))
            code, _, _ = self.run_cli([path])
            self.assertEqual(code, 0)
            code, _, _ = self.run_cli(["--strict", path])
            self.assertEqual(code, 1)

    def test_missing_file_exit_2(self):
        code, _, err = self.run_cli(["/nonexistent/Dockerfile"])
        self.assertEqual(code, 2)
        self.assertIn("no such file", err)

    def test_default_dockerfile_in_cwd(self):
        with tempfile.TemporaryDirectory() as d:
            self.write(d, "Dockerfile", dockerfile(""))
            code, _, _ = self.run_cli([], cwd=d)
            self.assertEqual(code, 0)

    def test_directory_finds_dockerfiles(self):
        with tempfile.TemporaryDirectory() as d:
            self.write(d, "Dockerfile", dockerfile(""))
            self.write(d, "Dockerfile.dev", dockerfile("", base="python"))
            self.write(d, "Dockerfile.dockerignore", "node_modules\n")
            code, out, _ = self.run_cli(["--json", d])
            payload = json.loads(out)
            self.assertEqual(payload["summary"]["files"], 2)
            self.assertEqual(code, 0)

    def test_empty_directory_exit_2(self):
        with tempfile.TemporaryDirectory() as d:
            code, _, _ = self.run_cli([d])
            self.assertEqual(code, 2)

    def test_json_output(self):
        with tempfile.TemporaryDirectory() as d:
            path = self.write(d, "Dockerfile",
                              "FROM python\nCMD python app.py\n")
            code, out, _ = self.run_cli(["--json", path])
            payload = json.loads(out)
            self.assertEqual(code, 1)  # runs-as-root is an error
            found = {f["rule"] for f in payload["findings"]}
            self.assertIn("unpinned-base", found)
            self.assertIn("shell-form-cmd", found)
            self.assertGreaterEqual(payload["summary"]["errors"], 1)

    def test_examples(self):
        here = os.path.join(os.path.dirname(__file__), "..", "examples")
        code, out, _ = self.run_cli(
            ["--strict", os.path.join(here, "Dockerfile.good")])
        self.assertEqual(code, 0, out)
        code, out, _ = self.run_cli([os.path.join(here, "Dockerfile.bad")])
        self.assertEqual(code, 1)
        self.assertIn("error(s)", out)


if __name__ == "__main__":
    unittest.main()
