"""Pure, offline regression checks for the no-Pages repository policy."""
from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path

from scripts import pages_policy as policy


class PagesPolicyTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.workflows = self.root / "workflows"
        self.workflows.mkdir()
        (self.workflows / "ci.yml").write_text(
            "name: Source checks\npermissions:\n  contents: read\n",
            encoding="utf-8")
        self.event = {"repository": {
            "full_name": "QSOLKCB/RHEL-LAB", "has_pages": False
        }}

    def test_disabled_and_no_publish_workflow(self):
        policy.check(self.event, "QSOLKCB/RHEL-LAB", self.workflows)

    def test_enabled_pages_fails(self):
        self.event["repository"]["has_pages"] = True
        with self.assertRaises(policy.PolicyError):
            policy.check(self.event, "QSOLKCB/RHEL-LAB", self.workflows)

    def test_missing_pages_state_fails_closed(self):
        del self.event["repository"]["has_pages"]
        with self.assertRaises(policy.PolicyError):
            policy.check(self.event, "QSOLKCB/RHEL-LAB", self.workflows)

    def test_string_false_is_not_valid(self):
        self.event["repository"]["has_pages"] = "false"
        with self.assertRaises(policy.PolicyError):
            policy.check(self.event, "QSOLKCB/RHEL-LAB", self.workflows)

    def test_wrong_repository_rejected(self):
        self.event["repository"]["full_name"] = "wrong/repo"
        with self.assertRaises(policy.PolicyError):
            policy.check(self.event, "QSOLKCB/RHEL-LAB", self.workflows)

    def test_pages_write_permission_rejected(self):
        (self.workflows / "bad.yml").write_text(
            "permissions:\n  pages: write\n", encoding="utf-8")
        with self.assertRaises(policy.PolicyError):
            policy.check(self.event, "QSOLKCB/RHEL-LAB", self.workflows)

    def test_write_all_permission_rejected(self):
        (self.workflows / "bad.yml").write_text(
            "permissions: write-all\n", encoding="utf-8")
        with self.assertRaises(policy.PolicyError):
            policy.check(self.event, "QSOLKCB/RHEL-LAB", self.workflows)

    def test_unapproved_action_rejected(self):
        (self.workflows / "bad.yml").write_text(
            "permissions:\n  contents: read\nsteps:\n"
            "  - uses: ./.github/actions/publish\n", encoding="utf-8")
        with self.assertRaises(policy.PolicyError):
            policy.check(self.event, "QSOLKCB/RHEL-LAB", self.workflows)

    def test_named_unapproved_action_rejected(self):
        (self.workflows / "bad.yml").write_text(
            "permissions:\n  contents: read\njobs:\n  test:\n    steps:\n"
            "      - name: Unapproved\n        uses: owner/action@deadbeef\n",
            encoding="utf-8")
        with self.assertRaises(policy.PolicyError):
            policy.check(self.event, "QSOLKCB/RHEL-LAB", self.workflows)

    def test_job_level_reusable_workflow_rejected(self):
        (self.workflows / "bad.yml").write_text(
            "permissions:\n  contents: read\njobs:\n  publish:\n"
            "    uses: owner/repository/.github/workflows/publish.yml@main\n",
            encoding="utf-8")
        with self.assertRaises(policy.PolicyError):
            policy.check(self.event, "QSOLKCB/RHEL-LAB", self.workflows)

    def test_flow_style_uses_is_rejected_as_unsupported(self):
        (self.workflows / "bad.yml").write_text(
            "permissions:\n  contents: read\njobs:\n  test:\n"
            "    steps: [{name: Unapproved, uses: owner/action@deadbeef}]\n",
            encoding="utf-8")
        with self.assertRaises(policy.PolicyError):
            policy.check(self.event, "QSOLKCB/RHEL-LAB", self.workflows)

    def test_flow_sequence_action_keys_are_rejected(self):
        path = self.workflows / "bad.yml"
        for steps in (
            "[uses: owner/action@deadbeef]",
            "['uses': owner/action@deadbeef]",
            "[? uses: owner/action@deadbeef]",
        ):
            with self.subTest(steps=steps):
                path.write_text(
                    "permissions:\n  contents: read\nsteps: " + steps + "\n",
                    encoding="utf-8")
                with self.assertRaises(policy.PolicyError):
                    policy.check(self.event, "QSOLKCB/RHEL-LAB",
                                 self.workflows)

    def test_named_approved_action_is_allowed(self):
        (self.workflows / "safe.yml").write_text(
            "permissions:\n  contents: read\njobs:\n  test:\n    steps:\n"
            "      - name: Checkout\n"
            "        uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1\n",
            encoding="utf-8")
        policy.check(self.event, "QSOLKCB/RHEL-LAB", self.workflows)

    def test_supported_expression_and_shell_tokens_are_allowed(self):
        (self.workflows / "syntax.yml").write_text(
            "permissions:\n  contents: read\njobs:\n  test:\n"
            "    runs-on: ubuntu-24.04\n    steps:\n"
            "      - if: ${{ success() && !cancelled() }}\n"
            "        run: |\n"
            "          ! false\n"
            "          printf '%s\\n' *0\n"
            "          echo 'x: &anchor y: !tag z: *alias'\n",
            encoding="utf-8")
        policy.check(self.event, "QSOLKCB/RHEL-LAB", self.workflows)

    def test_approved_action_comments_and_quotes_are_allowed(self):
        path = self.workflows / "comments.yml"
        action = next(iter(policy.ALLOWED_ACTIONS))
        for value in (action + " # pinned", f"'{action}' # pinned",
                      f'"{action}" # pinned'):
            with self.subTest(value=value):
                path.write_text(
                    "permissions:\n  contents: read\nsteps:\n"
                    f"  - uses: {value}\n", encoding="utf-8")
                policy.check(self.event, "QSOLKCB/RHEL-LAB", self.workflows)

    def test_action_value_must_match_exactly(self):
        path = self.workflows / "ambiguous-action.yml"
        action = next(iter(policy.ALLOWED_ACTIONS))
        for value in (f'"{action}#not-the-pinned-ref"',
                      f'"\'{action}\'"', f"{action}#suffix",
                      f'"{action}\\\" # not-a-comment"',
                      f'"{action}\\x22 # not-a-comment"'):
            with self.subTest(value=value):
                path.write_text(
                    "permissions:\n  contents: read\nsteps:\n"
                    f"  - uses: {value}\n", encoding="utf-8")
                with self.assertRaises(policy.PolicyError):
                    policy.check(self.event, "QSOLKCB/RHEL-LAB",
                                 self.workflows)

    def test_forbidden_yaml_characters_rejected(self):
        path = self.workflows / "control.yml"
        for value in ("bad\0name", '"bad\\0name"', "bad\x7fname"):
            with self.subTest(value=value):
                path.write_text(
                    "name: " + value + "\npermissions:\n  contents: read\n",
                    encoding="utf-8")
                with self.assertRaisesRegex(policy.PolicyError, "character"):
                    policy.check(self.event, "QSOLKCB/RHEL-LAB",
                                 self.workflows)

    def test_missing_explicit_read_permissions_rejected(self):
        (self.workflows / "bad.yml").write_text(
            "name: inherits repository defaults\n", encoding="utf-8")
        with self.assertRaises(policy.PolicyError):
            policy.check(self.event, "QSOLKCB/RHEL-LAB", self.workflows)

    def test_direct_pages_api_rejected(self):
        (self.workflows / "bad.yml").write_text(
            "permissions:\n  contents: read\nsteps:\n"
            "  - run: curl https://api.github.com/repos/o/r/pages\n",
            encoding="utf-8")
        with self.assertRaises(policy.PolicyError):
            policy.check(self.event, "QSOLKCB/RHEL-LAB", self.workflows)

    def test_inline_pages_write_permission_rejected(self):
        (self.workflows / "inline.yml").write_text(
            "permissions: {pages: write}\n", encoding="utf-8")
        with self.assertRaises(policy.PolicyError):
            policy.check(self.event, "QSOLKCB/RHEL-LAB", self.workflows)

    def test_quoted_pages_write_permission_rejected(self):
        (self.workflows / "quoted.yml").write_text(
            'permissions:\n  "pages": write\n', encoding="utf-8")
        with self.assertRaises(policy.PolicyError):
            policy.check(self.event, "QSOLKCB/RHEL-LAB", self.workflows)

    def test_inline_quoted_mapping_and_value_rejected(self):
        (self.workflows / "quoted.yml").write_text(
            'permissions: {contents: read, "pages": "write"}\n',
            encoding="utf-8")
        with self.assertRaises(policy.PolicyError):
            policy.check(self.event, "QSOLKCB/RHEL-LAB", self.workflows)

    def test_job_flow_write_permissions_rejected(self):
        path = self.workflows / "bad.yml"
        cases = (
            "permissions: {contents: write, actions: write}",
            "permissions: {contents: read, 'actions': 'write'}",
        )
        for permissions in cases:
            with self.subTest(permissions=permissions):
                path.write_text(
                    "permissions:\n  contents: read\njobs:\n  test:\n    "
                    + permissions + "\n    steps: []\n",
                    encoding="utf-8")
                with self.assertRaises(policy.PolicyError):
                    policy.check(self.event, "QSOLKCB/RHEL-LAB",
                                 self.workflows)

    def test_single_quoted_permissions_rejected(self):
        (self.workflows / "quoted.yml").write_text(
            "permissions:\n  'pages': 'write'\n", encoding="utf-8")
        with self.assertRaises(policy.PolicyError):
            policy.check(self.event, "QSOLKCB/RHEL-LAB", self.workflows)

    def test_escaped_pages_permissions_rejected(self):
        path = self.workflows / "escaped.yml"
        cases = (
            'permissions:\n  "pa\\u0067es": write\n',
            'permissions: {"pages": "wri\\x74e"}\n',
        )
        for contents in cases:
            with self.subTest(contents=contents):
                path.write_text(contents, encoding="utf-8")
                with self.assertRaises(policy.PolicyError):
                    policy.check(self.event, "QSOLKCB/RHEL-LAB",
                                 self.workflows)

    def test_similar_permission_value_not_rejected(self):
        (self.workflows / "other.yml").write_text(
            "permissions:\n  contents: read\n  pages: readonly\n",
            encoding="utf-8")
        policy.check(self.event, "QSOLKCB/RHEL-LAB", self.workflows)

    def test_deployment_action_rejected(self):
        (self.workflows / "bad.yaml").write_text(
            "steps:\n  - uses: actions/deploy-pages@v4\n", encoding="utf-8")
        with self.assertRaises(policy.PolicyError):
            policy.check(self.event, "QSOLKCB/RHEL-LAB", self.workflows)

    def test_escaped_deployment_actions_rejected(self):
        path = self.workflows / "escaped.yaml"
        cases = (
            'steps:\n  - uses: "actions/deploy-pa\\u0067es@v4"\n',
            'steps:\n  - uses: "actions\\/upload-pages-artifact@v3"\n',
            'steps:\n  - uses: "peaceiris/actions-gh-pa\\x67es@v4"\n',
            'steps:\n  - uses: "actions/deploy-pa\\\n      ges@v4"\n',
        )
        for contents in cases:
            with self.subTest(contents=contents):
                path.write_text(contents, encoding="utf-8")
                with self.assertRaises(policy.PolicyError):
                    policy.check(self.event, "QSOLKCB/RHEL-LAB",
                                 self.workflows)

    def test_gh_pages_branch_rejected(self):
        (self.workflows / "bad.yml").write_text(
            "run: git push origin HEAD:gh-pages\n", encoding="utf-8")
        with self.assertRaises(policy.PolicyError):
            policy.check(self.event, "QSOLKCB/RHEL-LAB", self.workflows)

    def test_escaped_gh_pages_branch_rejected(self):
        (self.workflows / "bad.yml").write_text(
            'run: "git push origin HEAD:gh-\\U00000070ages"\n',
            encoding="utf-8")
        with self.assertRaises(policy.PolicyError):
            policy.check(self.event, "QSOLKCB/RHEL-LAB", self.workflows)

    def test_escaped_backslash_is_not_recursively_decoded(self):
        (self.workflows / "safe.yml").write_text(
            'permissions:\n  contents: read\n'
            'run: "printf actions\\\\u002fdeploy-pages@v4"\n',
            encoding="utf-8")
        policy.check(self.event, "QSOLKCB/RHEL-LAB", self.workflows)

    def test_comment_alone_not_a_publishing_workflow(self):
        (self.workflows / "safe.yaml").write_text(
            "# This workflow never calls actions/deploy-pages@v4\n"
            "name: Safe\npermissions:\n  contents: read\n",
            encoding="utf-8")
        policy.check(self.event, "QSOLKCB/RHEL-LAB", self.workflows)


    def test_job_permissions_unsupported_forms_fail_closed(self):
        """Job overrides cannot acquire token writes through YAML spellings."""
        path = self.workflows / "override.yml"
        variants = (
            '    "permissions": write-all\n',
            "    'permissions': write-all\n",
            '    permissions: >-\n      write-all\n',
            '    permissions: |-\n      write-all\n',
            '    permissions: {contents: write}\n',
            '    permissions: {"contents": "write"}\n',
            '    permissions: &p write-all\n',
            '    permissions: *p\n',
            '    permissions: {contents: read, "actions": "write"}\n',
        )
        for candidate in variants:
            with self.subTest(candidate=candidate):
                path.write_text(
                    "permissions:\n  contents: read\njobs:\n  test:\n"
                    + candidate + "    steps: []\n", encoding="utf-8")
                with self.assertRaises(policy.PolicyError):
                    policy.check(self.event, "QSOLKCB/RHEL-LAB", self.workflows)
        path.unlink()
        for candidate in (
            "jobs: {test: {permissions: write-all}}\n",
            "jobs: {test: {permissions: {contents: write}}}\n",
        ):
            with self.subTest(candidate=candidate):
                path.write_text("permissions:\n  contents: read\n" + candidate,
                                encoding="utf-8")
                with self.assertRaisesRegex(policy.PolicyError, "permissions"):
                    policy.check(self.event, "QSOLKCB/RHEL-LAB", self.workflows)

    def test_explicit_yaml_action_key_rejected(self):
        path = self.workflows / "explicit.yml"
        path.write_text(
            "permissions:\n  contents: read\njobs:\n  test:\n"
            "    steps:\n      - ? uses\n        : owner/action@deadbeef\n",
            encoding="utf-8")
        with self.assertRaisesRegex(policy.PolicyError, "YAML key"):
            policy.check(self.event, "QSOLKCB/RHEL-LAB", self.workflows)

    def test_yaml_alias_action_bypass_rejected(self):
        path = self.workflows / "alias.yml"
        path.write_text(
            "permissions:\n  contents: read\njobs:\n  test:\n"
            "    steps:\n      - &bad {uses: owner/action@deadbeef}\n",
            encoding="utf-8")
        with self.assertRaises(policy.PolicyError):
            policy.check(self.event, "QSOLKCB/RHEL-LAB", self.workflows)

    def test_tagged_action_key_rejected(self):
        path = self.workflows / "tagged.yml"
        variants = (
            "!!str uses",
            "! uses",
            "!<tag:yaml.org,2002:str> uses",
        )
        for key in variants:
            with self.subTest(key=key):
                path.write_text(
                    "name: Tagged key\npermissions:\n  contents: read\n"
                    "jobs:\n  test:\n    runs-on: ubuntu-24.04\n    steps:\n"
                    f"      - {key}: owner/action@deadbeef\n",
                    encoding="utf-8")
                with self.assertRaisesRegex(policy.PolicyError, "tag"):
                    policy.check(self.event, "QSOLKCB/RHEL-LAB",
                                 self.workflows)

    def test_tagged_folded_permission_key_rejected(self):
        path = self.workflows / "tagged-permission.yml"
        path.write_text(
            "permissions:\n  contents: read\n  !!str pages: >-\n"
            "    write\n",
            encoding="utf-8")
        with self.assertRaisesRegex(policy.PolicyError, "tag"):
            policy.check(self.event, "QSOLKCB/RHEL-LAB", self.workflows)

    def test_digit_named_yaml_alias_action_key_rejected(self):
        path = self.workflows / "numeric-alias.yml"
        path.write_text(
            "name: &0 uses\npermissions:\n  contents: read\n"
            "jobs:\n  test:\n    runs-on: ubuntu-24.04\n    steps:\n"
            "      - *0: owner/action@deadbeef\n",
            encoding="utf-8")
        with self.assertRaisesRegex(policy.PolicyError, "anchor"):
            policy.check(self.event, "QSOLKCB/RHEL-LAB", self.workflows)

    def test_cli_fail_closed(self):
        self.event["repository"]["has_pages"] = True
        file = self.root / "event.json"
        file.write_text(json.dumps(self.event), encoding="utf-8")
        self.assertEqual(policy.main([
            "--event", str(file), "--repository", "QSOLKCB/RHEL-LAB",
            "--workflows", str(self.workflows)
        ]), 1)

    def test_missing_workflow_directory_fails(self):
        with self.assertRaises(policy.PolicyError):
            policy.check(self.event, "QSOLKCB/RHEL-LAB",
                         self.root / "missing")


if __name__ == "__main__":
    unittest.main()
