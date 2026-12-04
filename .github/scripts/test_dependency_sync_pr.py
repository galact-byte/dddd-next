import copy
import importlib.util
from pathlib import Path
import unittest


MODULE_PATH = Path(__file__).with_name("dependency_sync_pr.py")


class DependencySyncPRTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        spec = importlib.util.spec_from_file_location("dependency_sync_pr", MODULE_PATH)
        cls.module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(cls.module)

    def setUp(self):
        self.sha = "a" * 40
        self.repository = "owner/project"
        self.pr = {
            "number": 7, "state": "open", "user": {"login": "dependabot[bot]"},
            "head": {"ref": "dependabot/go_modules/dependencies", "sha": self.sha,
                     "repo": {"full_name": self.repository}},
            "base": {"ref": "main", "repo": {"full_name": self.repository}},
        }
        self.event = {"workflow_run": {
            "event": "pull_request", "status": "completed", "conclusion": "failure",
            "path": ".github/workflows/dependency-check.yml", "actor": {"login": "dependabot[bot]"},
            "head_repository": {"full_name": self.repository}, "head_sha": self.sha,
            "pull_requests": [{"number": 7}],
        }}

    def test_failed_dependency_check_selects_original_pr_head(self):
        self.assertEqual(self.module.requested_pr("workflow_run", self.event, self.repository), (7, self.sha))
        self.assertEqual(self.module.validate_pr(self.pr, self.repository, "main", self.sha),
                         ("dependabot/go_modules/dependencies", self.sha))

    def test_manual_dispatch_selects_explicit_existing_pr(self):
        self.assertEqual(self.module.requested_pr("workflow_dispatch", {"inputs": {"pull-request": "7"}}, self.repository),
                         (7, None))

    def test_manual_dispatch_rejects_shell_and_path_inputs(self):
        for value in ["", "0", "-1", "7/../../", "7\n8", "$(echo 7)"]:
            with self.subTest(value=value), self.assertRaises(ValueError):
                self.module.requested_pr("workflow_dispatch", {"inputs": {"pull-request": value}}, self.repository)

    def test_untrusted_or_recursive_workflow_runs_are_rejected(self):
        for field, value in [
            ("event", "workflow_dispatch"), ("status", "in_progress"),
            ("conclusion", "cancelled"), ("path", ".github/workflows/other.yml"),
            ("actor", {"login": "contributor"}),
            ("head_repository", {"full_name": "fork/project"}),
            ("head_sha", "not-a-sha"), ("pull_requests", []),
            ("pull_requests", [{"number": 7}, {"number": 8}]),
        ]:
            event = copy.deepcopy(self.event)
            event["workflow_run"][field] = value
            with self.subTest(field=field, value=value), self.assertRaises(ValueError):
                self.module.requested_pr("workflow_run", event, self.repository)

    def test_successful_dependency_check_can_verify_source_too(self):
        self.event["workflow_run"]["conclusion"] = "success"
        self.assertEqual(self.module.requested_pr("workflow_run", self.event, self.repository), (7, self.sha))

    def test_unknown_event_is_rejected(self):
        with self.assertRaises(ValueError):
            self.module.requested_pr("pull_request_target", {}, self.repository)

    def test_closed_fork_nonbot_wrong_base_and_stale_head_are_rejected(self):
        cases = [
            ("state", None, "closed"), ("user", "login", "contributor"),
            ("base", "ref", "other"), ("head", "ref", "main"),
            ("head", "sha", "b" * 40), ("head", "sha", "bad"),
        ]
        for section, field, value in cases:
            pr = copy.deepcopy(self.pr)
            if field is None:
                pr[section] = value
            else:
                pr[section][field] = value
            with self.subTest(section=section, field=field, value=value), self.assertRaises(ValueError):
                self.module.validate_pr(pr, self.repository, "main", self.sha)
        for section in ("head", "base"):
            pr = copy.deepcopy(self.pr)
            pr[section]["repo"]["full_name"] = "fork/project"
            with self.subTest(section=section), self.assertRaises(ValueError):
                self.module.validate_pr(pr, self.repository, "main", self.sha)

    def test_branch_cannot_inject_action_outputs_or_be_invalid_git_ref(self):
        for branch in ["topic\nhead=other", "../topic", "-topic", "topic..name", "topic.lock"]:
            pr = copy.deepcopy(self.pr)
            pr["head"]["ref"] = branch
            with self.subTest(branch=branch), self.assertRaises(ValueError):
                self.module.validate_pr(pr, self.repository, "main", self.sha)


class WorkflowBoundaryTests(unittest.TestCase):
    def setUp(self):
        self.workflow = (Path(__file__).parents[1] / "workflows/httpx-source-sync.yml").read_text(encoding="utf-8")

    def test_default_branch_workflow_run_replaces_blocked_trigger(self):
        self.assertNotIn("pull_request_target:", self.workflow)
        self.assertIn('workflows: ["Dependency checks"]', self.workflow)
        self.assertIn("types: [completed]", self.workflow)

    def test_validation_uses_default_branch_code_before_pr_checkout(self):
        trusted = self.workflow.index("name: Checkout trusted maintenance scripts")
        validation = self.workflow.index("name: Validate existing PR")
        untrusted = self.workflow.index("name: Checkout dependency PR without write credentials")
        self.assertLess(trusted, validation)
        self.assertLess(validation, untrusted)
        self.assertIn("python3 .github/scripts/dependency_sync_pr.py", self.workflow)

    def test_publisher_revalidates_pr_without_running_pr_code(self):
        publisher = self.workflow.split("  publish:", 1)[1]
        self.assertIn("name: Revalidate PR before writeback", publisher)
        self.assertLess(publisher.index("Revalidate PR before writeback"), publisher.index("git apply --index"))
        self.assertIn('dependency_sync_pr.py"', publisher)
        self.assertIn("persist-credentials: false", publisher)


if __name__ == "__main__":
    unittest.main()
