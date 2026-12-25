"""The merge-tool check is on without any config, can be switched off, and leaves other tools alone."""
import unittest
from pathlib import Path

from support import CFG, GuardCase, g

DEFAULTS = g.load_config(Path("/nonexistent/config.toml"))
T3 = "mcp__t3-code__pull_request_merge"


class MergeToolsDefaultTest(GuardCase):
    cfg = DEFAULTS

    def merge(self, tool=T3, **tool_input):
        return self.decide("", tool=tool, tool_input=tool_input)

    def test_on_without_a_config(self):
        self.fake_gh(self.pr("main", self.GREEN))
        self.assertEqual(self.merge(number=5, repository="o/r"), "deny")
        self.fake_gh(self.pr("staging", self.GREEN))
        self.assertEqual(self.merge(number=5, repository="o/r"), "allow")

    def test_every_agents_tool_naming(self):
        self.fake_gh(self.pr("main", self.GREEN))
        for tool in ("mcp__github__merge_pull_request", "github-merge_pull_request", "mcp__github_merge_pull_request",
                     "mcp__linear__MergePullRequest", "mcp__linear__EnablePullRequestAutoMerge",
                     "mcp__x__enqueue_pull_request"):
            with self.subTest(tool=tool):
                self.assertEqual(self.merge(tool, owner="o", repo="r", pullNumber=5), "deny")

    def test_other_tools_are_untouched(self):
        for tool in ("Read", "mcp__github__get_pull_request", "mcp__github__create_pull_request",
                     "mcp__github__list_merged_pull_requests", "mcp__github__merge_branches",
                     "mcp__x__is_pull_request_merged", "mcp__x__pull_request_mergeable",
                     "mcp__x__get_pull_request_merge_status", "github-list_pull_requests",
                     "mcp__linear__MergeIssueLabels", "mcp__t3-code__pull_request_read"):
            with self.subTest(tool=tool):
                self.assertEqual(self.merge(tool, number=5), "allow")

    def test_switching_off_and_on(self):
        self.fake_gh(self.pr("main", self.GREEN))
        for optional, expected in (({"disable": ["merge_tools"]}, "allow"),
                                   ({"enable": ["merge_tools"], "disable": ["merge_tools"]}, "allow"),
                                   ({"enable": ["delegation"]}, "deny"),
                                   ({"enable": []}, "deny"),
                                   ({"enable": ["merge_tools"]}, "deny")):
            with self.subTest(optional=optional):
                self.cfg = {**CFG, "optional": optional}
                self.assertEqual(self.merge(number=5, repository="o/r"), expected)
                self.assertDecision("deny", "gh pr merge 5")  # gh is checked either way

    def test_a_misspelled_name_is_an_error(self):
        for optional in ({"disable": ["merge-tools"]}, {"enable": ["merge-tools"]}):
            with self.subTest(optional=optional), self.assertRaises(ValueError):
                g.load_optional(optional.get("enable", []), optional.get("disable", []))


if __name__ == "__main__":
    unittest.main()
