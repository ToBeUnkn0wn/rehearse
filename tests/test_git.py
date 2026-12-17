"""Git commands in the rehearsal must not be able to change the real repository."""

import os
import shutil
import subprocess
import sys
import unittest

import _support as S

GIT = shutil.which("git")
IDENTITY = ["-c", "user.name=rehearse-test", "-c", "user.email=test@example.com", "-c", "commit.gpgsign=false"]


def git(cwd, *args):
    res = subprocess.run([GIT] + IDENTITY + list(args), cwd=cwd, capture_output=True, text=True)
    if res.returncode != 0:
        raise AssertionError("git %s failed: %s" % (" ".join(args), res.stderr))
    return res.stdout.strip()


@unittest.skipUnless(GIT, "git is not on PATH")
class GitContainmentTest(unittest.TestCase):
    def setUp(self):
        self.root = S.scratch("git")
        self.home = os.path.join(self.root, "home")
        self.tmp = os.path.join(self.root, "tmp")
        self.main = os.path.join(self.root, "main")
        os.makedirs(os.path.join(self.main, "sub"))
        git(self.main, "init", "-q", "-b", "main")
        with open(os.path.join(self.main, "a.txt"), "w") as f:
            f.write("one\n")
        with open(os.path.join(self.main, "sub", "b.txt"), "w") as f:
            f.write("two\n")
        git(self.main, "add", ".")
        git(self.main, "commit", "-q", "-m", "first")

    def tearDown(self):
        S.remove(self.root)

    def commit_in_rehearsal(self, cwd, tmp=None, env_extra=None):
        args = ["run", "--json", "--", GIT] + IDENTITY + ["commit", "--allow-empty", "-m", "made inside rehearsal"]
        env = S.cli_env(self.home, tmp or self.tmp)
        env.update(env_extra or {})
        res = subprocess.run([sys.executable, "-m", "rehearse"] + args, cwd=cwd, env=env, capture_output=True,
                             timeout=120)
        self.assertEqual(res.returncode, 0, res.stderr.decode("utf-8", "replace"))
        import json
        return json.loads(res.stdout.decode("utf-8"))

    def test_linked_worktree_git_dir_is_not_shared(self):
        wt = os.path.join(self.root, "wt")
        git(self.main, "worktree", "add", "-q", "-b", "feature", wt)
        before = {b: git(self.main, "rev-parse", b) for b in ("main", "feature")}
        rep = self.commit_in_rehearsal(wt)
        self.assertEqual(rep["exit"]["code"], 0, rep["exit"]["stderr_tail"])  # git worked on its own copy
        after = {b: git(self.main, "rev-parse", b) for b in ("main", "feature")}
        self.assertEqual(before, after, "a commit in the rehearsal moved a real branch")
        self.assertEqual(git(wt, "status", "--porcelain"), "")
        files = rep["files"]
        self.assertEqual(files["added"] + files["modified"] + files["deleted"], [],
                         "the rewritten .git file must not show up as a change")
        self.assertIn("own git dir", "\n".join(rep["containment"]["contained"]))
        self.assertFalse(rep["containment"]["not_contained"] and
                         any(s.startswith("Git:") for s in rep["containment"]["not_contained"]))

    def test_plain_git_folder_is_copied(self):
        head = git(self.main, "rev-parse", "HEAD")
        rep = self.commit_in_rehearsal(self.main)
        self.assertEqual(rep["exit"]["code"], 0, rep["exit"]["stderr_tail"])
        self.assertEqual(git(self.main, "rev-parse", "HEAD"), head)
        self.assertTrue(any(i["path"].startswith(".git/") for i in rep["files"]["added"] + rep["files"]["modified"]))

    def test_repository_above_the_folder_is_not_found(self):
        # the rehearsal's temp folder sits inside the repository (like a home folder that is a repository)
        head = git(self.main, "rev-parse", "HEAD")
        tmp_inside_repo = os.path.join(self.main, "tmp-rehearse")
        rep = self.commit_in_rehearsal(os.path.join(self.main, "sub"), tmp=tmp_inside_repo)
        self.assertNotEqual(rep["exit"]["code"], 0, "git must not find the real repository from the copy")
        self.assertEqual(git(self.main, "rev-parse", "HEAD"), head)
        self.assertIn("inside the git repository", "\n".join(rep["containment"]["contained"]))

    def test_git_dir_that_cannot_be_copied_is_reported(self):
        broken = os.path.join(self.root, "broken")
        os.makedirs(broken)
        with open(os.path.join(broken, ".git"), "w") as f:
            f.write("gitdir: %s\n" % os.path.join(self.root, "no-such-git-dir"))
        res = S.run_cli(["run", "--strict", "--", sys.executable, "-c", "print('ran')"], broken, self.home, self.tmp)
        self.assertEqual(res.returncode, 2, res.stdout.decode())
        self.assertIn("CAN change the real repository", res.stderr.decode())
        rep, _ = S.run_json(["--", sys.executable, "-c", "print('ran')"], broken, self.home, self.tmp)
        self.assertIn("CAN change the real repository", "\n".join(rep["containment"]["not_contained"]))

    def test_git_dir_variable_is_removed(self):
        head = git(self.main, "rev-parse", "HEAD")
        elsewhere = os.path.join(self.root, "plain")
        os.makedirs(elsewhere)
        rep = self.commit_in_rehearsal(elsewhere, env_extra={"GIT_DIR": os.path.join(self.main, ".git"),
                                                             "GIT_WORK_TREE": self.main})
        self.assertEqual(git(self.main, "rev-parse", "HEAD"), head)
        self.assertIn("GIT_DIR", "\n".join(rep["containment"]["contained"]))


if __name__ == "__main__":
    unittest.main()
