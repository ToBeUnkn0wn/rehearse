"""Platform details of `rehearse run`: Windows paths and programs, POSIX permissions."""

import os
import stat
import sys
import unittest

import _support as S
from rehearse import preflight


class WindowsPathPreflightTest(unittest.TestCase):
    def test_root_and_drive_relative_paths_are_outside(self):
        cwd = "C:\\work\\project"
        for arg in ("\\Users\\x\\project\\out.txt", "/Users/x/out.txt", "C:out.txt", "D:..\\x"):
            found = preflight.check(["python", "w.py", arg], None, cwd, nt=True)
            self.assertTrue(any(f["kind"] == "absolute-path-outside" and f["blocking"] for f in found), arg)
        for arg in ("/c", "/E", "out.txt", "sub\\out.txt", "https://example.com/x"):
            found = preflight.check(["robocopy", "a", "b", arg], None, cwd, nt=True)
            self.assertFalse(any(f["blocking"] for f in found), arg)


class RunPlatformTest(unittest.TestCase):
    def setUp(self):
        self.root = S.scratch("platform")
        self.home = os.path.join(self.root, "home")
        self.tmp = os.path.join(self.root, "tmp")
        self.work = os.path.join(self.root, "project")
        os.makedirs(self.work)

    def tearDown(self):
        S.remove(self.root)

    @unittest.skipUnless(os.name == "nt", "Windows paths")
    def test_strict_refuses_root_relative_path(self):
        target = os.path.splitdrive(os.path.join(self.work, "out.txt"))[1]  # \...\project\out.txt
        res = S.run_cli(["run", "--strict", "--", sys.executable, "-c", "import sys; open(sys.argv[1],'w')", target],
                        self.work, self.home, self.tmp)
        self.assertEqual(res.returncode, 2, res.stdout.decode())
        self.assertIn("root-relative", res.stderr.decode())
        self.assertFalse(os.path.exists(os.path.join(self.work, "out.txt")))

    @unittest.skipUnless(os.name == "nt", "cmd.exe program lookup")
    def test_batch_file_in_the_folder_runs_from_the_copy(self):
        with open(os.path.join(self.work, "build.bat"), "w", newline="\r\n") as f:
            f.write('@echo off\necho built> "%~dp0build-output.txt"\necho build ran\n')
        before = S.tree_hashes(self.work)
        rep, _ = S.run_json(["--", "build"], self.work, self.home, self.tmp)
        self.assertNotIn("error", rep["exit"], rep["exit"])
        self.assertEqual(rep["exit"]["code"], 0)
        self.assertIn("build ran", rep["exit"]["stdout_tail"])
        self.assertEqual([i["path"] for i in rep["files"]["added"]], ["build-output.txt"])
        self.assertEqual(before, S.tree_hashes(self.work), "the real build.bat must not run")

    @unittest.skipIf(os.name == "nt", "POSIX permissions")
    def test_runs_are_private(self):
        rep, _ = S.run_json(["--", sys.executable, "-c", "open('new.txt','w').write('x'); print('hi')"],
                            self.work, self.home, self.tmp)
        run_dir = os.path.join(self.home, "runs", rep["run_id"])
        for path in (os.path.join(self.home, "runs"), run_dir, os.path.join(self.tmp, "rehearse"),
                     os.path.join(self.tmp, "rehearse", "shadows")):
            self.assertEqual(stat.S_IMODE(os.stat(path).st_mode), 0o700, path)
        for name in ("report.json", "stdout.txt", "stderr.txt", os.path.join("files", "new.txt")):
            self.assertEqual(stat.S_IMODE(os.stat(os.path.join(run_dir, name)).st_mode), 0o600, name)


if __name__ == "__main__":
    unittest.main()
