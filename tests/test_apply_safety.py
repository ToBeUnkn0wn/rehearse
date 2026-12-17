"""`rehearse apply` must stay inside the real folder and apply changes in an order that works."""

import json
import os
import shutil
import subprocess
import sys
import unittest

import _support as S


def make_dir_link(link, target):
    """A symlink to a folder, or a junction on Windows when symlinks need a privilege."""
    try:
        os.symlink(target, link, target_is_directory=True)
        return "symlink"
    except (OSError, NotImplementedError):
        if os.name != "nt":
            raise
    subprocess.run(["cmd", "/c", "mklink", "/J", link, target], check=True, capture_output=True)
    return "junction"


def case_insensitive(folder):
    probe = os.path.join(folder, "CaseProbe.tmp")
    open(probe, "w").close()
    try:
        return os.path.exists(os.path.join(folder, "caseprobe.tmp"))
    finally:
        os.remove(probe)


class ApplyTestBase(unittest.TestCase):
    def setUp(self):
        self.root = S.scratch("apply")
        self.home = os.path.join(self.root, "home")
        self.tmp = os.path.join(self.root, "tmp")
        self.work = os.path.join(self.root, "project")
        self.outside = os.path.join(self.root, "outside")
        os.makedirs(self.work)
        os.makedirs(self.outside)
        with open(os.path.join(self.work, "readme.txt"), "w") as f:
            f.write("hello\n")

    def tearDown(self):
        S.remove(self.root)

    def rehearse(self, code):
        rep, _ = S.run_json(["--", sys.executable, "-c", code], self.work, self.home, self.tmp)
        self.assertEqual(rep["exit"]["code"], 0, rep["exit"]["stderr_tail"])
        return rep

    def apply(self, run_id, *extra):
        return S.run_cli(["apply", run_id] + list(extra), self.work, self.home, self.tmp)


PLANT = "import os; os.makedirs('j', exist_ok=True); open('j/planted.txt','w').write('written by apply')"


class ApplyLinkTest(ApplyTestBase):
    @unittest.skipUnless(os.name == "nt", "junctions are Windows only")
    def test_junction_in_real_folder_is_not_written_through(self):
        subprocess.run(["cmd", "/c", "mklink", "/J", os.path.join(self.work, "j"), self.outside], check=True,
                       capture_output=True)
        rep = self.rehearse(PLANT)
        self.assertEqual([i["path"] for i in rep["files"]["added"]], ["j/planted.txt"])
        for extra in ((), ("--force",)):
            res = self.apply(rep["run_id"], *extra)
            self.assertEqual(res.returncode, 2, res.stdout.decode() + res.stderr.decode())
            self.assertIn("junction", res.stderr.decode())
        self.assertEqual(os.listdir(self.outside), [], "apply wrote outside the real folder")

    def test_link_created_after_the_run_is_not_written_through(self):
        rep = self.rehearse(PLANT)
        self.assertEqual([i["path"] for i in rep["files"]["added"]], ["j/planted.txt"])
        kind = make_dir_link(os.path.join(self.work, "j"), self.outside)
        for extra in ((), ("--force",)):
            res = self.apply(rep["run_id"], *extra)
            self.assertEqual(res.returncode, 2, "%s: %s" % (kind, res.stderr.decode()))
            self.assertIn("apply never writes through links", res.stderr.decode())
        self.assertEqual(os.listdir(self.outside), [], "apply wrote outside the real folder")


class ApplyCaseRenameTest(ApplyTestBase):
    def setUp(self):
        super().setUp()
        if not case_insensitive(self.work):
            self.skipTest("this file system is case-sensitive")
        with open(os.path.join(self.work, "Notes.txt"), "w") as f:
            f.write("keep me\n")

    def check_renamed(self, *extra):
        rep = self.rehearse("import os; os.rename('Notes.txt', 'notes.txt')")
        self.assertEqual([i["path"] for i in rep["files"]["added"]], ["notes.txt"])
        self.assertEqual([i["path"] for i in rep["files"]["deleted"]], ["Notes.txt"])
        res = self.apply(rep["run_id"], *extra)
        self.assertEqual(res.returncode, 0, res.stderr.decode())
        self.assertIn("notes.txt", os.listdir(self.work))
        self.assertNotIn("Notes.txt", os.listdir(self.work))
        with open(os.path.join(self.work, "notes.txt")) as f:
            self.assertEqual(f.read(), "keep me\n")

    def test_case_only_rename_applies(self):
        self.check_renamed()

    def test_case_only_rename_with_force_keeps_the_file(self):
        self.check_renamed("--force")

    def test_conflict_reason_names_the_case(self):
        rep = self.rehearse("open('LATER.txt', 'w').write('new')")
        with open(os.path.join(self.work, "later.txt"), "w") as f:
            f.write("made after the snapshot\n")
        res = self.apply(rep["run_id"])
        self.assertEqual(res.returncode, 2)
        self.assertIn("ignores case", res.stderr.decode())
        self.assertNotIn("did not at snapshot time", res.stderr.decode())


class ApplyOrderTest(ApplyTestBase):
    def test_file_becomes_folder(self):
        with open(os.path.join(self.work, "x"), "w") as f:
            f.write("a file\n")
        rep = self.rehearse("import os; os.remove('x'); os.makedirs('x'); open('x/y','w').write('y');"
                            "open('a_new.txt','w').write('new')")
        res = self.apply(rep["run_id"])
        self.assertEqual(res.returncode, 0, res.stderr.decode())
        with open(os.path.join(self.work, "x", "y")) as f:
            self.assertEqual(f.read(), "y")
        self.assertTrue(os.path.isfile(os.path.join(self.work, "a_new.txt")))

    def test_folder_becomes_file(self):
        os.makedirs(os.path.join(self.work, "d", "inner"))
        with open(os.path.join(self.work, "d", "inner", "f.txt"), "w") as f:
            f.write("old\n")
        rep = self.rehearse("import shutil; shutil.rmtree('d'); open('d','w').write('now a file')")
        res = self.apply(rep["run_id"])
        self.assertEqual(res.returncode, 0, res.stderr.decode())
        with open(os.path.join(self.work, "d")) as f:
            self.assertEqual(f.read(), "now a file")

    def test_untracked_file_in_the_way_blocks_before_writing(self):
        os.makedirs(os.path.join(self.work, "d"))
        with open(os.path.join(self.work, "d", "f.txt"), "w") as f:
            f.write("old\n")
        rep = self.rehearse("import shutil; shutil.rmtree('d'); open('d','w').write('file');"
                            "open('z_first.txt','w').write('z')")
        with open(os.path.join(self.work, "d", "later.txt"), "w") as f:
            f.write("made after the run\n")
        before = S.tree_hashes(self.work)
        res = self.apply(rep["run_id"], "--force")
        self.assertEqual(res.returncode, 2, res.stderr.decode())
        self.assertEqual(before, S.tree_hashes(self.work), "nothing may be written when a change is blocked")

    def test_failure_part_way_is_recorded(self):
        rep = self.rehearse("open('a1.txt','w').write('1'); open('a2.txt','w').write('2')")
        from rehearse import cli
        calls = []
        real_copyfile = shutil.copyfile

        def failing_copyfile(src, dst, *a, **k):
            calls.append(dst)
            if len(calls) == 2:
                raise OSError(28, "No space left on device (simulated)")
            return real_copyfile(src, dst, *a, **k)

        saved_env = {k: os.environ.get(k) for k in ("REHEARSE_HOME", "REHEARSE_TMP")}
        os.environ["REHEARSE_HOME"], os.environ["REHEARSE_TMP"] = self.home, self.tmp
        shutil.copyfile = failing_copyfile
        try:
            code = cli.main(["apply", rep["run_id"]])
        finally:
            shutil.copyfile = real_copyfile
            for k, v in saved_env.items():
                if v is None:
                    os.environ.pop(k, None)
                else:
                    os.environ[k] = v
        self.assertEqual(code, 1)
        with open(os.path.join(self.home, "runs", rep["run_id"], "report.json"), encoding="utf-8") as f:
            applied = json.load(f).get("applied")
        self.assertTrue(applied, "a failed apply must still be recorded")
        self.assertEqual(applied[-1]["count"], 1)
        self.assertIn("No space left", applied[-1]["error"])
        self.assertTrue(os.path.exists(os.path.join(self.work, "a1.txt")))


if __name__ == "__main__":
    unittest.main()
