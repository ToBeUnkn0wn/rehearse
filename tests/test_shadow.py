import os
import subprocess
import sys
import time
import unittest

import _support as S


def _pid_alive(pid):
    time.sleep(1)
    if os.name == "nt":
        out = subprocess.run(["tasklist", "/FI", "PID eq %d" % pid, "/NH"], capture_output=True, text=True).stdout
        return str(pid) in out
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    except PermissionError:
        return True
    return True

CHANGE_CODE = (
    "import os\n"
    "open('new.txt','w').write('brand new\\n')\n"
    "s = open('a.txt').read(); open('a.txt','w').write(s.replace('two','TWO'))\n"
    "os.remove('b.txt')\n"
    "os.makedirs(os.path.join(os.path.expanduser('~'), '.cache-test'), exist_ok=True)\n"
    "open(os.path.join(os.path.expanduser('~'), '.cache-test', 'state'),'w').write('x')\n"
    "print('done')\n"
)


class ShadowRunTest(unittest.TestCase):
    def setUp(self):
        self.root = S.scratch("shadow")
        self.home = os.path.join(self.root, "home")
        self.tmp = os.path.join(self.root, "tmp")
        self.work = os.path.join(self.root, "project")
        os.makedirs(os.path.join(self.work, "sub"))
        with open(os.path.join(self.work, "a.txt"), "w", encoding="utf-8") as f:
            f.write("one\ntwo\nthree\n")
        with open(os.path.join(self.work, "b.txt"), "w", encoding="utf-8") as f:
            f.write("to be deleted\n")
        with open(os.path.join(self.work, "sub", "data.bin"), "wb") as f:
            f.write(bytes(range(256)) * 4)

    def tearDown(self):
        S.remove(self.root)

    def test_create_edit_delete_reported_and_real_dir_untouched(self):
        before = S.tree_hashes(self.work)
        rep, _ = S.run_json(["--", sys.executable, "-c", CHANGE_CODE], self.work, self.home, self.tmp)
        after = S.tree_hashes(self.work)
        self.assertEqual(before, after, "the real directory must be byte-identical")

        self.assertEqual(rep["exit"]["code"], 0)
        self.assertIn("done", rep["exit"]["stdout_tail"])
        files = rep["files"]
        self.assertEqual([i["path"] for i in files["added"]], ["new.txt"])
        self.assertEqual([i["path"] for i in files["modified"]], ["a.txt"])
        self.assertEqual([i["path"] for i in files["deleted"]], ["b.txt"])
        diff = "\n".join(files["modified"][0]["diff"])
        self.assertIn("-two", diff)
        self.assertIn("+TWO", diff)
        self.assertIn("+brand new", "\n".join(files["added"][0]["diff"]))
        # the home write landed in the redirected home, not in the real one
        self.assertTrue(any(h["path"].endswith(".cache-test/state") for h in files["home_writes"]))
        self.assertFalse(os.path.exists(os.path.join(os.path.expanduser("~"), ".cache-test", "state")))
        c = rep["containment"]
        self.assertTrue(c["real_dir_unchanged"])
        joined = "\n".join(c["contained"] + c["not_contained"])
        self.assertIn("Working directory copied: yes", joined)
        self.assertIn("Home redirected: yes", joined)
        self.assertIn("Writes to absolute paths outside the copy are NOT contained", joined)
        # the shadow copy is removed unless --keep-shadow
        self.assertFalse(os.path.exists(rep["command"]["cwd_shadow"]))

    def test_apply_then_conflict(self):
        rep, _ = S.run_json(["--", sys.executable, "-c", CHANGE_CODE], self.work, self.home, self.tmp)
        res = S.run_cli(["apply", rep["run_id"]], self.work, self.home, self.tmp)
        self.assertEqual(res.returncode, 0, res.stderr.decode())
        with open(os.path.join(self.work, "a.txt"), encoding="utf-8") as f:
            self.assertEqual(f.read(), "one\nTWO\nthree\n")
        with open(os.path.join(self.work, "new.txt"), encoding="utf-8") as f:
            self.assertEqual(f.read(), "brand new\n")
        self.assertFalse(os.path.exists(os.path.join(self.work, "b.txt")))
        # applying the same run again conflicts (new.txt exists, a.txt changed)
        again = S.run_cli(["apply", rep["run_id"]], self.work, self.home, self.tmp)
        self.assertEqual(again.returncode, 2)

    def test_apply_refuses_when_real_file_changed(self):
        rep, _ = S.run_json(["--", sys.executable, "-c", CHANGE_CODE], self.work, self.home, self.tmp)
        with open(os.path.join(self.work, "a.txt"), "w", encoding="utf-8") as f:
            f.write("someone else edited this\n")
        before = S.tree_hashes(self.work)
        res = S.run_cli(["apply", rep["run_id"]], self.work, self.home, self.tmp)
        self.assertEqual(res.returncode, 2)
        self.assertIn("a.txt", res.stderr.decode())
        self.assertEqual(before, S.tree_hashes(self.work), "nothing may be written when there is a conflict")
        forced = S.run_cli(["apply", rep["run_id"], "--force"], self.work, self.home, self.tmp)
        self.assertEqual(forced.returncode, 0, forced.stderr.decode())
        with open(os.path.join(self.work, "a.txt"), encoding="utf-8") as f:
            self.assertEqual(f.read(), "one\nTWO\nthree\n")

    def test_runs_show_clean(self):
        rep, _ = S.run_json(["--", sys.executable, "-c", "print(1)"], self.work, self.home, self.tmp)
        listing = S.run_cli(["runs"], self.work, self.home, self.tmp)
        self.assertIn(rep["run_id"], listing.stdout.decode())
        shown = S.run_cli(["show", rep["run_id"]], self.work, self.home, self.tmp)
        self.assertIn("Containment", shown.stdout.decode())
        cleaned = S.run_cli(["clean"], self.work, self.home, self.tmp)
        self.assertEqual(cleaned.returncode, 0)
        self.assertFalse(os.path.exists(os.path.join(self.home, "runs", rep["run_id"])))

    def test_exclude_and_max_size(self):
        rep, _ = S.run_json(["--exclude", "sub", "--", sys.executable, "-c",
                             "import os; print(os.path.exists('sub'))"], self.work, self.home, self.tmp)
        self.assertIn("False", rep["exit"]["stdout_tail"])
        self.assertIn("Excluded paths were not copied", "\n".join(rep["containment"]["not_contained"]))
        res = S.run_cli(["run", "--max-size", "0.0001", "--", sys.executable, "-c", "print(1)"],
                        self.work, self.home, self.tmp)
        self.assertEqual(res.returncode, 2)
        self.assertIn("--max-size", res.stderr.decode())

    def test_timeout_kills_tree(self):
        code = ("import subprocess, sys, time\n"
                "subprocess.Popen([sys.executable, '-c', 'import time; time.sleep(60)'])\n"
                "time.sleep(60)\n")
        rep, _ = S.run_json(["--timeout", "3", "--", sys.executable, "-c", code], self.work, self.home, self.tmp,
                            timeout=60)
        self.assertTrue(rep["exit"]["timed_out"])
        self.assertLess(rep["duration_s"], 40)

    def test_leftover_background_process_is_stopped(self):
        pid_file = os.path.join(self.root, "grandchild.pid")
        code = ("import subprocess, sys\n"
                "subprocess.Popen([sys.executable, '-c', "
                "'import os, sys, time; open(sys.argv[1], \"w\").write(str(os.getpid())); time.sleep(60)', sys.argv[1]])\n"
                "import time; time.sleep(2)\n"
                "print('parent exiting')\n")
        rep, _ = S.run_json(["--", sys.executable, "-c", code, pid_file], self.work, self.home, self.tmp, timeout=90)
        self.assertLess(rep["duration_s"], 30, "rehearse must not wait for the background process")
        self.assertIn("parent exiting", rep["exit"]["stdout_tail"])
        with open(pid_file) as f:
            pid = int(f.read())
        self.assertFalse(_pid_alive(pid), "the background process should have been killed")

    def test_shell_mode(self):
        res = S.run_json(["--shell", "echo hello> out.txt"], self.work, self.home, self.tmp)[0]
        self.assertEqual([i["path"] for i in res["files"]["added"]], ["out.txt"])
        self.assertFalse(os.path.exists(os.path.join(self.work, "out.txt")))

    def test_symlink_copied_as_link_and_flagged(self):
        outside = os.path.join(self.root, "outside-target.txt")
        with open(outside, "w") as f:
            f.write("real\n")
        try:
            os.symlink(outside, os.path.join(self.work, "link.txt"))
        except (OSError, NotImplementedError) as exc:
            self.skipTest("cannot create symlinks here: %s" % exc)
        from rehearse import shadow
        dst = os.path.join(self.root, "copy")
        snap, notes = shadow.copy_tree(self.work, dst)
        self.assertEqual(snap["link.txt"]["type"], "link")
        self.assertTrue(os.path.islink(os.path.join(dst, "link.txt")))
        self.assertTrue(any("points outside the copy" in n for n in notes))

    def test_real_home_is_reported(self):
        rep, _ = S.run_json(["--real-home", "--", sys.executable, "-c", "print(1)"], self.work, self.home, self.tmp)
        self.assertIsNone(rep["files"]["home_writes"])
        self.assertIn("Home redirected: NO", "\n".join(rep["containment"]["not_contained"]))

    def test_write_outside_copy_is_detected(self):
        target = os.path.join(self.work, "a.txt")
        code = "open(%r, 'a').write('escaped\\n')" % target
        rep, _ = S.run_json(["--", sys.executable, "-c", code], self.work, self.home, self.tmp)
        self.assertFalse(rep["containment"]["real_dir_unchanged"])
        self.assertIn("CHANGED", "\n".join(rep["containment"]["not_contained"]))


class PreflightTest(unittest.TestCase):
    def setUp(self):
        self.root = S.scratch("preflight")
        self.home = os.path.join(self.root, "home")
        self.tmp = os.path.join(self.root, "tmp")
        self.work = os.path.join(self.root, "project")
        os.makedirs(self.work)

    def tearDown(self):
        S.remove(self.root)

    def test_strict_refuses_ssh(self):
        res = S.run_cli(["run", "--strict", "--", "ssh", "example.com", "true"], self.work, self.home, self.tmp)
        self.assertEqual(res.returncode, 2)
        self.assertIn("ssh", res.stderr.decode())
        self.assertFalse(os.path.exists(os.path.join(self.home, "runs")), "no run may start")

    def test_strict_refuses_outside_absolute_path(self):
        outside = os.path.join(self.root, "elsewhere.txt")
        res = S.run_cli(["run", "--strict", "--", sys.executable, "-c", "pass", outside],
                        self.work, self.home, self.tmp)
        self.assertEqual(res.returncode, 2)
        self.assertIn("outside the working directory", res.stderr.decode())

    def test_without_strict_it_warns_and_runs(self):
        outside = os.path.join(self.root, "elsewhere.txt")
        rep, _ = S.run_json(["--", sys.executable, "-c", "print('ran')", outside], self.work, self.home, self.tmp)
        self.assertIn("ran", rep["exit"]["stdout_tail"])
        self.assertTrue(any("outside the working directory" in w for w in rep["warnings"]))

    def test_preflight_unit(self):
        from rehearse import preflight
        found = preflight.check(["env", "FOO=1", "psql", "-h", "db"], None, self.work)
        self.assertTrue(any(f["kind"] == "raw-network-program" for f in found))
        found = preflight.check([], "echo hi && rsync -a . host:dst", self.work)
        self.assertTrue(any(f["kind"] == "raw-network-program" for f in found))
        found = preflight.check(["git", "commit", "-m", "ssh"], None, self.work)
        self.assertFalse(any(f["blocking"] for f in found))
        found = preflight.check(["powershell", "-Command", "Invoke-WebRequest https://x"], None, self.work)
        self.assertTrue(any(f["kind"] == "powershell-proxy" and f["blocking"] for f in found))
        found = preflight.check(["powershell", "-Command", "Get-ChildItem"], None, self.work)
        self.assertFalse(any(f["blocking"] for f in found))


if __name__ == "__main__":
    unittest.main()
