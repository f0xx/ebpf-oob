"""Host checks for the replay pipeline, catalogs, the tray settings shell, and init scripts."""

import json
import os
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
os.environ.setdefault("PYTHONPATH", str(ROOT / "clients" / "tray"))


class ReplayChain(unittest.TestCase):
    def test_warning_and_alarm_popups(self):
        binary = Path(os.environ.get("EBPF_OOB_BIN", ROOT / "target" / "debug" / "ebpf-oobd"))
        self.assertTrue(binary.is_file(), "ebpf-oobd is not built")
        catalog = ROOT / "i18n"
        from ebpf_oob_tray.notify import deliver, format_record

        with tempfile.TemporaryDirectory() as tmp:
            state = Path(tmp)
            completed = subprocess.run(
                [
                    str(binary),
                    "--config",
                    str(ROOT / "tests" / "fixtures" / "notify.json"),
                    "--replay",
                    str(ROOT / "mocks" / "sequences" / "ptrace_memfd_exec.json"),
                    "--oneshot",
                    "--state-dir",
                    str(state),
                    "--notify-out",
                    str(state / "notifications.json"),
                    "--i18n",
                    str(catalog),
                ],
                check=False,
                capture_output=True,
                text=True,
            )
            self.assertEqual(completed.returncode, 0, completed.stderr)
            document = json.loads((state / "notifications.json").read_text(encoding="utf-8"))
            notes = document["notifications"]
            self.assertEqual(notes[0]["kind"], "status")
            self.assertEqual(notes[0]["state"], "active")
            bands = [note["band_key"] for note in notes if note["kind"] == "activity"]
            self.assertEqual(bands, ["severity.warning", "severity.alarm"])
            warning_title, warning_body = format_record(notes[1], catalog)
            alarm_title, alarm_body = format_record(notes[2], catalog)
            self.assertEqual(warning_title, "WARNING")
            self.assertEqual(alarm_title, "ALARM")
            self.assertIn("trace_then_memfd", warning_body)
            self.assertIn("anon_exec_after_ptrace", alarm_body)
            self.assertGreater(deliver(notes[0], catalog), 0)
            self.assertGreater(deliver(notes[1], catalog), 0)
            self.assertGreater(deliver(notes[2], catalog), 0)
            metrics = (state / "metrics.prom").read_text(encoding="utf-8")
            self.assertIn("ebpf_oob_events_accepted_total 3", metrics)
            self.assertTrue((state / "corpus.bin").read_bytes().startswith(b"OOBPAT01"))
            reports = list((state / "reports").glob("*.json"))
            self.assertTrue(any("anon_exec_after_ptrace" in path.name for path in reports))
            raw_db = (state / "lookup.db").read_bytes()
            self.assertNotIn(b'"decision":"allow"', raw_db)


class Catalog(unittest.TestCase):
    def test_lc_all_beats_lang_and_c_is_english(self):
        from ebpf_oob_tray.i18n import translate

        with tempfile.TemporaryDirectory() as tmp:
            catalog = Path(tmp)
            shutil.copy(ROOT / "i18n" / "en.json", catalog / "en.json")
            (catalog / "xx.json").write_text(
                json.dumps({"menu.about": "XX-ABOUT"}),
                encoding="utf-8",
            )
            previous = {name: os.environ.get(name) for name in ("LC_ALL", "LC_MESSAGES", "LANG")}
            try:
                os.environ["LC_ALL"] = "xx_YY.UTF-8"
                os.environ["LC_MESSAGES"] = "en_US.UTF-8"
                os.environ["LANG"] = "C"
                self.assertEqual(translate(catalog, "menu.about"), "XX-ABOUT")
                os.environ["LC_ALL"] = "C"
                os.environ["LC_MESSAGES"] = "xx_YY.UTF-8"
                self.assertEqual(translate(catalog, "menu.about"), "XX-ABOUT")
                os.environ["LC_ALL"] = "C"
                os.environ["LC_MESSAGES"] = "C"
                os.environ["LANG"] = "C"
                self.assertEqual(translate(catalog, "menu.about"), "About")
            finally:
                for name, value in previous.items():
                    if value is None:
                        os.environ.pop(name, None)
                    else:
                        os.environ[name] = value


class SettingsShell(unittest.TestCase):
    def test_dialog_roundtrip(self):
        os.environ["QT_QPA_PLATFORM"] = "offscreen"
        from PySide6.QtWidgets import QApplication
        from ebpf_oob_tray.settings import SettingsDialog, about_text, save_mode

        application = QApplication.instance() or QApplication([])
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "ebpf-oob.json"
            shutil.copy(ROOT / "configs" / "ebpf-oob.example.json", path)
            self.assertEqual(save_mode(path, "notify")["mode"], "notify")
            dialog = SettingsDialog(path, ROOT / "i18n")
            self.assertEqual(dialog.mode.currentText(), "notify")
            dialog.mode.setCurrentText("audit")
            dialog._save()
            self.assertEqual(json.loads(path.read_text(encoding="utf-8"))["mode"], "audit")
            self.assertIn("Anton Afanasyeu", about_text(ROOT / "i18n"))
        self.assertIsNotNone(application)


class InitScripts(unittest.TestCase):
    def test_openrc_and_systemd_are_generated(self):
        init = os.environ.get("EBPF_OOB_INIT_DIR")
        if not init:
            build = ROOT / "build" / "init"
            if not (build / "ebpf-oobd").is_file():
                subprocess.run(
                    ["cmake", "-G", "Ninja", "-S", str(ROOT), "-B", str(ROOT / "build")],
                    check=True,
                )
            init = str(build)
        directory = Path(init)
        openrc = (directory / "ebpf-oobd").read_text(encoding="utf-8")
        systemd = (directory / "ebpf-oobd.service").read_text(encoding="utf-8")
        self.assertIn("#!/sbin/openrc-run", openrc)
        self.assertIn("ebpf-oobd", openrc)
        self.assertIn("[Service]", systemd)
        self.assertIn("ExecStart=", systemd)
        self.assertNotIn("@PREFIX@", openrc)
        self.assertNotIn("@SYSCONFDIR@", systemd)


if __name__ == "__main__":
    unittest.main()
