import importlib.machinery
import importlib.util
import json
import unittest
from pathlib import Path
from unittest.mock import MagicMock, patch

KDE_SCRIPT = Path(__file__).resolve().parent.parent / "kde" / "secure-profiled-kde"
loader = importlib.machinery.SourceFileLoader("secure_profiled_kde", str(KDE_SCRIPT))
spec = importlib.util.spec_from_loader("secure_profiled_kde", loader)
kde_mod = importlib.util.module_from_spec(spec)
loader.exec_module(kde_mod)


class TestKdeFrontend(unittest.TestCase):
    @patch("subprocess.run")
    def test_bus_call_unwraps_single_string_and_handles_empty_list(self, mock_run):
        mock_run.return_value = MagicMock(
            returncode=0,
            stdout='{"type":"s","data":["{\\"active_profile\\":\\"base\\"}"]}',
            stderr="",
        )
        res = kde_mod.bus_call("GetStatus")
        self.assertEqual(json.loads(res)["active_profile"], "base")

        mock_run.return_value = MagicMock(
            returncode=0, stdout='{"type":"as","data":[]}', stderr=""
        )
        self.assertEqual(kde_mod.bus_call("ListProfiles"), [])

    @patch("subprocess.run")
    def test_bus_call_raises_on_polkit_denial_and_returns_none_on_empty_stdout(self, mock_run):
        mock_run.return_value = MagicMock(
            returncode=1, stdout="", stderr="AccessDenied: Not authorized by Polkit"
        )
        with self.assertRaisesRegex(RuntimeError, "Polkit"):
            kde_mod.bus_call("ApplyProfile", "st", "server-hardened", "30")

        mock_run.return_value = MagicMock(returncode=0, stdout="", stderr="")
        self.assertIsNone(kde_mod.bus_call("TriggerDriftCheck"))

    @patch("subprocess.Popen")
    @patch("subprocess.run")
    def test_fallback_without_pyqt6_opens_cockpit_via_kdialog(self, mock_run, mock_popen):
        mock_run.side_effect = [
            MagicMock(
                returncode=0,
                stdout='{"type":"s","data":["{\\"active_profile\\":\\"laptop-mobile\\",\\"recovery_required\\":false}"]}',
                stderr="",
            ),
            MagicMock(returncode=0, stdout="", stderr=""),
        ]
        with patch.object(kde_mod, "try_pyqt6", return_value=False):
            kde_mod.main()

        self.assertEqual(mock_run.call_count, 2)
        self.assertEqual(mock_run.call_args_list[1].args[0][0], "kdialog")
        mock_popen.assert_called_once_with(
            ["xdg-open", "http://localhost:9090/secure-profiled"]
        )


if __name__ == "__main__":
    unittest.main(verbosity=2)
