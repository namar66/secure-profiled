import importlib.machinery
import importlib.util
import json
import sys
import tomllib
import unittest
from pathlib import Path
from unittest.mock import MagicMock, patch

KDE_SCRIPT = Path(__file__).resolve().parent.parent / "kde" / "secure-profiled-kde"
loader = importlib.machinery.SourceFileLoader("secure_profiled_kde", str(KDE_SCRIPT))
spec = importlib.util.spec_from_loader("secure_profiled_kde", loader)
kde_mod = importlib.util.module_from_spec(spec)
loader.exec_module(kde_mod)
helpers_mod = importlib.import_module("helpers")
builder_mod = importlib.import_module("builder_tab")


class TestKdeFrontend(unittest.TestCase):
    @patch("subprocess.run")
    def test_bus_call_unwraps_single_string_and_uses_end_of_options_and_timeout(self, mock_run):
        mock_run.return_value = MagicMock(
            returncode=0,
            stdout='{"type":"s","data":["{\\"active_profile\\":\\"base\\"}"]}',
            stderr="",
        )
        res = kde_mod.bus_call("GetStatus")
        self.assertEqual(json.loads(res)["active_profile"], "base")
        cmd = mock_run.call_args.args[0]
        self.assertIn("--", cmd)
        self.assertEqual(mock_run.call_args.kwargs.get("timeout"), 10)

        mock_run.return_value = MagicMock(
            returncode=0, stdout='{"type":"as","data":[]}', stderr=""
        )
        self.assertEqual(kde_mod.bus_call("ListProfiles", timeout=5), [])
        self.assertEqual(mock_run.call_args.kwargs.get("timeout"), 5)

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
            ["xdg-open", "https://localhost:9090/secure-profiled"]
        )

    def test_suggest_custom_profile_name_avoids_overwriting_active_and_existing(self):
        self.assertEqual(kde_mod.suggest_custom_profile_name("laptop-mobile"), "laptop-mobile-custom")
        self.assertEqual(
            kde_mod.suggest_custom_profile_name(
                "laptop-mobile-custom",
                existing_profiles=["laptop-mobile", "laptop-mobile-custom"],
            ),
            "laptop-mobile-custom-2",
        )
        self.assertEqual(
            kde_mod.suggest_custom_profile_name(
                "laptop-mobile-custom-2",
                existing_profiles=["laptop-mobile", "laptop-mobile-custom", "laptop-mobile-custom-2"],
            ),
            "laptop-mobile-custom-3",
        )
        self.assertEqual(kde_mod.suggest_custom_profile_name("<none>"), "custom-host")

    def test_build_derived_profile_toml_escapes_description_and_respects_timeout(self):
        t_sysctl = kde_mod.build_derived_profile_toml(
            name="laptop-mobile-custom",
            inherits='laptop"quoted',
            subsystem="sysctl",
            key="kernel.kptr_restrict",
            value="2",
            rationale="Hardened kernel pointer hiding",
            rollback_timeout=60,
        )
        self.assertIn('description = "Custom profile derived from laptop\\"quoted via KDE GUI"', t_sysctl)
        self.assertIn('inherits = "laptop\\"quoted"', t_sysctl)
        self.assertIn("rollback_timeout = 60", t_sysctl)
        self.assertIn('"kernel.kptr_restrict" = 2', t_sysctl)
        self.assertIn('"kernel.kptr_restrict" = "Hardened kernel pointer hiding"', t_sysctl)

        t_res = kde_mod.build_derived_profile_toml(
            name="laptop-mobile-custom",
            inherits="laptop-mobile",
            subsystem="resolved",
            key="DNSSEC",
            value="yes",
        )
        self.assertIn("[network.resolved]", t_res)
        self.assertIn('dnssec = "yes"', t_res)

        t_fw = kde_mod.build_derived_profile_toml(
            name="laptop-mobile-custom",
            inherits="laptop-mobile",
            subsystem="firewalld",
            key="default_zone",
            value="drop",
            rationale="Strict public Wi-Fi isolation",
        )
        self.assertIn("[network.firewall]", t_fw)
        self.assertIn('default_zone = "drop"', t_fw)
        self.assertIn('"firewalld.default_zone" = "Strict public Wi-Fi isolation"', t_fw)

    def test_toml_escaping_roundtrips_emoji_and_control_characters(self) -> None:
        value = "Emoji 😀\x00\x07\x7f"
        rendered = kde_mod.build_derived_profile_toml(
            name="unicode-custom",
            inherits="base",
            subsystem="sysctl",
            key="kernel.kptr_restrict",
            value="2",
            rationale=value,
        )

        self.assertIn("😀", rendered)
        self.assertIn("\\u007F", rendered)
        self.assertNotIn("\\ud83d\\ude00", rendered)
        parsed = tomllib.loads(rendered)
        self.assertEqual(parsed["rationale"]["kernel.kptr_restrict"], value)

    def test_toml_escape_rejects_unpaired_surrogate(self) -> None:
        with self.assertRaises(UnicodeEncodeError):
            helpers_mod._toml_escape(chr(0xD800))

    def test_resolved_choices_match_validation(self) -> None:
        self.assertEqual(
            kde_mod.resolved_value_choices("DNSSEC"),
            ["yes", "no", "allow-downgrade"],
        )
        self.assertEqual(
            kde_mod.resolved_value_choices("DNSOverTLS"),
            ["yes", "no", "opportunistic"],
        )
        self.assertEqual(
            kde_mod.resolved_value_choices("LLMNR"),
            ["no", "resolve", "yes"],
        )
        self.assertEqual(
            kde_mod.resolved_value_choices("MulticastDNS"),
            ["no", "resolve", "yes"],
        )

    def test_one_way_warnings_use_selected_choice_irreversible_metadata(self) -> None:
        catalog = [
            {
                "key": "kernel.yama.ptrace_scope",
                "one_way_lock": True,
                "choices": [
                    {"value": "2", "label": "Admin-only attach", "irreversible": False},
                    {"value": "3", "label": "No attach", "irreversible": True},
                ],
            },
            {
                "key": "kernel.unprivileged_bpf_disabled",
                "one_way_lock": True,
                "choices": [
                    {"value": "1", "label": "Permanent", "irreversible": True},
                    {"value": "2", "label": "Temporary", "irreversible": False},
                ],
            },
        ]
        key = "kernel.yama.ptrace_scope"
        self.assertEqual(
            helpers_mod.irreversible_sysctl_selections(catalog, {key: 2}),
            [],
        )
        selected = helpers_mod.irreversible_sysctl_selections(catalog, {key: 3})
        self.assertEqual(len(selected), 1)
        self.assertEqual(selected[0]["value"], 3)
        self.assertIn("requires a reboot", helpers_mod.format_one_way_selection(selected[0]))

        bpf_key = "kernel.unprivileged_bpf_disabled"
        self.assertEqual(
            helpers_mod.irreversible_sysctl_selections(catalog, {bpf_key: 2}),
            [],
        )
        self.assertEqual(
            len(helpers_mod.irreversible_sysctl_selections(catalog, {bpf_key: 1})),
            1,
        )
        self.assertEqual(
            helpers_mod.irreversible_sysctl_selections(catalog, {"unknown.key": 1}),
            [],
        )

    def test_sysctl_selection_rejects_typo_and_empty_input(self) -> None:
        key = "kernel.yama.ptrace_scope"
        selected = {key: 2}
        invalid_keys = set()

        self.assertFalse(
            builder_mod.update_sysctl_selection(selected, invalid_keys, key, "typo")
        )
        self.assertEqual(selected, {})
        self.assertEqual(invalid_keys, {key})

        self.assertFalse(
            builder_mod.update_sysctl_selection(selected, invalid_keys, key, "")
        )
        self.assertEqual(selected, {})
        self.assertEqual(invalid_keys, {key})

    def test_sysctl_selection_recovers_after_valid_correction(self) -> None:
        key = "kernel.yama.ptrace_scope"
        selected = {}
        invalid_keys = {key}

        self.assertTrue(
            builder_mod.update_sysctl_selection(selected, invalid_keys, key, "3")
        )
        self.assertEqual(selected, {key: 3})
        self.assertEqual(invalid_keys, set())

    def test_builder_save_blocks_invalid_sysctl_before_preview_or_dbus(self) -> None:
        source = (Path(__file__).resolve().parent.parent / "kde" / "builder_tab.py").read_text()
        save_body = source.split("def on_builder_save", 1)[1].split("return ProfileBuilderMixin", 1)[0]
        guard = save_body.index("self.bld_invalid_sysctl_keys")
        self.assertIn("Invalid Sysctl Value", save_body)
        self.assertLess(guard, save_body.index("self.on_builder_preview()"))
        self.assertLess(guard, save_body.index('"SaveCustomProfile"'))

    def test_builder_save_confirms_one_way_before_dbus_save(self) -> None:
        source = (Path(__file__).resolve().parent.parent / "kde" / "builder_tab.py").read_text()
        save_body = source.split("def on_builder_save", 1)[1].split("return ProfileBuilderMixin", 1)[0]
        self.assertIn("_confirm_builder_one_way", save_body)
        self.assertLess(
            save_body.index("_confirm_builder_one_way"),
            save_body.index('"SaveCustomProfile"'),
        )

    def test_builder_manual_toml_is_reviewed_and_saved_with_acknowledgment(self) -> None:
        qt_gui = MagicMock()
        qt_widgets = MagicMock()
        with patch.dict(
            sys.modules,
            {
                "PyQt6": MagicMock(),
                "PyQt6.QtGui": qt_gui,
                "PyQt6.QtWidgets": qt_widgets,
            },
        ):
            mixin = builder_mod.create_profile_builder_mixin()
        manual_toml = (
            '[meta]\nname = "manual"\n\n[kernel.sysctl]\n'
            '"kernel.yama.ptrace_scope" = 3\n'
        )
        selections = [{
            "key": "kernel.yama.ptrace_scope",
            "value": "3",
            "label": "No attach",
        }]
        fake = MagicMock()
        fake.bld_name_edit.text.return_value.strip.return_value = "manual"
        fake.bld_invalid_sysctl_keys = set()
        fake.bld_toml_edit.toPlainText.return_value = manual_toml
        fake.bld_preview_dirty = True
        fake.bld_toml_dirty = True
        fake.bld_sign_chk.isChecked.return_value = False
        fake._confirm_builder_one_way.return_value = True

        def fake_bus_call(method, *args, **kwargs):
            if method == "ReviewCustomProfile":
                self.assertEqual(args, ("ss", "manual", manual_toml))
                return json.dumps(selections)
            if method == "SaveCustomProfileWithOneWayAcknowledgment":
                self.assertEqual(args[0], "ssbb")
                self.assertEqual(args[1], "manual")
                self.assertEqual(args[2], manual_toml)
                self.assertEqual(args[4], "true")
                return "/tmp/manual.toml"
            raise AssertionError(f"unexpected D-Bus method: {method}")

        with (
            patch.object(builder_mod, "bus_call", side_effect=fake_bus_call) as bus_mock,
            patch.object(qt_widgets.QMessageBox, "question", return_value=qt_widgets.QMessageBox.StandardButton.No),
        ):
            mixin.on_builder_save(fake)

        self.assertEqual(
            [call.args[0] for call in bus_mock.call_args_list],
            ["ReviewCustomProfile", "SaveCustomProfileWithOneWayAcknowledgment"],
        )
        fake.update_builder_one_way_warnings.assert_called_once_with(selections)
        fake._confirm_builder_one_way.assert_called_once_with(selections)
        self.assertFalse(fake.bld_toml_dirty)
        self.assertFalse(fake.bld_preview_dirty)

    def test_manual_toml_edit_marks_dirty_and_apply_reviews_profile(self) -> None:
        builder_source = (Path(__file__).resolve().parent.parent / "kde" / "builder_tab.py").read_text()
        self.assertIn("self.bld_toml_edit.textChanged.connect(self._mark_toml_dirty)", builder_source)
        self.assertIn("self.bld_preview_dirty and not self.bld_toml_dirty", builder_source)
        save_body = builder_source.split("def on_builder_save", 1)[1].split("return ProfileBuilderMixin", 1)[0]
        self.assertLess(save_body.index("ReviewCustomProfile"), save_body.index("_confirm_builder_one_way(selections)"))
        self.assertIn("SaveCustomProfileWithOneWayAcknowledgment", save_body)
        self.assertLess(save_body.index("ReviewProfile"), save_body.index("ApplyProfileWithOneWayAcknowledgment"))
        self.assertIn('"stb"', save_body)

        kde_source = (Path(__file__).resolve().parent.parent / "kde" / "secure-profiled-kde").read_text()
        apply_body = kde_source.split("def on_apply", 1)[1].split("def on_confirm", 1)[0]
        self.assertLess(apply_body.index("ReviewProfile"), apply_body.index("ApplyProfile"))
        self.assertIn("_confirm_builder_one_way(selections, action=\"Apply\")", apply_body)
        self.assertIn("ApplyProfileWithOneWayAcknowledgment", apply_body)
        self.assertIn('"stb"', apply_body)

        dialog_body = kde_source.split("def open_edit_dialog", 1)[1].split("def render_repair_text", 1)[0]
        self.assertIn("review_and_save_custom_profile(", dialog_body)
        self.assertNotIn('"SaveCustomProfile"', dialog_body)
        self.assertLess(dialog_body.index("ReviewProfile"), dialog_body.index("ApplyProfileWithOneWayAcknowledgment"))
        self.assertIn("_confirm_builder_one_way(selections, action=\"Apply\")", dialog_body)
        self.assertIn('"stb"', dialog_body)

    def test_posture_review_and_save_acknowledges_one_way_sysctls(self) -> None:
        toml_text = (
            '[meta]\nname = "posture-custom"\n\n[kernel.sysctl]\n'
            '"kernel.yama.ptrace_scope" = 3\n'
        )
        selections = [
            {"key": "kernel.yama.ptrace_scope", "value": "3", "label": "No attach"}
        ]

        # 1. One-way selection accepted -> SaveCustomProfileWithOneWayAcknowledgment
        def fake_bus_ack(method, *args, **kwargs):
            if method == "ReviewCustomProfile":
                self.assertEqual(args, ("ss", "posture-custom", toml_text))
                return json.dumps(selections)
            if method == "SaveCustomProfileWithOneWayAcknowledgment":
                self.assertEqual(args, ("ssbb", "posture-custom", toml_text, "true", "true"))
                return "/etc/secure-profiled/profiles/posture-custom.toml"
            raise AssertionError(f"unexpected D-Bus method: {method}")

        confirm = MagicMock(return_value=True)
        on_error = MagicMock()
        with patch.object(kde_mod, "bus_call", side_effect=fake_bus_ack) as bus_mock:
            saved = kde_mod.review_and_save_custom_profile(
                "posture-custom", toml_text, True, confirm, on_error=on_error
            )
        self.assertEqual(saved, "/etc/secure-profiled/profiles/posture-custom.toml")
        self.assertEqual(
            [c.args[0] for c in bus_mock.call_args_list],
            ["ReviewCustomProfile", "SaveCustomProfileWithOneWayAcknowledgment"],
        )
        confirm.assert_called_once_with(selections)
        on_error.assert_not_called()

        # 2. One-way selection declined -> no save call
        confirm_no = MagicMock(return_value=False)
        with patch.object(
            kde_mod, "bus_call", return_value=json.dumps(selections)
        ) as bus_mock:
            saved = kde_mod.review_and_save_custom_profile(
                "posture-custom", toml_text, False, confirm_no, on_error=on_error
            )
        self.assertIsNone(saved)
        self.assertEqual([c.args[0] for c in bus_mock.call_args_list], ["ReviewCustomProfile"])
        confirm_no.assert_called_once_with(selections)

        # 3. No one-way selections -> SaveCustomProfile directly without confirmation
        def fake_bus_plain(method, *args, **kwargs):
            if method == "ReviewCustomProfile":
                return "[]"
            if method == "SaveCustomProfile":
                self.assertEqual(args, ("ssb", "posture-custom", toml_text, "false"))
                return "/etc/secure-profiled/profiles/posture-custom.toml"
            raise AssertionError(f"unexpected D-Bus method: {method}")

        confirm_unused = MagicMock(return_value=True)
        with patch.object(kde_mod, "bus_call", side_effect=fake_bus_plain) as bus_mock:
            saved = kde_mod.review_and_save_custom_profile(
                "posture-custom", toml_text, False, confirm_unused, on_error=on_error
            )
        self.assertEqual(saved, "/etc/secure-profiled/profiles/posture-custom.toml")
        confirm_unused.assert_not_called()

        # 4. Review error -> reports Profile Review Failed and never calls save
        with patch.object(
            kde_mod, "bus_call", side_effect=RuntimeError("invalid profile")
        ) as bus_mock:
            saved = kde_mod.review_and_save_custom_profile(
                "posture-custom", toml_text, False, confirm_unused, on_error=on_error
            )
        self.assertIsNone(saved)
        self.assertEqual([c.args[0] for c in bus_mock.call_args_list], ["ReviewCustomProfile"])
        on_error.assert_called_once_with("Profile Review Failed", "invalid profile")

    def test_posture_editor_uses_catalog_instead_of_static_one_way_keys(self) -> None:
        source = (Path(__file__).resolve().parent.parent / "kde" / "secure-profiled-kde").read_text()
        self.assertNotIn("ONE_WAY_SYSCTLS", source)
        self.assertIn("irreversible_sysctl_selections", source)
        self.assertIn("self.value_widget.valueChanged.connect(_update_one_way_warning)", source)

    def test_format_repair_report_renders_readable_summary_and_findings(self) -> None:
        raw = json.dumps({
            "state": "ok",
            "audit_log": "ok",
            "firewalld_manifest": "ok",
            "signatures": "warn",
            "active_profile": "desktop-gaming",
            "recovery_required": False,
            "pending_transaction_id": None,
            "repairable": False,
            "snapshots": [],
            "orphaned_tmp_files": [],
            "orphaned_dirty_markers": [],
            "orphaned_watchdogs": [],
            "findings": [
                {
                    "component": "signatures",
                    "status": "warn",
                    "message": "Unsigned custom profile",
                    "suggested_action": "sudo secureprofilectl sign custom",
                }
            ],
            "suggested_actions": ["Run sudo secureprofilectl --offline repair --fix-safe"],
        })
        out = kde_mod.format_repair_report(raw)
        self.assertIn("Active profile     : desktop-gaming", out)
        self.assertIn("signatures         : WARN", out)
        self.assertIn("[WARN] signatures: Unsigned custom profile", out)
        self.assertIn("sudo secureprofilectl --offline repair --fix-safe", out)


if __name__ == "__main__":
    unittest.main(verbosity=2)
