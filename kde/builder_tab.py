import json
from typing import Any

from helpers import (
    bus_call,
    detect_firewalld_zones,
    format_one_way_selection,
    irreversible_sysctl_selections,
)


def update_sysctl_selection(
    selected: dict[str, int],
    invalid_keys: set[str],
    key: str,
    raw_value: str,
) -> bool:
    try:
        value = int(raw_value.strip())
    except ValueError:
        selected.pop(key, None)
        invalid_keys.add(key)
        return False
    selected[key] = value
    invalid_keys.discard(key)
    return True


def create_profile_builder_mixin():
    from PyQt6.QtGui import QColor, QIcon
    from PyQt6.QtWidgets import (
        QCheckBox,
        QComboBox,
        QFormLayout,
        QHBoxLayout,
        QHeaderView,
        QLabel,
        QLineEdit,
        QMessageBox,
        QPushButton,
        QTableWidget,
        QTableWidgetItem,
        QTextEdit,
        QVBoxLayout,
        QWidget,
    )

    class ProfileBuilderMixin:
        def init_profile_builder(self) -> None:
            # Tab 4: Profile Builder (powered by GetSysctlCatalog + SuggestWizardProfile + SaveCustomProfile)
            builder_tab = QWidget()
            b_layout = QVBoxLayout(builder_tab)

            form_top = QHBoxLayout()
            left_form = QFormLayout()
            self.bld_name_edit = QLineEdit("custom-host")
            left_form.addRow("Profile name:", self.bld_name_edit)
            self.bld_role_combo = QComboBox()
            self.bld_role_combo.addItems(["workstation", "server"])
            left_form.addRow("Host role:", self.bld_role_combo)
            self.bld_inherits_combo = QComboBox()
            left_form.addRow("Inherits from:", self.bld_inherits_combo)
            self.bld_desc_edit = QLineEdit()
            self.bld_desc_edit.setPlaceholderText("Optional description")
            left_form.addRow("Description:", self.bld_desc_edit)
            form_top.addLayout(left_form, 1)

            right_form = QFormLayout()
            self.bld_zone_combo = QComboBox()
            self.bld_zone_combo.setEditable(True)
            self.bld_zone_combo.addItems([""] + detect_firewalld_zones())
            self.bld_zone_combo.setToolTip("Leave empty to inherit from parent profile, or select/type a firewalld zone.")
            right_form.addRow("Firewall zone:", self.bld_zone_combo)
            self.bld_services_edit = QLineEdit()
            self.bld_services_edit.setPlaceholderText("e.g. ssh,mdns,kdeconnect")
            right_form.addRow("Open services:", self.bld_services_edit)
            self.bld_units_edit = QLineEdit()
            self.bld_units_edit.setPlaceholderText("e.g. nginx.service,cups.service")
            right_form.addRow("Sandbox units:", self.bld_units_edit)
            self.bld_strictness_combo = QComboBox()
            self.bld_strictness_combo.addItems(["balanced", "strict"])
            right_form.addRow("Unit strictness:", self.bld_strictness_combo)
            form_top.addLayout(right_form, 1)
            b_layout.addLayout(form_top)

            chk_row = QHBoxLayout()
            self.bld_containers_chk = QCheckBox("Allow Podman / Flatpak / Steam user namespaces")
            self.bld_containers_chk.setChecked(True)
            self.bld_sb_chk = QCheckBox("Audit UEFI Secure Boot")
            self.bld_probe_chk = QCheckBox("Probe units in /run")
            self.bld_sign_chk = QCheckBox("Sign after saving")
            chk_row.addWidget(self.bld_containers_chk)
            chk_row.addWidget(self.bld_sb_chk)
            chk_row.addWidget(self.bld_probe_chk)
            chk_row.addWidget(self.bld_sign_chk)
            chk_row.addStretch()
            b_layout.addLayout(chk_row)

            cat_bar = QHBoxLayout()
            cat_bar.addWidget(QLabel("Sysctl overrides catalog:"))
            self.bld_cat_combo = QComboBox()
            self.bld_cat_combo.addItems(["all", "kernel", "network", "fs", "vm", "advanced"])
            self.bld_cat_combo.currentTextChanged.connect(self.render_builder_catalog)
            cat_bar.addWidget(self.bld_cat_combo)
            btn_reload_cat = QPushButton(QIcon.fromTheme("view-refresh"), "Reload Catalog")
            btn_reload_cat.clicked.connect(self.load_sysctl_catalog)
            cat_bar.addWidget(btn_reload_cat)
            cat_bar.addStretch()
            b_layout.addLayout(cat_bar)

            self.bld_catalog_table = QTableWidget(0, 5)
            self.bld_catalog_table.setHorizontalHeaderLabels([
                "Use",
                "Category",
                "Key",
                "Value",
                "Description / Notes",
            ])
            self.bld_catalog_table.horizontalHeader().setSectionResizeMode(QHeaderView.ResizeMode.Interactive)
            self.bld_catalog_table.horizontalHeader().setStretchLastSection(True)
            self.bld_catalog_table.setEditTriggers(QTableWidget.EditTrigger.NoEditTriggers)
            b_layout.addWidget(self.bld_catalog_table, 1)

            self.bld_one_way_label = QLabel("")
            self.bld_one_way_label.setWordWrap(True)
            self.bld_one_way_label.setStyleSheet("color: #c97a00; font-weight: bold;")
            self.bld_one_way_label.setVisible(False)
            b_layout.addWidget(self.bld_one_way_label)

            bld_btn_row = QHBoxLayout()
            btn_bld_preview = QPushButton(QIcon.fromTheme("document-preview"), "Scan && Preview TOML")
            btn_bld_preview.clicked.connect(self.on_builder_preview)
            btn_bld_save = QPushButton(QIcon.fromTheme("document-save"), "Save Profile to /etc")
            btn_bld_save.clicked.connect(self.on_builder_save)
            bld_btn_row.addWidget(btn_bld_preview)
            bld_btn_row.addWidget(btn_bld_save)
            bld_btn_row.addStretch()
            b_layout.addLayout(bld_btn_row)

            self.bld_notes_label = QLabel("")
            self.bld_notes_label.setWordWrap(True)
            self.bld_notes_label.setStyleSheet("color: #666; font-size: 11px;")
            b_layout.addWidget(self.bld_notes_label)

            self.bld_toml_edit = QTextEdit()
            self.bld_toml_edit.setPlaceholderText("Generated profile TOML will appear here. Review or edit before saving.")
            self.bld_toml_edit.setMinimumHeight(140)
            b_layout.addWidget(self.bld_toml_edit, 1)

            self.sysctl_catalog: list[dict[str, Any]] = []
            self.bld_selected_values: dict[str, int] = {}
            self.bld_invalid_sysctl_keys: set[str] = set()
            self.bld_preview_dirty = True
            self.bld_toml_dirty = False
            self.bld_toml_edit.textChanged.connect(self._mark_toml_dirty)
            for _w in (self.bld_name_edit, self.bld_desc_edit, self.bld_services_edit, self.bld_units_edit):
                _w.textChanged.connect(self._mark_builder_dirty)
            for _cb in (self.bld_role_combo, self.bld_inherits_combo, self.bld_zone_combo, self.bld_strictness_combo):
                _cb.currentTextChanged.connect(self._mark_builder_dirty)
            for _chk in (self.bld_containers_chk, self.bld_sb_chk, self.bld_probe_chk):
                _chk.toggled.connect(self._mark_builder_dirty)
            self.tabs.addTab(builder_tab, "Profile Builder")
        def load_sysctl_catalog(self) -> None:
            try:
                raw = bus_call("GetSysctlCatalog", timeout=10)
                data = json.loads(raw) if isinstance(raw, str) else []
                self.sysctl_catalog = data if isinstance(data, list) else []
                self.render_builder_catalog()
            except Exception as exc:
                self.bld_notes_label.setText(f"Failed loading sysctl catalog: {exc}")

        def render_builder_catalog(self) -> None:
            cat_filter = self.bld_cat_combo.currentText()
            entries = [
                e for e in self.sysctl_catalog
                if cat_filter == "all" or e.get("category") == cat_filter
            ]
            self.bld_catalog_table.setRowCount(len(entries))
            for row, entry in enumerate(entries):
                key = str(entry.get("key", ""))
                rec_str = str(entry.get("recommended", "0"))

                use_chk = QCheckBox()
                use_chk.setChecked(key in self.bld_selected_values)

                cat_item = QTableWidgetItem(str(entry.get("category", "")))
                key_label = f"{key} [ONE-WAY VALUE]" if entry.get("one_way_lock") else key
                key_item = QTableWidgetItem(key_label)
                if entry.get("one_way_lock"):
                    key_item.setForeground(QColor("#c97a00"))

                choices = entry.get("choices") or []
                val_combo = QComboBox()
                val_combo.setEditable(True)
                for ch in choices:
                    val_combo.addItem(f"{ch.get('value', '')} — {ch.get('label', '')}", str(ch.get("value", "")))
                if not choices:
                    val_combo.addItem(rec_str, rec_str)

                def _raw_combo_value(cb: QComboBox) -> str:
                    idx = cb.currentIndex()
                    if idx >= 0 and cb.itemData(idx) is not None and cb.currentText() == cb.itemText(idx):
                        return str(cb.itemData(idx))
                    return cb.currentText().split("—", 1)[0].strip()

                def _store_value(k: str, cb: QComboBox) -> None:
                    update_sysctl_selection(
                        self.bld_selected_values,
                        self.bld_invalid_sysctl_keys,
                        k,
                        _raw_combo_value(cb),
                    )

                if key in self.bld_selected_values:
                    target_str = str(self.bld_selected_values[key])
                    matched = False
                    for i in range(val_combo.count()):
                        if str(val_combo.itemData(i)) == target_str:
                            val_combo.setCurrentIndex(i)
                            matched = True
                            break
                    if not matched:
                        val_combo.setEditText(target_str)
                else:
                    for i in range(val_combo.count()):
                        if str(val_combo.itemData(i)) == rec_str:
                            val_combo.setCurrentIndex(i)
                            break

                def _make_toggle(k: str, cb: QComboBox, chk: QCheckBox) -> Any:
                    def _on_toggle(checked: bool) -> None:
                        if checked:
                            _store_value(k, cb)
                        else:
                            self.bld_selected_values.pop(k, None)
                            self.bld_invalid_sysctl_keys.discard(k)
                        self._mark_builder_dirty()
                    return _on_toggle

                def _make_val_changed(k: str, cb: QComboBox, chk: QCheckBox) -> Any:
                    def _on_change(_text: str) -> None:
                        if chk.isChecked():
                            _store_value(k, cb)
                            self._mark_builder_dirty()
                    return _on_change

                use_chk.toggled.connect(_make_toggle(key, val_combo, use_chk))
                val_combo.currentTextChanged.connect(_make_val_changed(key, val_combo, use_chk))

                desc = str(entry.get("description", ""))
                note = entry.get("note")
                if note:
                    desc = f"{desc} ({note})"
                desc_item = QTableWidgetItem(desc)
                desc_item.setToolTip(desc)
                key_item.setToolTip(desc)

                self.bld_catalog_table.setCellWidget(row, 0, use_chk)
                self.bld_catalog_table.setItem(row, 1, cat_item)
                self.bld_catalog_table.setItem(row, 2, key_item)
                self.bld_catalog_table.setCellWidget(row, 3, val_combo)
                self.bld_catalog_table.setItem(row, 4, desc_item)
            self.update_builder_one_way_warnings()

        def update_builder_one_way_warnings(
            self, selections: list[dict[str, Any]] | None = None
        ) -> None:
            if selections is None:
                selections = irreversible_sysctl_selections(
                    self.sysctl_catalog,
                    self.bld_selected_values,
                )
            lines = [format_one_way_selection(selection) for selection in selections]
            self.bld_one_way_label.setText(
                "ONE-WAY selection until reboot:\n" + "\n".join(lines) if lines else ""
            )
            self.bld_one_way_label.setVisible(bool(lines))

        def _mark_builder_dirty(self, *_args: Any) -> None:
            self.update_builder_one_way_warnings()
            self.bld_preview_dirty = True
            if self.bld_invalid_sysctl_keys:
                self.bld_notes_label.setStyleSheet("color: #b00020; font-size: 11px;")
                self.bld_notes_label.setText(
                    "Invalid integer value for: "
                    + ", ".join(sorted(self.bld_invalid_sysctl_keys))
                    + ". Save is blocked."
                )
            else:
                self.bld_notes_label.setStyleSheet("color: #666; font-size: 11px;")
                self.bld_notes_label.setText(
                    "Preview outdated — click 'Scan & Preview TOML' or 'Save' to regenerate."
                    if self.bld_toml_edit.toPlainText().strip()
                    else ""
                )

        def _mark_toml_dirty(self) -> None:
            self.bld_toml_dirty = True
            self.bld_one_way_label.setText(
                "TOML changed — one-way review is required before Save."
            )
            self.bld_one_way_label.setVisible(True)

        def collect_builder_spec(self) -> dict[str, Any]:
            name = self.bld_name_edit.text().strip()
            zone = self.bld_zone_combo.currentText().strip()
            svcs = [s.strip() for s in self.bld_services_edit.text().split(",") if s.strip()]
            units = [u.strip() for u in self.bld_units_edit.text().split(",") if u.strip()]
            desc = self.bld_desc_edit.text().strip()
            return {
                "name": name,
                "description": desc if desc else None,
                "role": self.bld_role_combo.currentText(),
                "inherits": self.bld_inherits_combo.currentText() or "base",
                "firewall_zone": zone if zone else None,
                "open_services": svcs if svcs else None,
                "containers_or_flatpak": self.bld_containers_chk.isChecked(),
                "check_secure_boot": self.bld_sb_chk.isChecked(),
                "harden_units": units,
                "unit_strictness": self.bld_strictness_combo.currentText(),
                "probe_units": self.bld_probe_chk.isChecked(),
                "sysctl_overrides": dict(self.bld_selected_values),
            }

        def on_builder_preview(self) -> None:
            spec = self.collect_builder_spec()
            if not spec["name"]:
                QMessageBox.warning(self, "Invalid Profile Name", "Please enter a profile name first.")
                return
            try:
                raw = bus_call("SuggestWizardProfile", "s", json.dumps(spec), timeout=120)
                rep = json.loads(raw)
                self.bld_toml_edit.setPlainText(rep.get("rendered_profile_toml", ""))
                self.bld_preview_dirty = False
                self.bld_toml_dirty = False
                self.update_builder_one_way_warnings()
                msgs = list(rep.get("warnings", [])) + list(rep.get("notes", []))
                self.bld_notes_label.setText(" | ".join(msgs))
            except Exception as exc:
                QMessageBox.critical(self, "Profile Builder Preview Failed", str(exc))

        def _confirm_builder_one_way(
            self,
            selections: list[dict[str, Any]] | None = None,
            action: str = "Save",
        ) -> bool:
            if selections is None:
                selections = irreversible_sysctl_selections(
                    self.sysctl_catalog,
                    self.bld_selected_values,
                )
            if not selections:
                return True
            details = "\n".join(
                format_one_way_selection(selection) for selection in selections
            )
            reply = QMessageBox.question(
                self,
                "One-Way Sysctl Override",
                "The selected overrides include one-way kernel values:\n\n"
                f"{details}\n\n"
                "Applying these values can prevent lowering them until reboot; "
                "a profile rollback does not undo the kernel lock.\n\n"
                f"{action} this profile anyway?",
                QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No,
                QMessageBox.StandardButton.No,
            )
            return reply == QMessageBox.StandardButton.Yes

        def on_builder_save(self) -> None:
            name = self.bld_name_edit.text().strip()
            if not name:
                QMessageBox.warning(self, "Invalid Profile Name", "Please enter a profile name first.")
                return
            if self.bld_invalid_sysctl_keys:
                QMessageBox.warning(
                    self,
                    "Invalid Sysctl Value",
                    "Enter a valid integer for: "
                    + ", ".join(sorted(self.bld_invalid_sysctl_keys))
                    + ". Save is blocked.",
                )
                return
            toml_text = self.bld_toml_edit.toPlainText()
            if not toml_text.strip() or (self.bld_preview_dirty and not self.bld_toml_dirty):
                self.on_builder_preview()
                if self.bld_preview_dirty:
                    return
                toml_text = self.bld_toml_edit.toPlainText()
                if not toml_text.strip():
                    return
            try:
                raw_review = bus_call(
                    "ReviewCustomProfile", "ss", name, toml_text, timeout=120
                )
                selections = json.loads(raw_review) if isinstance(raw_review, str) else raw_review
            except Exception as exc:
                QMessageBox.critical(self, "Profile Review Failed", str(exc))
                return
            self.update_builder_one_way_warnings(selections)
            if not self._confirm_builder_one_way(selections):
                return
            sign_after = self.bld_sign_chk.isChecked()
            try:
                if selections:
                    saved_path = bus_call(
                        "SaveCustomProfileWithOneWayAcknowledgment",
                        "ssbb",
                        name,
                        toml_text,
                        "true" if sign_after else "false",
                        "true",
                        timeout=120,
                    )
                else:
                    saved_path = bus_call(
                        "SaveCustomProfile",
                        "ssb",
                        name,
                        toml_text,
                        "true" if sign_after else "false",
                        timeout=120,
                    )
            except Exception as exc:
                QMessageBox.critical(self, "Save Custom Profile Failed", str(exc))
                return
            self.bld_toml_dirty = False
            self.bld_preview_dirty = False
            reply = QMessageBox.question(
                self,
                "Custom Profile Saved",
                f"Saved '{name}' to {saved_path}.\n\nApply it to runtime now (with rollback watchdog)?",
                QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No,
            )
            if reply == QMessageBox.StandardButton.Yes:
                try:
                    raw_review = bus_call("ReviewProfile", "s", name, timeout=120)
                    selections = (
                        json.loads(raw_review) if isinstance(raw_review, str) else raw_review
                    )
                    if self._confirm_builder_one_way(selections, action="Apply"):
                        if selections:
                            bus_call(
                                "ApplyProfileWithOneWayAcknowledgment",
                                "stb",
                                name,
                                str(self.timeout_spin.value()),
                                "true",
                                timeout=120,
                            )
                        else:
                            bus_call(
                                "ApplyProfile",
                                "st",
                                name,
                                str(self.timeout_spin.value()),
                                timeout=120,
                            )
                except Exception as exc:
                    QMessageBox.critical(self, "Apply Failed", str(exc))
            self.refresh_all(refresh_repair=True)

    return ProfileBuilderMixin
