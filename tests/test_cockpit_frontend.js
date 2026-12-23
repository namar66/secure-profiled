const assert = require("node:assert/strict");
const fs = require("node:fs");
const path = require("node:path");

const root = path.resolve(__dirname, "..");
const oneWay = require(path.join(root, "cockpit", "secure-profiled.js"));

const catalog = [
  {
    key: "kernel.yama.ptrace_scope",
    one_way_lock: true,
    choices: [
      { value: "2", label: "Admin-only attach", irreversible: false },
      { value: "3", label: "No attach", irreversible: true }
    ]
  },
  {
    key: "kernel.unprivileged_bpf_disabled",
    one_way_lock: true,
    choices: [
      { value: "1", label: "Permanent", irreversible: true },
      { value: "2", label: "Temporary", irreversible: false }
    ]
  }
];

const ptrace = "kernel.yama.ptrace_scope";
assert.deepEqual(oneWay.irreversibleSysctlSelections(catalog, { [ptrace]: 2 }), []);
const ptraceLocked = oneWay.irreversibleSysctlSelections(catalog, { [ptrace]: 3 });
assert.equal(ptraceLocked.length, 1);
assert.equal(ptraceLocked[0].value, 3);
assert.match(oneWay.formatOneWaySelection(ptraceLocked[0]), /requires a reboot/);

const bpf = "kernel.unprivileged_bpf_disabled";
assert.deepEqual(oneWay.irreversibleSysctlSelections(catalog, { [bpf]: 2 }), []);
assert.equal(oneWay.irreversibleSysctlSelections(catalog, { [bpf]: 1 }).length, 1);
assert.deepEqual(oneWay.irreversibleSysctlSelections(catalog, { "unknown.key": 1 }), []);
assert.deepEqual(oneWay.irreversibleSysctlSelections(null, { [ptrace]: 3 }), []);

const source = fs.readFileSync(path.join(root, "cockpit", "secure-profiled.js"), "utf8");
const saveBody = source.split('document.getElementById("btn-wiz-save")')[1];
assert.ok(saveBody.includes("confirmOneWayOverrides"));
assert.ok(saveBody.includes("rep.warnings.concat(rep.notes)"));
assert.ok(saveBody.indexOf("confirmOneWayOverrides") < saveBody.indexOf("SaveCustomProfile"));
assert.ok(source.includes("window.confirm("));
assert.ok(source.includes("updateOneWayWarning();"));

const html = fs.readFileSync(path.join(root, "cockpit", "index.html"), "utf8");
assert.ok(html.includes('id="wiz-one-way-warning"'));

console.log("Cockpit frontend tests passed");
