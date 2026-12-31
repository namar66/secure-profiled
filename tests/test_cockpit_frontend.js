const assert = require("node:assert/strict");
const fs = require("node:fs");
const path = require("node:path");
const vm = require("node:vm");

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

assert.equal(oneWay.parseApplyTimeout("5"), 5);
assert.equal(oneWay.parseApplyTimeout("30"), 30);
assert.equal(oneWay.parseApplyTimeout(" 3600 "), 3600);
for (const value of ["", " ", "0", "4", "3601", "5.0", "5.5", "30junk", "1e2", "+30", "-5", null, undefined]) {
  assert.equal(oneWay.parseApplyTimeout(value), null, String(value));
}

const source = fs.readFileSync(path.join(root, "cockpit", "secure-profiled.js"), "utf8");
const saveBody = source.split('document.getElementById("btn-wiz-save")')[1];
assert.ok(saveBody.includes("confirmOneWayOverrides"));
assert.ok(saveBody.includes("rep.warnings.concat(rep.notes)"));
assert.ok(saveBody.indexOf("confirmOneWayOverrides") < saveBody.indexOf("SaveCustomProfile"));
assert.ok(saveBody.includes("ReviewCustomProfile"));
assert.ok(saveBody.indexOf("ReviewCustomProfile") < saveBody.indexOf("confirmOneWayOverrides(selections)"));
assert.ok(saveBody.includes("SaveCustomProfileWithOneWayAcknowledgment"));
assert.ok(saveBody.includes("wizardPreviewDirty && !wizardTomlDirty"));
assert.ok(source.includes("tomlOutput.addEventListener(\"input\""));
assert.ok(source.includes("wizardTomlDirty = true"));
assert.ok(source.includes("window.confirm("));
assert.ok(source.includes("updateOneWayWarning();"));

const applyBody = source.split('document.getElementById("btn-apply")')[1].split('document.getElementById("btn-confirm")')[0];
assert.ok(applyBody.includes("parseApplyTimeout"));
assert.ok(applyBody.indexOf("parseApplyTimeout") < applyBody.indexOf("ensureManagerReady"));
assert.ok(applyBody.indexOf("parseApplyTimeout") < applyBody.indexOf("ApplyProfile"));
assert.ok(applyBody.includes("ReviewProfile"));
assert.ok(applyBody.indexOf("ReviewProfile") < applyBody.indexOf("ApplyProfile"));
assert.ok(applyBody.includes("confirmOneWayOverrides(selections, \"Apply\")"));
assert.ok(applyBody.includes("ApplyProfileWithOneWayAcknowledgment(target, timeout, true)"));
assert.ok(applyBody.includes("selections.length > 0"));
assert.ok(applyBody.includes("Timeout must be a whole number between 5 and 3600 seconds."));
assert.ok(!applyBody.includes("parseInt("));

const html = fs.readFileSync(path.join(root, "cockpit", "index.html"), "utf8");
assert.ok(html.includes('id="wiz-one-way-warning"'));
assert.ok(html.includes('<select id="wiz-secure-boot"'));
assert.ok(html.includes('<option value="inherit" selected>'));

async function testManualTomlOneWaySave() {
  const elements = new Map();
  function element(id) {
    if (!elements.has(id)) {
      const listeners = {};
      elements.set(id, {
        id,
        value: "",
        checked: false,
        disabled: false,
        textContent: "",
        innerHTML: "",
        listeners,
        classList: { add() {}, remove() {}, toggle() {} },
        addEventListener(type, callback) {
          (listeners[type] ||= []).push(callback);
        },
        append() {},
        appendChild() {},
      });
    }
    return elements.get(id);
  }

  const manualToml = '[meta]\nname = "manual"\n\n[kernel.sysctl]\n"kernel.yama.ptrace_scope" = 3\n';
  const selections = [{ key: ptrace, value: "3", label: "No attach" }];
  const calls = [];
  const confirmations = [];
  const manager = {
    async wait() {},
    addEventListener() {},
    ListProfiles() {},
    async ReviewCustomProfile(name, toml) {
      calls.push(["ReviewCustomProfile", name, toml]);
      return JSON.stringify(selections);
    },
    async ReviewProfile(name) {
      calls.push(["ReviewProfile", name]);
      return JSON.stringify(selections);
    },
    async ApplyProfileWithOneWayAcknowledgment(name, timeout, acknowledged) {
      calls.push(["ApplyProfileWithOneWayAcknowledgment", name, timeout, acknowledged]);
      return "tx-manual";
    },
    async ApplyProfile() {
      throw new Error("unacknowledged ApplyProfile must not be called");
    },
    async SaveCustomProfileWithOneWayAcknowledgment(name, toml, sign, acknowledged) {
      calls.push(["SaveCustomProfileWithOneWayAcknowledgment", name, toml, sign, acknowledged]);
      return "/etc/secure-profiled/profiles/manual.toml";
    },
    async SaveCustomProfile() {
      throw new Error("unacknowledged SaveCustomProfile must not be called");
    },
    async SuggestWizardProfile() {
      throw new Error("manual TOML must not be regenerated");
    },
  };
  const context = {
    console,
    document: {
      getElementById: element,
      createElement: () => element(`created-${elements.size}`),
    },
    window: {
      confirm(message) {
        confirmations.push(message);
        return true;
      },
    },
    cockpit: {
      permission: () => ({ allowed: null }),
      dbus: () => ({ proxy: () => manager, close() {} }),
    },
    setInterval,
    clearInterval,
    setTimeout,
    clearTimeout,
  };
  vm.runInNewContext(source, context, { filename: "cockpit/secure-profiled.js" });

  element("wiz-name").value = "manual";
  element("wiz-toml-output").value = manualToml;
  element("wiz-toml-output").listeners.input[0]();
  await element("btn-wiz-save").listeners.click[0]();

  assert.deepEqual(calls, [
    ["ReviewCustomProfile", "manual", manualToml],
    ["SaveCustomProfileWithOneWayAcknowledgment", "manual", manualToml, false, true],
  ]);
  assert.equal(confirmations.length, 1);
  assert.match(confirmations[0], /kernel\.yama\.ptrace_scope=3/);
  assert.match(confirmations[0], /Save this profile anyway\?/);
  assert.equal(element("wiz-toml-output").value, manualToml);

  calls.length = 0;
  confirmations.length = 0;
  element("profile-select").value = "manual";
  element("timeout-input").value = "30";
  await element("btn-apply").listeners.click[0]();

  assert.deepEqual(calls, [
    ["ReviewProfile", "manual"],
    ["ApplyProfileWithOneWayAcknowledgment", "manual", 30, true],
  ]);
  assert.equal(confirmations.length, 1);
  assert.match(confirmations[0], /kernel\.yama\.ptrace_scope=3/);
  assert.match(confirmations[0], /Apply this profile anyway\?/);
}

async function testWizardSecureBootTriState() {
  const elements = new Map();
  function element(id) {
    if (!elements.has(id)) {
      const listeners = {};
      elements.set(id, {
        id,
        value: id === "wiz-secure-boot" ? "inherit" : id === "wiz-role" ? "server" : id === "wiz-inherits" ? "base" : "",
        checked: id === "wiz-containers",
        disabled: false,
        textContent: "",
        innerHTML: "",
        listeners,
        classList: { add() {}, remove() {}, toggle() {} },
        addEventListener(type, callback) {
          (listeners[type] ||= []).push(callback);
        },
        append() {},
        appendChild() {},
      });
    }
    return elements.get(id);
  }

  const submittedSpecs = [];
  const manager = {
    async wait() {},
    addEventListener() {},
    ListProfiles() {},
    async SuggestWizardProfile(specJson) {
      submittedSpecs.push(JSON.parse(specJson));
      return JSON.stringify({
        name: "sb-child",
        rendered_profile_toml: '[meta]\nname = "sb-child"\ninherits = "base"\n',
        warnings: [],
        notes: [],
      });
    },
    async ReviewCustomProfile() {
      return "[]";
    },
  };
  const context = {
    console,
    document: {
      getElementById: element,
      createElement: () => element(`created-${elements.size}`),
    },
    window: { confirm: () => true },
    cockpit: {
      permission: () => ({ allowed: null }),
      dbus: () => ({ proxy: () => manager, close() {} }),
    },
    setInterval,
    clearInterval,
    setTimeout,
    clearTimeout,
  };
  vm.runInNewContext(source, context, { filename: "cockpit/secure-profiled.js" });

  element("wiz-name").value = "sb-child";
  // 1. Default untouched "inherit" sends null (must not overwrite inherited true)
  await element("btn-wiz-preview").listeners.click[0]();
  assert.equal(submittedSpecs[0].check_secure_boot, null);

  // 2. Explicit "true" sends true
  element("wiz-secure-boot").value = "true";
  await element("btn-wiz-preview").listeners.click[0]();
  assert.equal(submittedSpecs[1].check_secure_boot, true);

  // 3. Explicit "false" sends false
  element("wiz-secure-boot").value = "false";
  await element("btn-wiz-preview").listeners.click[0]();
  assert.equal(submittedSpecs[2].check_secure_boot, false);
}

Promise.all([testManualTomlOneWaySave(), testWizardSecureBootTriState()]).then(() => {
  console.log("Cockpit frontend tests passed");
}).catch(error => {
  console.error(error);
  process.exitCode = 1;
});
