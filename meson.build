project(
  'secure-profiled',
  'rust',
  version: '1.6.0-alpha4',
  license: 'GPL-3.0-or-later',
  meson_version: '>= 0.63.0',
)

fs = import('fs')
cargo = find_program('cargo', required: true)

prefix = get_option('prefix')
bindir = prefix / get_option('bindir')
libexecdir = prefix / get_option('libexecdir')
datadir = prefix / get_option('datadir')

systemd_system_unit_dir = prefix / 'lib/systemd/system'
systemd_user_unit_dir = prefix / 'lib/systemd/user'
tmpfiles_dir = prefix / 'lib/tmpfiles.d'
profiles_install_dir = prefix / 'lib/secure-profiled/profiles'
vendor_trusted_keys_dir = datadir / 'secure-profiled/trusted-keys.d'
dbus_policy_dir = datadir / 'dbus-1/system.d'
dbus_service_dir = datadir / 'dbus-1/system-services'
polkit_action_dir = datadir / 'polkit-1/actions'
polkit_rules_dir = datadir / 'polkit-1/rules.d'
app_desktop_dir = datadir / 'applications'
cockpit_dir = datadir / 'cockpit/secure-profiled'
bash_comp_dir = datadir / 'bash-completion/completions'
zsh_comp_dir = datadir / 'zsh/site-functions'
fish_comp_dir = datadir / 'fish/vendor_completions.d'
man1_dir = datadir / 'man/man1'
man8_dir = datadir / 'man/man8'

default_sig_policy = get_option('signature_policy')
default_facts_export = get_option('facts_export') ? 'true' : 'false'
default_facts_mode = get_option('facts_mode')
default_facts_group = get_option('facts_group')

sh = find_program('sh', required: true)
mode_check = run_command(
  sh, '-c',
  'printf "%s" "$1" | grep -Eq "^0?[0-7]{3}$"',
  'sh', default_facts_mode,
  check: false,
)
if mode_check.returncode() != 0
  error('Invalid facts_mode "' + default_facts_mode + '": expected 3-digit octal mode such as 0640, 0600, or 0644')
endif

cargo_build_env = {
  'SECURE_PROFILED_DEFAULT_SIGNATURE_POLICY': default_sig_policy,
  'SECURE_PROFILED_DEFAULT_FACTS_EXPORT': default_facts_export,
  'SECURE_PROFILED_DEFAULT_FACTS_MODE': default_facts_mode,
  'SECURE_PROFILED_DEFAULT_FACTS_GROUP': default_facts_group,
}

cargo_manifest = meson.project_source_root() / 'Cargo.toml'
cargo_target_dir = meson.current_build_dir() / 'cargo-target'
use_offline = get_option('offline') or fs.is_dir('vendor')
has_lockfile = fs.is_file('Cargo.lock')
cargo_extra_flags_list = []
if use_offline
  cargo_extra_flags_list += ['--offline']
endif
if has_lockfile
  cargo_extra_flags_list += ['--locked']
endif
cargo_extra_flags = ' '.join(cargo_extra_flags_list)

hardening_rustflags = [
  '-C', 'relro-level=full',
  '-C', 'force-frame-pointers=yes',
  '-C', 'link-arg=-Wl,-z,noexecstack,-z,separate-code,--as-needed',
]
if host_machine.cpu_family() == 'x86_64'
  hardening_rustflags += ['-C', 'link-arg=-Wl,-z,ibt,-z,shstk']
endif
default_rustflags = ' '.join(hardening_rustflags)

oscap_enabled = get_option('oscap')
cargo_build_script = 'RUSTFLAGS="${RUSTFLAGS:-} $4" '
if oscap_enabled
  cargo_build_script += 'cargo build --release ' + cargo_extra_flags + ' --manifest-path "$1" --target-dir "$2"'
else
  cargo_build_script += 'cargo build --release ' + cargo_extra_flags + ' --no-default-features --bin secure-profiled --manifest-path "$1" --target-dir "$2" && '
  cargo_build_script += 'RUSTFLAGS="${RUSTFLAGS:-} $4" cargo build --release ' + cargo_extra_flags + ' --bin secureprofilectl --bin secure-profile-notifier --manifest-path "$1" --target-dir "$2"'
endif
cargo_build_script += ' && cp "$2/release/secure-profiled" "$3/secure-profiled" && '
cargo_build_script += 'cp "$2/release/secureprofilectl" "$3/secureprofilectl" && '
cargo_build_script += 'cp "$2/release/secure-profile-notifier" "$3/secure-profile-notifier" && '
cargo_build_script += '"$3/secureprofilectl" completions bash > "$3/secureprofilectl.bash" && '
cargo_build_script += '"$3/secureprofilectl" completions zsh > "$3/_secureprofilectl" && '
cargo_build_script += '"$3/secureprofilectl" completions fish > "$3/secureprofilectl.fish"'

custom_target(
  'cargo-build',
  output: ['secure-profiled', 'secureprofilectl', 'secure-profile-notifier', 'secureprofilectl.bash', '_secureprofilectl', 'secureprofilectl.fish'],
  build_by_default: true,
  console: true,
  env: cargo_build_env,
  command: [
    'sh', '-c',
    cargo_build_script,
    'sh',
    cargo_manifest,
    cargo_target_dir,
    meson.current_build_dir(),
    default_rustflags,
  ],
  install: true,
  install_dir: [libexecdir, bindir, bindir, bash_comp_dir, zsh_comp_dir, fish_comp_dir],
)

clippy = find_program('cargo-clippy', required: false)
if clippy.found()
  clippy_args = [
    'clippy',
    '--all-targets',
    '--manifest-path', cargo_manifest,
    '--target-dir', cargo_target_dir,
  ]
  if use_offline
    clippy_args += ['--offline']
  endif
  if has_lockfile
    clippy_args += ['--locked']
  endif
  clippy_args += ['--', '-D', 'warnings']

  test('cargo-clippy', cargo, args: clippy_args, env: cargo_build_env, timeout: 120)
endif

install_data(
  'profiles/base.toml',
  'profiles/desktop-gaming.toml',
  'profiles/developer-workstation.toml',
  'profiles/laptop-mobile.toml',
  'profiles/container-host.toml',
  'profiles/server-hardened.toml',
  'profiles/cis-workstation-l1.toml',
  'profiles/cis-server-l1.toml',
  'profiles/cis-server-l2.toml',
  install_dir: profiles_install_dir,
)

# Optional repository-bundled signing key(s) and detached profile signatures.
# Automatically installed once keys/*.pub and profiles/*.toml.sig are added.
bundled_pub_keys_cmd = run_command(
  sh, '-c',
  'for f in "$1"/keys/*.pub; do [ -f "$f" ] && printf "keys/%s\n" "$(basename "$f")"; done; true',
  'sh', meson.project_source_root(),
  check: false,
)
bundled_pub_keys = bundled_pub_keys_cmd.stdout().strip() != '' ? bundled_pub_keys_cmd.stdout().strip().split('\n') : []
if bundled_pub_keys.length() > 0
  install_data(
    bundled_pub_keys,
    install_dir: vendor_trusted_keys_dir,
    install_mode: 'rw-r--r--',
  )
endif

bundled_profile_sigs_cmd = run_command(
  sh, '-c',
  'for f in "$1"/profiles/*.toml.sig; do [ -f "$f" ] && printf "profiles/%s\n" "$(basename "$f")"; done; true',
  'sh', meson.project_source_root(),
  check: false,
)
bundled_profile_sigs = bundled_profile_sigs_cmd.stdout().strip() != '' ? bundled_profile_sigs_cmd.stdout().strip().split('\n') : []
if bundled_profile_sigs.length() > 0
  install_data(
    bundled_profile_sigs,
    install_dir: profiles_install_dir,
    install_mode: 'rw-r--r--',
  )
endif

install_data(
  'systemd/secure-profiled.service',
  'systemd/secure-profile-audit.service',
  'systemd/secure-profile-audit.timer',
  install_dir: systemd_system_unit_dir,
)

install_data(
  'systemd/secure-profiled-tmpfiles.conf',
  rename: 'secure-profiled.conf',
  install_dir: tmpfiles_dir,
)

install_data(
  'dbus/io.github.namar66.SecureProfile1.conf',
  install_dir: dbus_policy_dir,
)

install_data(
  'dbus/io.github.namar66.SecureProfile1.service',
  install_dir: dbus_service_dir,
)

install_data(
  'polkit/io.github.namar66.SecureProfile1.policy',
  install_dir: polkit_action_dir,
)

install_data(
  'polkit/50-secure-profiled.rules',
  install_dir: polkit_rules_dir,
)

install_data(
  'systemd/secure-profile-notifier.service',
  install_dir: systemd_user_unit_dir,
)

install_data(
  'desktop/io.github.namar66.SecureProfile1.desktop',
  'kde/io.github.namar66.SecureProfile1.kde.desktop',
  install_dir: app_desktop_dir,
)

install_data(
  'kde/secure-profiled-kde',
  install_dir: bindir,
  install_mode: 'rwxr-xr-x',
)

install_data(
  'kde/helpers.py',
  'kde/builder_tab.py',
  install_dir: datadir / 'secure-profiled/kde',
  install_mode: 'rw-r--r--',
)

install_data(
  'cockpit/manifest.json',
  'cockpit/index.html',
  'cockpit/secure-profiled.css',
  'cockpit/secure-profiled.js',
  install_dir: cockpit_dir,
)

install_data(
  'man/secureprofilectl.1',
  install_dir: man1_dir,
)

install_data(
  'man/secure-profiled.8',
  install_dir: man8_dir,
)
