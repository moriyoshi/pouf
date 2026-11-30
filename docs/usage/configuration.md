# Configuration Files and Profiles

pouf commands can take their options from configuration files as well as the
command line. A configuration file can also define named profiles, which are
reusable option sets that build on the built-in provider presets.

## Quick start

Any command's options can also come from TOML, YAML or JSON files, and
reusable option sets can be saved as profiles. The full reference
follows this summary, starting at [Files](#files).

```toml
# ~/.config/pouf/config.toml
[defaults]
accel = "tcg"

[check]
timeout = "10m"

[profiles.debian-ec2]
extends = "ec2"            # a preset (ec2, gce, azure, generic) or another profile
ssh-user = "debian"
verify-provisioning = true
assert-command = ["cloud-init status --wait"]

[profiles.debian-ec2-nitro]
extends = "debian-ec2"
provider-hardware = true
root-device = "nitro-ebs"
```

```sh
bin/pouf check --profile debian-ec2 disk.qcow2
bin/pouf config show --profile debian-ec2-nitro check   # effective options and their sources
```

- **Files.** pouf reads the user file `$XDG_CONFIG_HOME/pouf/config.{toml,yaml,yml,json}`
  (default `~/.config/pouf/`) if it exists, then each `--config FILE` in
  order, later files winning. No file is read from the current directory.
  `--no-user-config` skips the user file.
- **Keys.** Keys are long option names without the dashes. Repeatable options
  such as `assert-command` are lists, and durations are strings such as
  `"90s"`. Unknown keys and wrong types are errors that name the file and the
  key.
- **Precedence**, from lowest to highest:
  1. built-in defaults;
  2. `[defaults]`, ignored by commands that lack a key;
  3. the command's own section, such as `[check]`, `[msvm-x64]` or
     `[network.up]`;
  4. the profile chain;
  5. the command line.

  A repeatable option is replaced as a whole by the highest source that
  sets it, never merged. Validation runs on the merged result, so a
  combination that is invalid on the command line is invalid from a file
  too.
- **Profiles.** `--profile NAME` selects a preset, which is one of today's
  provider profiles, or a user profile. A user profile must `extends` a
  preset, directly or through other profiles. An unknown name fails first,
  with `unknown profile "NAME": not a preset (ec2, gce, azure, generic) or a
  profile in the configuration files`, followed by the defined profiles.
- **Relative paths** for path options in a file (`ssh-key`, `user-data`,
  `output`, the firmware options and so on) are resolved against that file's
  directory, and `~/` expands to your home directory. `qemu-binary` and
  `msvm-x64 --qemu` count as paths only when they contain a `/`. Paths on the
  command line stay relative to the current directory.
- **Cluster specs** can be TOML or YAML too. Each instance can name a
  `profile`, and its `args` apply on top of it.
- **Reproducibility.** Each run's `report.json` has an `invocation` record:
  - the files read, with their SHA-256;
  - the profile chain;
  - the options that differ from the defaults, with resolved paths.

  Key and user-data file contents are never recorded.

## Files

Configuration is read from these files, in this order:

1. The user file `$XDG_CONFIG_HOME/pouf/config.toml`, `config.yaml`,
   `config.yml` or `config.json`. Without `XDG_CONFIG_HOME` it is
   `~/.config/pouf/`. It is read only if it exists. Finding more than one of
   these files is an error.
2. Each `--config FILE`, in command-line order. The option can be repeated.
   A later file overrides an earlier one.

No file is read implicitly from the current directory. `--no-user-config`
skips the user file.

The format is chosen by extension: `.toml`, `.yaml` or `.yml`, or `.json`. All
three formats express the same structure. Unknown top-level sections, unknown
keys and values of the wrong type are errors that name the file and the key.

When several files are read, they merge key by key and a later file wins per
key. This applies within sections and within profiles too: a profile defined
in two files gets the keys of both, and at least one of them must set
`extends`. In JSON and YAML, a command section can be written nested
(`{"metadata": {"ec2": {...}}}`) or flat (`"metadata.ec2"`). TOML's
`[metadata.ec2]` is the nested form.

## Structure

```toml
# Defaults for every command that has a matching option. Keys that a
# command does not have are ignored for that command.
[defaults]
accel = "kvm"
output = "/srv/pouf/runs"

# Defaults for one command: run, check, inspect, cluster, msvm, msvm-x64,
# metadata.ec2, metadata.gce, metadata.update, network.up. Keys must be
# options of that command.
[check]
timeout = "10m"

# User profiles for run, check and cluster instances.
[profiles.debian-ec2]
extends = "ec2"            # a preset or another user profile
ssh-user = "debian"
verify-provisioning = true
arch = "arm64"
memory = 2048
assert-command = ["cloud-init status --wait", "systemctl is-system-running --wait"]

[profiles.debian-ec2-nitro]
extends = "debian-ec2"
provider-hardware = true
root-device = "nitro-ebs"
```

The same configuration in YAML:

```yaml
defaults:
  accel: kvm
profiles:
  debian-ec2:
    extends: ec2
    ssh-user: debian
    verify-provisioning: true
    assert-command:
      - cloud-init status --wait
```

### Keys and values

- Keys are the long option names without the leading `--`, for example
  `ssh-user`, `network-mtu` and `capture-network`.
- Values:
  - strings, numbers and booleans are written as-is;
  - durations are strings such as `"90s"`;
  - repeatable options (`assert-command`, `serial-send-after`,
    `serial-send`, `assert-reprovision-command` and so on) are lists. Each
    element is one occurrence and is never split.
- The positional image is not configurable. Neither are `--config` and
  `--profile` themselves.
- **Type checks for `[defaults]`.** A key in `[defaults]` is accepted when
  loading if some command has an option of that name with a compatible type.
  A type mismatch for the command actually being run is reported then, naming
  `defaults.KEY`. `serial-send`, for example, is a list for `run` but a single
  string for `msvm`.
- **Relative paths.** A relative value for a filesystem-path option, such as
  `ssh-key`, `user-data`, `firmware-code` or `output`, is resolved against the
  directory of the file that set it. `~/` expands to the home directory.
  `qemu-binary` counts as a path only when it contains a `/`; a bare command
  name is looked up on `PATH`. Command-line values stay relative to the
  current directory.

## Profiles and presets

`--profile NAME` selects a profile for `run`, `check` and `cluster`
instances.

- **Presets.** The built-in names `ec2`, `gce`, `azure` and `generic` are
  presets. They are today's provider profiles and keep exactly today's
  meaning. A user profile cannot redefine them.
- **User profiles.** A user profile names its base with `extends`. The chain
  must end at a preset and must not form a cycle. Each profile's values
  override those of the profile it extends. The resolved provider profile is
  the preset at the root of the chain.
- **Without a profile.** If `--profile` is not given, a `profile` key in
  `[defaults]` or in a command section can select one. Otherwise the
  current default applies: the profile follows the metadata provider.
- **Profile contents.** A profile body takes the options of `run` and
  `check`. It cannot set `profile` itself.
- **Unknown names.** A profile name that is neither a preset nor a user
  profile in the loaded files is an error, reported before any other
  validation. The message lists the user profiles that are defined.

## Precedence

From lowest to highest:

1. built-in defaults;
2. `[defaults]`;
3. the command section, for example `[check]`;
4. the selected profile's chain, from the preset outwards;
5. command-line options.

For a repeatable option, the highest source that sets it wins as a whole
list. Lists are never merged across sources. A command-line occurrence
replaces the configured list. Validation runs once, on the merged result, so
a combination that is invalid on the command line is invalid from a file
too.

## Cluster specs

A `pouf cluster` spec can be TOML, YAML or JSON, chosen by extension. Each
instance can name a `profile`. That instance's `args` then apply on top of
the profile, at the command-line level of the precedence order:

```toml
overlay = "lab"
provider = "ec2"
report_dir = "out/lab"

[[instances]]
name = "a"
profile = "debian-ec2"
args = ["--assert-command", "getent hosts b.pouf.internal", "a.qcow2"]
```

In a `version: 1` spec, `defaults.profile` or an instance's `profile` selects the profile (`--profile` in `args` is rejected), and `defaults.args` apply before the instance's `args`. Path-valued options inside `args` resolve against the spec file's directory, as paths in configuration files resolve against theirs. The `[cluster]` section configures `pouf cluster`, `pouf cluster check` and `pouf cluster up` (`timeout`, `report-dir`). The lockfile records the configuration files the instances read by SHA-256 in `resolved.config_files`, and a lockfile run fails before boot unless it reads the same files with the same digests. See [Multi-VM runs](../networking/overlay-design.md#multi-vm-runs-pouf-cluster).

## Inspecting the result

`pouf config show [--config FILE ...] [--profile NAME] COMMAND` prints every
option of COMMAND with its effective value and source: `default`,
`defaults`, `[command]`, `profile:NAME` or `flag`. It performs no run.

- COMMAND is given as words or dotted, so `metadata ec2` and `metadata.ec2`
  are the same.
- The text output also lists the files read, with SHA-256, and the profile
  chain.
- `--json` gives the same information, plus the file that set each value.

## Reproducibility

Each run's `report.json` gains an `invocation` object with:

- the configuration files read, each with its SHA-256;
- the selected profile chain;
- the effective option values that differ from the built-in defaults.

- the identity seed (`invocation.seed`, with `seed_source` `flag` or `random`) and a `reproduce` note.

A run can therefore be repeated without the original files. The options
themselves are described in [Reproducible runs](reproducibility.md). With `seed`, `instance-id`, `clock` and `image-sha256` (valid config keys, for example `seed = "lab-1"` in a profile), the recorded options, the seed and `image.sha256` reproduce a run's instance and SMBIOS identity and its RTC start.

The `[msvm]` and `[msvm-x64]` sections accept `seed`, `instance-id`, `clock` and `image-sha256`. Their results use the same field names (`invocation.seed`, `seed_source`, `reproduce`, `instance_id`, `identity_source`, `clock`, `checks`), and `source_sha256` plays the role of `image.sha256`.

Derivation: HMAC-SHA256 keyed by the seed over `"pouf-identity-v1\0" + provider + "\0" + kind + "\0" + instance-name`. `kind` is `instance-id`, or `reprovisioned-instance-id` for a reprovisioning run's second instance. EC2 takes the first 17 hex digits, GCE the first 8 bytes as a nonzero big-endian integer, and Azure the first 16 bytes as a version-4 UUID.
`--ssh-key` and `--user-data` paths are recorded, but file contents never
are.

The `invocation` record applies to `run`, `check` and `pouf cluster`
instances. `msvm` and `msvm-x64` read their `[msvm]` and `[msvm-x64]` sections
but write their own reports, which do not yet carry it.

## pouf-msvm

The standalone `pouf-msvm` binary reads the same files and uses the `[msvm]`
section. It checks that section strictly, but checks only the section names
for the others, so one file can serve both binaries.
