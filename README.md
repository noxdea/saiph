<h1 align="center">Saiph</h1>

<p align="center">
  <strong>Fail-closed native process sandboxing for Ruby</strong>
</p>

<p align="center">
  <a href="https://rubygems.org/gems/saiph"><img src="https://img.shields.io/gem/v/saiph.svg?colorB=319e8c" alt="Gem Version"></a>
  <a href="https://rubygems.org/gems/saiph"><img src="https://img.shields.io/gem/dt/saiph.svg" alt="Downloads"></a>
  <img src="https://img.shields.io/badge/ruby-%3E%3D%203.1-ruby.svg" alt="Ruby Version">
  <a href="LICENSE.txt"><img src="https://img.shields.io/badge/license-MIT-blue.svg" alt="MIT License"></a>
</p>

<p align="center">
  <a href="#features">Features</a> ·
  <a href="#installation">Installation</a> ·
  <a href="#quick-start">Quick Start</a> ·
  <a href="#backends">Backends</a> ·
  <a href="#security-and-cleanup">Security</a>
</p>

---

Saiph applies native operating-system restrictions to child processes. It is a
small, pure Ruby boundary for running untrusted plugins without depending on an
editor or plugin API.

Saiph fails closed. `available?` is true only after the native backend passes a
local capability probe, and a child exits with status 126 if setup fails. Saiph
never substitutes an ordinary unsandboxed process.

## Features

- Native sandbox backends for macOS, Linux, and Windows
- Immutable allowlist policies for files, networking, processes, and environment variables
- Fail-closed capability probing and sandbox setup
- Shell-free process spawning with standard Ruby redirection options
- Small pure Ruby API over native operating-system facilities

## Installation

```bash
bundle add saiph
```

Saiph supports Ruby 3.1 and later.

## Quick Start

```ruby
require "saiph"

unless Saiph.available?
  warn "OS sandbox unavailable: #{Saiph.unavailable_reason}"
  return
end

policy = Saiph::Policy.new(
  read_paths: [File.expand_path("plugin.rb", __dir__)],
  write_paths: [File.expand_path("tmp", __dir__)],
  network: false,
  exec: false,
  env: ["LANG"]
)

pid = Saiph.spawn(
  [RbConfig.ruby, File.expand_path("plugin.rb", __dir__)],
  policy: policy,
  env: {"LANG" => "en_US.UTF-8"},
  out: $stdout,
  err: $stderr
)
status = Process.waitpid2(pid).last
raise "sandbox setup failed" if status.exitstatus == 126
```

## Policies

`spawn` returns a process ID and accepts normal `Process.spawn` redirections
and options. Pass the command as an argument array. A string is treated as one
executable name; Saiph never invokes a shell.

`Policy` fields have these meanings:

- `read_paths`: existing absolute files or directory trees the child may read.
- `write_paths`: existing absolute files or directory trees the child may read
  and modify.
- `network`: whether network access is allowed. The child can then also read the
  system files for host name lookup and the CA certificates.
- `exec`: whether the child may create descendant processes. They can run the
  programs in `read_paths`.
- `env`: names of environment variables visible to the child. Values may be
  overridden with `spawn(..., env: {...})`; undeclared names are rejected.

The launcher and system dynamic libraries need a small implicit read-only
runtime allowance. On Unix this covers the selected executable, the active
Ruby installation, system library directories, and devices such as `/dev/null`.
It does not include the home directory or temporary directories.

`Saiph.apply!(policy)` restricts the current process and is irreversible. Use
`spawn` unless the current process was created solely to become a sandbox. On
Linux with Ruby 3.3 or later, only root can use it. The kernel lets only a
process with one thread enter a user namespace, and Ruby always has a second one.

## Backends

| Platform | `backend` | Enforcement |
| --- | --- | --- |
| macOS | `:seatbelt` | `sandbox_init` profile with deny-by-default file, network, and process rules |
| Linux | `:seccomp` | user/mount/network namespaces, Landlock filesystem rules, and seccomp-BPF |
| Windows | `:appcontainer` | ephemeral AppContainer plus a Job Object process limit |

Linux reports unavailable unless namespaces, Landlock, and seccomp all work in
the current environment. This is common in restricted CI containers and is an
expected reason to skip integration tests. Ruby 3.3 and later also need
`unshare` from util-linux. Ubuntu 24.04 and later block user namespaces for
unprivileged programs while `kernel.apparmor_restrict_unprivileged_userns` is 1.

`Saiph.unavailable_reason` repeats the probe and returns what stopped it, or
`nil` when the sandbox works. Use it in logs and bug reports, not in program
logic.

Windows 0.1 supports a no-filesystem-grant, no-network policy. Non-empty path
grants and `network: true` raise `Saiph::Unsupported` because safely changing
host ACLs requires application-owned provisioning. `apply!` is also unsupported
on Windows; AppContainer tokens must be selected at process creation.

## Security and cleanup

- Paths are resolved before launch, so a symlink cannot retarget an allowance.
- The child environment is rebuilt from its allowlist. It reaches the child only
  after the restrictions apply, so `RUBYOPT` or `LD_PRELOAD` cannot run code in
  the launcher.
- Policy transfer uses a private inherited pipe, not a temporary file.
- Backend probes run in disposable children because Unix restrictions cannot be
  relaxed.
- Linux blocks signal delivery to host processes in addition to ptrace and
  cross-process memory access, and denies `io_uring`, whose operations bypass
  system call filters.
- On macOS a child can still read the arguments and environment variables of
  other processes of the same user, with or without `read_paths`. Do not rely on
  Saiph there to keep secrets that such processes hold in their environment.
- AppContainer profiles, native handles, pipes, and Landlock descriptors are
  closed on both success and failure.

Saiph reduces OS capabilities; it does not validate plugin code or replace
application-level authentication and authorization.

## Development

```bash
bundle install
bundle exec rake test
bundle exec rbs -I sig validate
BUDGET=1 bundle exec rake bench
gem build --strict saiph.gemspec
```

## Contributing

Bug reports and pull requests are welcome at https://github.com/noxdea/saiph.

## License

Saiph is available under the [MIT License](LICENSE.txt).
