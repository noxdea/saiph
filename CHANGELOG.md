# Changelog

## Unreleased

- On macOS, start a child with `exec: true` when a file in `read_paths` is shorter than 16 bytes. The child ended with status 126 and `x outside of string`.
- Return the text of `Saiph.unavailable_reason` as valid UTF-8, which failed for other text than ASCII.

## 0.1.3 - 2026-12-28

Version 0.1.2 was not published.

- Security: On Linux, deny the `TIOCSTI` and `TIOCLINUX` terminal requests. A child that inherits a terminal could type commands into it.
- Start on Linux with Ruby 3.3 and later without root privileges, through `unshare` from util-linux. `Saiph.available?` was always false there.
- Let a child on Linux run threads without `exec: true`. With Ruby 3.3 and later it could not even end normally.
- With `network: true`, let a child read what it needs to look up host names and to check certificates, such as `/etc/resolv.conf`. Only connections to IP addresses worked on Linux.
- Let a child on macOS load the extensions of Ruby that link to Homebrew libraries, such as `openssl` and `psych`.
- Let every child use `/dev/null`, `/dev/zero`, `/dev/random`, and `/dev/urandom`. Programs such as Git could not start without them.
- On macOS, let `/bin/sh` and programs that link to Homebrew libraries run.
- Start children in about two thirds of the time, without probing the backend again for each.
- Start on macOS 26, and with a Ruby that links to libraries outside its installation, such as Homebrew's `libgmp`. `Saiph.available?` was false there.
- With `exec: true`, let a child that `spawn` starts on macOS run the programs in `read_paths`, as on Linux and with `apply!`.
- Let a child on macOS resolve the paths it may read, which `require_relative` and `File.realpath` need.

## 0.1.1 - 2026-12-24

- Security: Apply the child's environment only after the sandbox. An allowed `RUBYOPT`, `RUBYLIB`, or loader variable could run code in the unrestricted launcher.
- Security: On macOS, omit a rule when none of its paths exist. A write path that vanished before launch, or `apply!` with `exec: true` and no read paths, allowed the operation everywhere.
- Security: On Linux, deny `io_uring` and the x32 numbers of system calls. Both could reach operations that the filter denies, such as connecting to a UNIX socket without `network: true`.
- Launch an executable whose path contains spaces or shell metacharacters, and accept non-ASCII paths and arguments without a UTF-8 locale.
- Add `Saiph.unavailable_reason` to explain why no backend is available.

## 0.1.0 - 2026-09-16

- Initial release
