# frozen_string_literal: true

require "fiddle"
require "pathname"

require_relative "../backend"

module Saiph
  module Backends
    module MacOS
      module_function

      LIBRARIES = ["/usr/lib/libsandbox.1.dylib", "/usr/lib/libSystem.B.dylib"].freeze
      BASE_READ_PATHS = ["/System", "/usr/lib", "/private/var/db/dyld", RbConfig::CONFIG["prefix"]].compact.freeze

      SHELL_LINK = "/private/var/select/sh"

      # Symbolic links into /private, on the way to a path as the caller wrote it.
      ROOT_LINKS = ["/etc", "/tmp", "/var"].freeze
      MACH_O_64 = 0xfeedfacf
      LOAD_DYLIB_COMMANDS = [0xc, 0x80000018, 0x8000001f].freeze

      def name = :seatbelt

      def available?
        return @available if defined?(@available_pid) && @available_pid == Process.pid

        @available_pid = Process.pid
        @available = probe
      rescue StandardError, LoadError
        @available = false
      end

      def spawn(command, policy:, **options) = Spawn.call(self, command, policy: policy, **options)

      def apply!(policy, command: nil)
        profile = build_profile(policy, command)
        error = [0].pack("J")
        result = sandbox_init.call(Fiddle::Pointer[profile], 0, Fiddle::Pointer[error])
        return true if result.zero?

        pointer = error.unpack1("J")
        message = pointer.zero? ? "sandbox_init failed" : Fiddle::Pointer.new(pointer).to_s
        sandbox_free_error.call(pointer) unless pointer.zero?
        raise Error, message
      end

      def build_profile(policy, command = nil)
        network = policy.network ? Network.read_paths : []
        started = Array(command&.first)
        # /bin/sh replaces itself with the shell that this link names.
        started << File.realpath(SHELL_LINK) if started == ["/bin/sh"] && File.exist?(SHELL_LINK)
        programs = started + (policy.exec ? policy.read_paths : [])
        reads = (BASE_READ_PATHS + READ_DEVICES + [SHELL_LINK] + linked_libraries + libraries_of(programs) + network +
          policy.read_paths + policy.write_paths + programs).uniq
        lines = ["(version 1)", "(deny default)", "(allow sysctl-read)", "(allow process-info*)"]
        lines << rule("file-read*", reads)
        # dyld reads the root directory, and resolving a path looks at every directory above it.
        lines << '(allow file-read-data (literal "/"))'
        lines << "(allow file-read-metadata #{parents(reads).map { |path| "(literal #{quote(path)})" }.join(" ")})"
        lines << rule("file-write*", WRITE_DEVICES + policy.write_paths)
        lines << "(allow network*)" if policy.network
        lines << rule("process-exec", started)
        if policy.exec
          lines << rule("process-exec", policy.read_paths)
          lines << "(allow process-fork)"
        end
        lines.compact.join("\n")
      end

      def parents(paths) = paths.flat_map { |path| Pathname.new(path).ascend.drop(1).map(&:to_s) }.concat(["/", *ROOT_LINKS]).uniq

      # Ruby and its extensions may link to libraries outside its prefix, such as Homebrew's libgmp and libssl.
      def linked_libraries
        @linked_libraries ||= begin
          config = RbConfig::CONFIG
          libraries_of([RbConfig.ruby, File.join(config["libdir"], config["LIBRUBY_SO"].to_s), *Dir[File.join(config["rubyarchdir"], "{,*/,*/*/}*.bundle")]])
        end
      end

      def libraries_of(files)
        found = []
        until (names = files.flat_map { |file| dependencies(file) }.uniq - found).empty?
          found += names
          files = names
        end
        found.flat_map { |name| [name, File.realpath(name)] }.uniq.freeze
      end

      # The libraries that a 64-bit Mach-O file loads from outside the paths that are always readable.
      def dependencies(file)
        return [] unless File.file?(file)

        data = File.binread(file, 1 << 16).to_s
        return [] if data.bytesize < 32

        magic, commands, size = data.unpack("L<x12L<2")
        return [] unless magic == MACH_O_64 && data.bytesize >= size + 32

        offset = 32
        names = Array.new(commands) do
          command, length, name = data[offset, 12].unpack("L<3")
          entry = data[offset, length]
          offset += length
          entry[name..].unpack1("Z*").force_encoding("UTF-8") if LOAD_DYLIB_COMMANDS.include?(command)
        end
        names.compact.select do |name|
          File.absolute_path(name) == name && BASE_READ_PATHS.none? { |base| name.start_with?("#{base}/") } && File.file?(name)
        end
      end

      def rule(operation, paths)
        filters = paths.filter_map do |path|
          next unless File.exist?(path)

          "(#{File.directory?(path) ? 'subpath' : 'literal'} #{quote(path)})"
        end
        # Seatbelt reads a rule without filters as "allow everywhere", so no surviving path means no rule.
        "(allow #{operation} #{filters.join(' ')})" unless filters.empty?
      end

      def quote(value) = JSON.generate(value)

      def probe
        linked_libraries # Found before the fork, so that the profile of the real child can use them too.
        pid = Process.fork do
          STDERR.reopen(File::NULL, "w")
          command = [File.realpath(RbConfig.ruby), "-e", "exit!(0)"]
          apply!(Policy.new([], [], false, false, []), command: command)
          exec({}, *command, unsetenv_others: true)
        rescue Exception
          exit!(1)
        end
        Process.waitpid2(pid).last.success?
      end

      def library
        @library ||= LIBRARIES.lazy.filter_map do |path|
          Fiddle.dlopen(path)
        rescue Fiddle::DLError
          nil
        end.first or raise LoadError, "sandbox library not found"
      end

      def sandbox_init
        @sandbox_init ||= Fiddle::Function.new(
          library["sandbox_init"],
          [Fiddle::TYPE_VOIDP, Fiddle::TYPE_LONG_LONG, Fiddle::TYPE_VOIDP],
          Fiddle::TYPE_INT
        )
      end

      def sandbox_free_error
        @sandbox_free_error ||= Fiddle::Function.new(library["sandbox_free_error"], [Fiddle::TYPE_VOIDP], Fiddle::TYPE_VOID)
      end
    end
  end
end
