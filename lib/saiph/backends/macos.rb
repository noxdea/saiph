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

      # Symbolic links into /private, on the way to a path as the caller wrote it.
      ROOT_LINKS = ["/etc", "/tmp", "/var"].freeze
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
        reads = (BASE_READ_PATHS + linked_libraries + policy.read_paths + policy.write_paths + Array(command&.first)).uniq
        lines = ["(version 1)", "(deny default)", "(allow sysctl-read)", "(allow process-info*)"]
        lines << rule("file-read*", reads)
        # dyld reads the root directory, and resolving a path looks at every directory above it.
        lines << '(allow file-read-data (literal "/"))'
        lines << "(allow file-read-metadata #{parents(reads).map { |path| "(literal #{quote(path)})" }.join(" ")})"
        lines << rule("file-write*", policy.write_paths) unless policy.write_paths.empty?
        lines << "(allow network*)" if policy.network
        if command
          lines << "(allow process-exec (literal #{quote(command.first)}))"
          lines << "(allow process-fork)" if policy.exec
        elsif policy.exec
          lines << rule("process-exec", policy.read_paths)
          lines << "(allow process-fork)"
        end
        lines.compact.join("\n")
      end

      def parents(paths) = paths.flat_map { |path| Pathname.new(path).ascend.drop(1).map(&:to_s) }.concat(["/", *ROOT_LINKS]).uniq

      # Ruby may link to libraries outside its prefix, such as Homebrew's libgmp, and cannot start without them.
      def linked_libraries
        @linked_libraries ||= begin
          system = Fiddle.dlopen("/usr/lib/libSystem.B.dylib")
          count = Fiddle::Function.new(system["_dyld_image_count"], [], Fiddle::TYPE_INT)
          header = Fiddle::Function.new(system["_dyld_get_image_header"], [Fiddle::TYPE_INT], Fiddle::TYPE_VOIDP)
          names = Array.new(count.call) { |index| header.call(index) }.reject(&:null?).flat_map { |image| dependencies(image) }
          names = names.uniq.reject { |name| BASE_READ_PATHS.any? { |base| name.start_with?("#{base}/") } }
          names.select { |name| File.absolute_path(name) == name && File.file?(name) }.flat_map { |name| [name, File.realpath(name)] }.uniq.freeze
        end
      end

      # The names in the load commands of a mach_header_64.
      def dependencies(image)
        commands, size = image[16, 8].unpack("L<2")
        data = image[32, size]
        offset = 0
        Array.new(commands) do
          command, length, name = data[offset, 12].unpack("L<3")
          entry = data[offset, length]
          offset += length
          entry[name..].unpack1("Z*").force_encoding("UTF-8") if LOAD_DYLIB_COMMANDS.include?(command)
        end.compact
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
