# frozen_string_literal: true

require "test_helper"
require "json"
require "saiph/backend"

# What the backends ask the operating system for. Most of it can be checked on another system.
class BackendsTest < Minitest::Test
  # Replaces methods of a module while the block runs.
  def with_methods(target, methods)
    previous = methods.keys.to_h { |name| [name, target.method(name)] }
    replace = ->(name, body) { target.singleton_class.send(:remove_method, name); target.define_singleton_method(name, body) }
    methods.each { |name, body| replace.call(name, body) }
    yield
  ensure
    previous&.each { |name, body| replace.call(name, body.to_proc) }
  end

  def linux
    require "saiph/backends/linux"
    Saiph::Backends::Linux
  end

  # Installs the filter for a policy into a kernel that only this test knows, and returns what it does with a call.
  def linux_filter(selected, cpu)
    program = nil
    control = lambda do |option, mode, pointer, *rest|
      raise "unexpected prctl" unless [option, mode, rest] == [22, 2, [0, 0]]

      length, address = pointer[0, 16].unpack("S<x6Q<")
      program = Fiddle::Pointer.new(address)[0, length * 8].unpack("S<CCL<" * length).each_slice(4).to_a
      0
    end
    with_methods(linux, host_cpu: -> { cpu }, prctl: -> { control }) { linux.apply_seccomp(selected) }
    lambda do |number, *arguments, arch: {"x86_64" => 0xc000003e}.fetch(cpu, 0xc00000b7)|
      data = [number, arch, 0, *arguments, *Array.new(6 - arguments.length, 0)].pack("L<L<Q<Q<6")
      value, position = nil, 0
      loop do
        code, yes, no, operand = program.fetch(position)
        position += 1
        case code
        when 0x20
          raise "unaligned load" unless (operand % 4).zero?

          value = data[operand, 4].unpack1("L<")
        when 0x15 then position += value == operand ? yes : no
        when 0x35 then position += value >= operand ? yes : no
        when 0x45 then position += (value & operand).zero? ? no : yes
        when 0x06 then break {0x7fff0000 => :allow, 0x80000000 => :kill, 0x50001 => :denied, 0x50026 => :missing}.fetch(operand)
        else raise "unknown instruction #{code}"
        end
      end
    end
  end

  NETWORK_CALLS = {
    "x86_64" => [41, 42, 43, 44, 45, 46, 47, 49, 50, 53, 288, 299, 307], "aarch64" => [198, 199, 200, 201, 202, 203, 206, 207, 211, 212, 242, 243, 269]
  }.freeze
  # Tracing, kernel modules, mounts, namespaces, keys, other processes, and io_uring.
  FORBIDDEN_CALLS = {
    "x86_64" => [62, 101, 129, 155, 165, 166, 167, 168, 169, 175, 176, 200, 234, 246, 248, 249, 250, 272, 297, 298, 304, 308, 310, 311, 313, 321, 323, 424, 425, 426, 427],
    "aarch64" => [39, 40, 41, 97, 104, 105, 106, 117, 129, 130, 131, 138, 142, 217, 218, 219, 224, 225, 240, 241, 265, 268, 270, 271, 273, 280, 282, 424, 425, 426, 427]
  }.freeze
  CREATE_CALLS = {"x86_64" => {clone: 56, fork: 57, vfork: 58, ioctl: 16}, "aarch64" => {clone: 220, ioctl: 29}}.freeze

  def test_linux_filter_denies_exactly_the_calls_that_escape_the_policy
    {"x86_64" => "x86_64", "aarch64" => "aarch64", "arm64" => "aarch64"}.each do |cpu, table|
      calls = CREATE_CALLS.fetch(table)
      [true, false].product([true, false]).each do |network, exec|
        run = linux_filter(policy(network: network, exec: exec), cpu)
        denied = FORBIDDEN_CALLS.fetch(table) + (network ? [] : NETWORK_CALLS.fetch(table)) + (exec ? [] : calls.values_at(:clone, :fork, :vfork).compact)
        assert_equal denied.sort, (0..500).select { |number| run.call(number) == :denied }, [cpu, network, exec].inspect
        assert_equal exec ? [] : [435], (0..500).select { |number| run.call(number) == :missing }
        # A thread shares everything with the process, unlike a new process.
        assert_equal :allow, run.call(calls[:clone], 0x3d0f00)
        assert_equal exec ? :allow : :denied, run.call(calls[:clone], 0x01200011)
        {0x5412 => :denied, 0x541c => :denied, 0x5413 => :allow, 0x5411 => :allow, 0x7_0000_5412 => :denied}.each { |request, result| assert_equal result, run.call(calls[:ioctl], 0, request), request.to_s(16) }
        assert_equal :allow, run.call(1, 0, 0x5412)
        # A request is not the number of a call.
        assert_equal :allow, run.call(calls[:ioctl], 0, denied.first)
        [0x40000000, 0x40000029, 0xffffffff].each { |number| assert_equal :denied, run.call(number) }
        assert_equal :kill, run.call(1, arch: 0x40000003)
      end
    end
  end

  # The rights of Landlock by their bit.
  EXECUTE, WRITE_FILE, READ_FILE, READ_DIR = 1, 2, 4, 8
  WRITE_DIR = 2 | 16 | 32 | 128 | 256 | 512 | 1024 | 4096

  def landlock_rules(selected, abi, command)
    calls, rules, handled = [], {}, nil
    ruleset = File.open(File::NULL).tap { |file| file.autoclose = false }.fileno
    with_methods(linux, landlock_abi: -> { abi }, landlock_create: ->(pointer, size, flags) { handled = pointer[0, 8].unpack1("Q<"); calls << [:create, size, flags]; ruleset },
      add_landlock_rule: ->(found, path, rights) { calls << [:rule, found == ruleset]; rules[path] = rights },
      prctl: -> { ->(*arguments) { calls << arguments; 0 } }, landlock_restrict: ->(found, flags) { calls << [:restrict, found == ruleset, flags]; 0 }) { linux.apply_landlock(selected, command) }
    assert_equal [[:create, 8, 0], [:rule, true], [38, 1, 0, 0, 0], [:restrict, true, 0]], calls.uniq
    assert_raises(Errno::EBADF) { IO.for_fd(ruleset, autoclose: false).stat }
    [rules, handled]
  end

  def test_linux_rules_grant_only_what_the_policy_names
    skip("uses POSIX paths") if Gem.win_platform?
    Dir.mktmpdir do |directory|
      root = File.realpath(directory)
      folder, output, file, log, tool = %w[folder output file log tool].map { |name| File.join(root, name) }
      [folder, output].each { |path| Dir.mkdir(path) }
      [file, log, tool].each { |path| File.write(path, "") }
      names = [folder, output, file, log, tool, "/dev/null", "/dev/zero", "/dev/random", "/dev/urandom"]
      selected = policy(read_paths: [folder, file], write_paths: [output, log])
      {1 => [0x1fff, 0, 0], 2 => [0x3fff, 0x2000, 0], 3 => [0x7fff, 0x2000, 0x4000], 4 => [0x7fff, 0x2000, 0x4000], 5 => [0xffff, 0x2000, 0x4000]}.each do |abi, (all, refer, truncate)|
        rules, handled = landlock_rules(selected, abi, [tool])
        assert_equal all, handled
        assert_equal [READ_FILE | READ_DIR, READ_FILE | READ_DIR | WRITE_DIR | refer | truncate, READ_FILE, READ_FILE | WRITE_FILE | truncate, EXECUTE | READ_FILE,
          READ_FILE | WRITE_FILE | truncate, READ_FILE | WRITE_FILE | truncate, READ_FILE, READ_FILE], rules.values_at(*names), abi
        assert_equal READ_FILE | READ_DIR | EXECUTE, rules.fetch(File.realpath(RbConfig::CONFIG["prefix"]))
        refute rules.key?(File.realpath("/etc/hosts"))
      end
      rules, = landlock_rules(policy(read_paths: [folder, file], write_paths: [folder], exec: true, network: true), 3, nil)
      assert_equal [READ_FILE | READ_DIR | WRITE_DIR | 0x6000 | EXECUTE, READ_FILE | EXECUTE], rules.values_at(folder, file)
      assert_equal READ_FILE, rules.fetch(File.realpath("/etc/hosts"))
      refute rules.key?(tool)
    end
  end

  def test_linux_reports_the_call_that_failed
    failing = ->(*) { -1 }
    enter = lambda do |results, network: false|
      calls = []
      unshare = ->(flags) { calls << flags; results.shift }
      with_methods(linux, unshare: -> { unshare }, mount: -> { ->(*arguments) { calls << arguments; results.shift } }) { linux.setup_namespaces(network: network) }
      calls
    end
    # With privileges, no user namespace is needed.
    assert_equal [0x50020000, 0x40020000, [0, "/", 0, 0x44000, 0]], enter.call([-1, 0, 0])
    assert_equal [0x10020000, 0x00020000, [0, "/", 0, 0x44000, 0]], enter.call([-1, 0, 0], network: true)
    {Errno::EPERM => /\A[^(]*unshare\z/, Errno::EINVAL => /only spawn can work/}.each do |error, message|
      Fiddle.last_error = error::Errno
      assert_match(message, assert_raises(error) { enter.call([-1, -1]) }.message)
    end
    assert_match(/mount private namespace/, assert_raises(SystemCallError) { enter.call([-1, 0, -1]) }.message)
    with_methods(linux, host_cpu: -> { "x86_64" }, prctl: -> { failing }) { assert_match(/PR_SET_SECCOMP/, assert_raises(SystemCallError) { linux.apply_seccomp(policy) }.message) }
    with_methods(linux, landlock_abi: -> { 3 }, landlock_create: failing) { assert_match(/landlock_create_ruleset/, assert_raises(SystemCallError) { linux.apply_landlock(policy, nil) }.message) }
    with_methods(linux, host_cpu: -> { "riscv64" }) { assert_match(/requires x86-64 or AArch64/, assert_raises(Saiph::Unsupported) { linux.apply!(policy) }.message) }
  end

  def test_network_access_reads_the_files_for_names_and_certificates
    skip("uses POSIX paths") if Gem.win_platform?
    paths = Saiph::Backends::Network.read_paths
    assert_includes paths, "/etc/hosts"
    assert_includes paths, File.realpath("/etc/hosts")
    assert_equal paths, paths.uniq
    assert_empty paths.reject { |path| File.exist?(path) }
    known = Saiph::Backends::Network::FILES + Saiph::Backends::Network.certificates
    assert_empty paths.reject { |path| known.any? { |name| File.exist?(name) && File.realpath(name) == File.realpath(path) } }
    [OpenSSL::X509::DEFAULT_CERT_FILE, OpenSSL::X509::DEFAULT_CERT_DIR].select { |path| File.exist?(path) }.each { |path| assert_includes paths, path }
  end

  def macos
    skip("macOS only") unless RUBY_PLATFORM.include?("darwin")
    require "saiph/backends/macos"
    Saiph::Backends::MacOS
  end

  # The paths that a profile names after an operation.
  def granted(profile, operation)
    profile.lines(chomp: true).select { |line| line.start_with?("(allow #{operation} ") }.flat_map { |line| line.scan(/\((literal|subpath) ("(?:\\.|[^"])*")\)/).map { |kind, path| [kind.to_sym, JSON.parse(path)] } }
  end

  def test_macos_profile_grants_only_what_the_policy_names
    backend = macos
    Dir.mktmpdir do |directory|
      root = File.realpath(directory)
      folder, output, file, tool = ["folder", "output", "a \"b\"", "tool"].map { |name| File.join(root, name) }
      [folder, output].each { |path| Dir.mkdir(path) }
      [file, tool].each { |path| File.write(path, "") }
      profile = ->(**changes) { backend.build_profile(policy(read_paths: [folder, file], write_paths: [output], **changes), [tool, "argument"]) }
      own = ->(paths) { paths.select { |_kind, path| path.start_with?(root) } }

      plain = profile.call
      assert_equal ["(version 1)", "(deny default)"], plain.lines(chomp: true).first(2)
      assert_equal [[:subpath, folder], [:literal, file], [:subpath, output], [:literal, tool]], own.call(granted(plain, "file-read*"))
      assert_equal [[:subpath, output]], own.call(granted(plain, "file-write*"))
      assert_equal [[:literal, tool]], granted(plain, "process-exec")
      refute_match(/network|process-fork/, plain)
      assert_includes granted(plain, "file-read*"), [:subpath, "/System"]
      assert_includes granted(plain, "file-read*"), [:literal, "/dev/urandom"]
      refute_includes granted(plain, "file-read*"), [:literal, "/private/etc/hosts"]
      [root, "/"].each { |path| assert_includes granted(plain, "file-read-metadata"), [:literal, path] }
      %w[/etc /tmp /var].each { |link| assert_includes granted(plain, "file-read-metadata"), [:literal, link] }
      assert_equal [[:literal, "/"]], granted(plain, "file-read-data")

      backend.linked_libraries.each { |path| assert_includes granted(plain, "file-read*"), [:literal, path] }
      assert_includes granted(plain, "file-read*"), [File.directory?("/private/var/select/sh") ? :subpath : :literal, "/private/var/select/sh"]
      library = File.join(directory, "library")
      File.write(library, "")
      with_methods(backend, dependencies: ->(path) { path == file ? [library] : [] }) do
        refute_includes own.call(granted(profile.call, "file-read*")).map(&:last), File.realpath(library)
        assert_includes own.call(granted(profile.call(exec: true), "file-read*")).map(&:last), File.realpath(library)
      end

      children = profile.call(exec: true)
      assert_equal [[:literal, tool], [:subpath, folder], [:literal, file]], granted(children, "process-exec")
      assert_includes children.lines(chomp: true), "(allow process-fork)"
      network = profile.call(network: true)
      assert_includes network.lines(chomp: true), "(allow network*)"
      assert_includes granted(network, "file-read*"), [:literal, "/private/etc/hosts"]
      shell = File.realpath("/private/var/select/sh")
      assert_equal [[:literal, "/bin/sh"], [:literal, shell]], granted(backend.build_profile(policy, ["/bin/sh", "-c", "exit"]), "process-exec")
    end
  end

  def test_macos_reports_why_a_profile_was_refused
    backend = macos
    message = nil
    capture_subprocess_io do # The system library writes to the error output, too.
      with_methods(backend, build_profile: ->(*) { "(version 1)\n(no-such-rule)" }) { message = assert_raises(Saiph::Error) { backend.apply!(policy) }.message }
    end
    refute_includes ["", "sandbox_init failed"], message
  end

  def test_macos_finds_the_libraries_that_a_program_loads
    skip("uses POSIX paths") if Gem.win_platform?
    require "saiph/backends/macos"
    backend = Saiph::Backends::MacOS
    Dir.mktmpdir do |directory|
      root = File.realpath(directory)
      first, second, weak, lazy, missing = %w[first second weak lazy missing].map { |name| File.join(root, name) }
      # A 64-bit header, and commands with a type, a length, and the offset of a name.
      program = lambda do |*names, magic: 0xfeedfacf, kinds: []|
        commands = names.each_with_index.map do |name, index|
          text = "#{name}\0".b.ljust((name.bytesize / 8 + 1) * 8, "\0")
          [kinds[index] || 0xc, 24 + text.bytesize, 24, 0, 0, 0].pack("L<6") + text
        end
        [magic, 0, 0, 2, commands.length, commands.sum(&:bytesize), 0, 0].pack("L<8") + commands.join
      end
      File.binwrite(second, program.call(first))
      File.binwrite(weak, "text")
      File.binwrite(lazy, "")
      File.binwrite(first, program.call(second, weak, "/usr/lib/libSystem.B.dylib", "@rpath/other", missing, lazy, weak, kinds: [0xc, 0x80000018, 0xc, 0xc, 0xc, 0x8000001f, 0x2]))

      assert_equal [second, weak, lazy], backend.dependencies(first)
      assert_equal [first, second, weak, lazy], backend.libraries_of([first]).sort_by { |path| [first, second, weak, lazy].index(path) }
      File.symlink(second, File.join(root, "link"))
      File.binwrite(weak, program.call(File.join(root, "link")))
      assert_equal [File.join(root, "link"), second, first].sort, (backend.libraries_of([weak]) - [weak, lazy]).sort
      File.binwrite(lazy, program.call(first, magic: 0xfeedface))
      [lazy, missing, root].each { |path| assert_empty backend.dependencies(path) }
      File.binwrite(lazy, program.call(first)[0..-2])
      assert_empty backend.dependencies(lazy)
    end
  end

  def windows
    require "saiph/backends/windows"
    Saiph::Backends::Windows
  end

  # Splits a command line by the rules of the C runtime on Windows.
  def split_command_line(line)
    arguments, current, quoted, position = [], nil, false, 0
    while position < line.length
      slashes = line[position..][/\A\\*/].length
      following = line[position + slashes]
      if following == '"'
        current = "#{current}#{"\\" * (slashes / 2)}"
        slashes.odd? ? current << '"' : quoted = !quoted
        position += slashes + 1
      elsif slashes.positive?
        current = "#{current}#{"\\" * slashes}"
        position += slashes
      else
        following.match?(/\s/) && !quoted ? (arguments << current if current; current = nil) : current = "#{current}#{following}"
        position += 1
      end
    end
    current ? arguments << current : arguments
  end

  def test_windows_quotes_arguments_so_that_programs_read_them_back
    random = Random.new(1)
    [["", "a b", "a\"b", "a\\", "a b\\", "a\\\"b", "\\\\server\\x y\\\\", "tab\tx"], *Array.new(300) { Array.new(3) { Array.new(random.rand(6)) { ["\\", "\"", " ", "a"].sample(random: random) }.join } }].each do |arguments|
      assert_equal arguments, split_command_line(arguments.map { |argument| windows.quote_argument(argument) }.join(" "))
    end
    assert_equal "plain\\x", windows.quote_argument("plain\\x")
    assert_equal "\xE5\x65\0\0".b, windows.wide("日")
  end

  def test_windows_refuses_what_it_cannot_enforce
    message = ->(changes, &use) { assert_raises(Saiph::Unsupported) { (use || windows.method(:validate_policy!)).call(policy(**changes)) }.message }
    [{read_paths: ["C:/"]}, {write_paths: ["C:/"]}].each { |changes| assert_match(/ACL/, message.call(changes)) }
    assert_match(/network/, message.call({network: true}))
    assert_nil windows.validate_policy!(policy(exec: true, env: ["A"]))
    assert_match(/network/, message.call({network: true}) { |selected| windows.spawn(["x"], policy: selected) })
    assert_match(/network/, message.call({network: true}) { |selected| windows.launch(["x"], policy: selected) })
    assert_match(/while creating a child process/, message.call({}) { |selected| windows.apply!(selected) })
  end

  def test_windows_job_ends_children_and_limits_their_number
    jobs = []
    set = ->(job, kind, pointer, size) { jobs << [job, kind, size, pointer[0, size].unpack("x16L<x20L<")]; 1 }
    with_methods(windows, set_job: -> { set }) { [false, true].each { |allowed| windows.configure_job(5, allow_children: allowed) } }
    assert_equal [[5, 9, 144, [0x2008, 1]], [5, 9, 144, [0x2000, 0]]], jobs
    with_methods(windows, set_job: -> { ->(*) { 0 } }) { assert_match(/SetInformationJobObject/, assert_raises(SystemCallError) { windows.configure_job(5, allow_children: true) }.message) }
  end
end
