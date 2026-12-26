# frozen_string_literal: true

require "test_helper"

class SaiphTest < Minitest::Test
  def test_reports_backend_without_raising
    assert_includes [true, false], Saiph.available?
    assert_includes [nil, :seatbelt, :seccomp, :appcontainer], Saiph.backend
    assert_equal Saiph.available?, !Saiph.backend.nil?
  end

  # The other tests skip without a backend, which would hide a profile that no Ruby can start with.
  def test_sandbox_is_available
    skip("the machine may not allow it") unless RUBY_PLATFORM.include?("darwin") || (RUBY_PLATFORM.include?("linux") && ENV["CI"])

    assert_nil Saiph.unavailable_reason
  end

  def test_policy_is_an_immutable_value
    value = policy(read_paths: [Dir.tmpdir], env: ["PATH"])

    assert_equal [Dir.tmpdir], value.read_paths
    assert_predicate value, :frozen?
    assert_raises(NoMethodError) { value.read_paths = [] }
  end

  def test_rejects_invalid_policy_before_launch
    invalid = policy(read_paths: ["relative"])

    assert_raises(ArgumentError) { Saiph.spawn([RbConfig.ruby, "-e", "exit"], policy: invalid) }
    assert_raises(ArgumentError) { Saiph.spawn([], policy: policy) }
    assert_raises(ArgumentError) { Saiph.spawn(["missing-saiph-command"], policy: policy) }
  end

  def test_unsupported_environment_fails_closed
    return if Saiph.available?

    assert_raises(Saiph::Unsupported) { Saiph.apply!(policy) }
    assert_raises(Saiph::Unsupported) { Saiph.spawn([RbConfig.ruby, "-e", "exit"], policy: policy) }
  end

  def test_unavailable_reason_matches_availability
    if Saiph.available?
      assert_nil Saiph.unavailable_reason
    else
      refute_empty Saiph.unavailable_reason
    end
  end

  def test_backend_loaded_early_is_still_selected
    file = {seatbelt: "macos", seccomp: "linux", appcontainer: "windows"}[Saiph.backend]
    skip("native sandbox unavailable") unless file

    assert system(RbConfig.ruby, "-I", File.expand_path("../lib", __dir__), "-rsaiph", "-rsaiph/backends/#{file}", "-e",
      "exit!(Saiph.available? ? 0 : 1)")
  end

  # Runs even without a sandbox. The launcher must not execute this code whether or not the setup succeeds.
  def test_child_environment_does_not_run_code_in_the_launcher
    skip("no backend on this platform") unless Saiph.send(:platform)
    skip("Process.spawn cannot pass descriptor 3 on Windows, so no launcher starts") if Gem.win_platform?

    Dir.mktmpdir do |directory|
      root = File.realpath(directory)
      {"RUBYOPT" => "-r#{root}/json.rb", "RUBYLIB" => root}.each do |name, value|
        marker = File.join(root, "marker-#{name}")
        File.write(File.join(root, "json.rb"), "begin; File.write(#{marker.dump}, ''); rescue SystemCallError; end")
        pid = Saiph::Backends::Spawn.call(Saiph.send(:platform), [RbConfig.ruby, "-e", "exit!(0)"],
          policy: policy(env: [name]), env: {name => value}, out: File::NULL, err: File::NULL)
        wait_for(pid)

        refute_path_exists marker
      end
    end
  end

  def test_child_receives_its_environment_values_unchanged
    code = 'exit!(ENV["VISIBLE"].b == "\xFFa\nb".b && ENV["EMPTY"] == "" && !ENV.key?("UNSET") ? 0 : 1)'
    selected = policy(env: ["VISIBLE", "EMPTY", "UNSET"])
    value = Gem.win_platform? ? skip("Windows environment values are Unicode") : "\xFFa\nb"

    assert_predicate sandbox_exit(code, selected, env: {"VISIBLE" => value, "EMPTY" => "", "UNSET" => nil}), :success?
  end

  def test_macos_profile_never_emits_a_rule_without_a_path
    skip("macOS only") unless RUBY_PLATFORM.include?("darwin")
    require "saiph/backends/macos"
    gone = File.join(Dir.tmpdir, "saiph-path-that-does-not-exist")
    selected = policy(read_paths: [gone], write_paths: [gone], exec: true)

    [nil, [RbConfig.ruby]].each do |command|
      profile = Saiph::Backends::MacOS.build_profile(selected, command)
      refute_match(/\(allow (?:file-\S+|process-exec)\s*\)/, profile)
      refute_includes profile, gone
      assert_equal ['(allow file-write* (literal "/dev/null") (literal "/dev/zero"))'], profile.lines(chomp: true).grep(/file-write/)
    end
  end

  def test_starts_an_executable_with_spaces_in_its_path
    skip("uses a POSIX executable") if Gem.win_platform?
    skip("native sandbox unavailable") unless Saiph.available?

    program = ["/usr/bin/true", "/bin/true"].find { |path| File.executable?(path) } or skip("no true executable")
    Dir.mktmpdir do |directory|
      path = File.join(File.realpath(directory), "my tool; exit 3")
      FileUtils.cp(program, path)
      assert_predicate wait_for(Saiph.spawn([path], policy: policy, err: File::NULL)), :success?
      assert_predicate wait_for(Saiph.spawn(path, policy: policy, err: File::NULL)), :success?
    end
  end

  def test_reads_a_declared_non_ascii_path
    skip("AppContainer path grants are deliberately unavailable") if Saiph.backend == :appcontainer

    Dir.mktmpdir do |directory|
      path = File.join(File.realpath(directory), "日本.txt")
      File.write(path, "visible")

      assert_predicate sandbox_exit('exit!(File.read(ARGV.fetch(0)) == "visible" ? 0 : 1)', policy(read_paths: [path]), path), :success?
    end
  end

  def test_child_starts_inside_sandbox
    assert_predicate sandbox_exit("exit!(0)"), :success?
  end

  def test_environment_is_allowlisted
    previous = ENV["SAIPH_TEST_SECRET"]
    ENV["SAIPH_TEST_SECRET"] = "hidden"
    code = 'exit!(ENV["VISIBLE"] == "yes" && !ENV.key?("SAIPH_TEST_SECRET") ? 0 : 1)'

    status = sandbox_exit(code, policy(env: ["VISIBLE"]), env: {"VISIBLE" => "yes"})

    assert_predicate status, :success?
  ensure
    ENV["SAIPH_TEST_SECRET"] = previous
  end

  def test_denies_undeclared_read
    Dir.mktmpdir do |directory|
      path = File.join(directory, "secret")
      File.write(path, "secret")
      code = "begin; File.read(ARGV.fetch(0)); exit!(1); rescue SystemCallError; exit!(0); end"

      assert_predicate sandbox_exit(code, policy, path), :success?
    end
  end

  def test_allows_declared_read
    skip("AppContainer path grants are deliberately unavailable") if Saiph.backend == :appcontainer

    Tempfile.create do |file|
      file.write("visible")
      file.flush
      code = 'exit!(File.read(ARGV.fetch(0)) == "visible" ? 0 : 1)'

      assert_predicate sandbox_exit(code, policy(read_paths: [file.path]), file.path), :success?
    end
  end

  def test_write_scope
    skip("AppContainer path grants are deliberately unavailable") if Saiph.backend == :appcontainer

    Dir.mktmpdir do |root|
      allowed = File.join(root, "allowed")
      forbidden = File.join(root, "forbidden")
      Dir.mkdir(allowed)
      Dir.mkdir(forbidden)
      code = <<~'RUBY'
        File.write(File.join(ARGV.fetch(0), "created"), "ok")
        begin
          File.write(File.join(ARGV.fetch(1), "created"), "bad")
          exit!(1)
        rescue SystemCallError
          exit!(0)
        end
      RUBY

      assert_predicate sandbox_exit(code, policy(write_paths: [allowed]), allowed, forbidden), :success?
      assert_equal "ok", File.read(File.join(allowed, "created"))
      refute_path_exists File.join(forbidden, "created")
    end
  end

  def test_network_is_denied
    code = <<~'RUBY'
      require "socket"
      begin
        TCPSocket.new("127.0.0.1", 9).close
        exit!(1)
      rescue Errno::EACCES, Errno::EPERM
        exit!(0)
      rescue SystemCallError
        exit!(2)
      end
    RUBY

    assert_predicate sandbox_exit(code, policy), :success?
  end

  def test_linux_calls_that_bypass_the_filter_are_denied
    skip("Linux system calls") unless Saiph.backend == :seccomp
    # io_uring_setup, io_uring_enter, io_uring_register, and socket under its x32 number.
    [425, 426, 427, 0x40000000 + 41].each do |number|
      code = "begin; syscall(#{number}, 2, 1, 0, 0, 0, 0); exit!(1); rescue Errno::EPERM; exit!(0); rescue SystemCallError; exit!(2); end"

      assert_predicate sandbox_exit(code, policy(network: true, exec: true)), :success?, "system call #{number}"
    end
  end

  def test_linux_terminal_input_is_denied
    skip("Linux terminal requests") unless Saiph.backend == :seccomp
    # TIOCSTI, TIOCLINUX, and TIOCGWINSZ, which stays allowed and fails because this is no terminal.
    {0x5412 => "EPERM", 0x541c => "EPERM", 0x5413 => "ENOTTY"}.each do |request, error|
      code = "begin; STDIN.ioctl(#{request}, 'x' * 64); exit!(1); rescue Errno::#{error}; exit!(0); end"

      assert_predicate sandbox_exit(code, policy(exec: true)), :success?, "request #{request}"
    end
  end

  def test_child_can_run_threads
    assert_predicate sandbox_exit("exit!(Thread.new { 1 }.value == 1 ? 0 : 1)"), :success?
  end

  def test_child_that_ends_normally_does_not_hang
    assert_predicate sandbox_exit("1"), :success?
  end

  def test_child_process_creation_is_denied
    code = 'exit!(system(RbConfig.ruby, "-e", "exit!(0)") ? 1 : 0)'

    assert_predicate sandbox_exit(code, policy), :success?
  end

  def test_signalling_host_processes_is_denied
    code = 'begin; Process.kill(0, Process.ppid); exit!(1); rescue Errno::EACCES, Errno::EPERM; exit!(0); end'

    assert_predicate sandbox_exit(code, policy), :success?
  end

  def test_child_process_creation_can_be_declared
    code = 'exit!(system(RbConfig.ruby, "-e", "exit!(0)") ? 0 : 1)'

    assert_predicate sandbox_exit(code, policy(exec: true)), :success?
  end

  def test_declared_executables_can_run_as_child_processes
    skip("AppContainer path grants are deliberately unavailable") unless %i[seatbelt seccomp].include?(Saiph.backend)
    # Some systems keep echo and other tools below /usr/lib, which every child may use.
    shell = File.realpath("/bin/dash")
    code = 'exit!(system(ARGV.fetch(0), "-c", "exit 0") ? 0 : 1)'

    assert_predicate sandbox_exit(code, policy(read_paths: [shell], exec: true), shell), :success?
    refute_predicate sandbox_exit(code, policy(exec: true), shell), :success?
    refute_predicate sandbox_exit(code, policy(read_paths: [shell]), shell), :success?
  end

  def test_harmless_devices_are_available
    skip("Windows has no device files") if Gem.win_platform?
    code = <<~RUBY
      File.write("/dev/null", "x")
      File.open("/dev/null", "r+") { |file| file.read.empty? or exit!(2) }
      exit!(File.binread("/dev/urandom", 4).bytesize == 4 ? 0 : 1)
    RUBY

    assert_predicate sandbox_exit(code), :success?
    refute_predicate sandbox_exit("Dir.children('/dev'); exit!(0)"), :success?
  end

  def test_shell_can_be_the_command
    skip("POSIX shell") if Gem.win_platform?
    skip("native sandbox unavailable") unless Saiph.available?

    assert_predicate wait_for(Saiph.spawn(["/bin/sh", "-c", "exit 0"], policy: policy)), :success?
  end

  def test_network_can_be_declared
    skip("AppContainer network grants are deliberately unavailable") if Saiph.backend == :appcontainer
    code = 'require "socket"; socket = Socket.new(:INET, :STREAM); socket.close; exit!(0)'

    assert_predicate sandbox_exit(code, policy(network: true)), :success?
  end

  def test_network_access_includes_name_lookup_and_certificates
    skip("AppContainer network grants are deliberately unavailable") if Saiph.backend == :appcontainer
    code = <<~RUBY
      require "openssl"
      require "resolv"
      File.read("/etc/hosts")
      Resolv::DNS::Config.default_config_hash.fetch(:nameserver).empty? and exit!(2)
      OpenSSL::X509::Store.new.set_default_paths
      ARGV.each { |path| File.read(path) }
      exit!(0)
    RUBY
    certificates = [OpenSSL::X509::DEFAULT_CERT_FILE].select { |path| File.file?(path) }

    assert_predicate sandbox_exit(code, policy(network: true), *certificates), :success?
    refute_predicate sandbox_exit('File.read("/etc/hosts")'), :success?
  end

  def test_child_can_load_the_extensions_of_ruby
    skip("AppContainer limits which libraries load") if Saiph.backend == :appcontainer
    assert_predicate sandbox_exit('require "openssl"; require "yaml"; exit!(YAML.load("a: 1") == {"a" => 1} ? 0 : 1)'), :success?
  end

  def test_apply_restricts_current_process
    skip("native sandbox unavailable") unless Saiph.available?
    skip("AppContainer cannot retrofit the current process") if Saiph.backend == :appcontainer
    if Saiph.backend == :seccomp && RUBY_VERSION >= "3.3" && !Process.euid.zero?
      error = assert_raises(SystemCallError) { Saiph.apply!(policy) }
      assert_match(/several threads/, error.message)
      return
    end

    Dir.mktmpdir do |directory|
      forbidden = File.join(directory, "secret")
      File.write(forbidden, "secret")
      pid = Process.fork do
        Saiph.apply!(policy(env: []))
        begin
          File.read(forbidden)
          exit!(1)
        rescue SystemCallError
          exit!(ENV.empty? ? 0 : 2)
        end
      rescue Exception
        exit!(3)
      end

      assert_predicate wait_for(pid), :success?
    end
  end
end
