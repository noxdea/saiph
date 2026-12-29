# frozen_string_literal: true

require "test_helper"
require "fcntl"
require "json"
require "saiph/backend"
require "saiph/runner"

# What happens around the native sandbox, with a backend that restricts nothing. These tests run on every machine.
class LauncherTest < Minitest::Test
  # Prints what a launcher receives, in place of the launcher that its arguments name.
  ECHO = <<~'RUBY'
    payload = IO.for_fd(Integer(ENV.fetch("SAIPH_PAYLOAD_FD")), "r:UTF-8").read
    $stdout.write(JSON.generate("arguments" => ARGV, "environment" => ENV.to_h, "payload" => JSON.parse(payload)))
  RUBY

  class Backend
    attr_reader :calls, :launcher

    def initialize(available: true, launcher: [])
      @available, @launcher, @calls = available, launcher, []
    end

    def name = :fake
    def available? = @available
    def spawn(command, policy:, **options) = (@calls << [command, policy, options]; :spawned)
    def apply!(policy, command: nil) = @calls << [command, policy]
  end

  def with_platform(platform)
    previous = Saiph.method(:platform)
    replace_platform(platform)
    yield platform
  ensure
    replace_platform(&previous)
  end

  def replace_platform(platform = nil, &body)
    Saiph.singleton_class.send(:remove_method, :platform)
    Saiph.define_singleton_method(:platform, &(body || -> { platform }))
    Saiph.singleton_class.send(:private, :platform)
  end

  def spawned(command = RbConfig.ruby, selected = policy, **options)
    with_platform(Backend.new) do |backend|
      assert_equal :spawned, Saiph.spawn(command, policy: selected, **options)
      backend.calls.fetch(0)
    end
  end

  def test_describes_the_backend
    with_platform(Backend.new) { assert_equal [true, :fake, nil], [Saiph.available?, Saiph.backend, Saiph.unavailable_reason] }
    with_platform(nil) do
      assert_equal [false, nil, "#{RUBY_PLATFORM} has no sandbox backend"], [Saiph.available?, Saiph.backend, Saiph.unavailable_reason]
    end
    [nil, Backend.new(available: false)].each do |platform|
      with_platform(platform) do
        error = assert_raises(Saiph::Unsupported) { Saiph.apply!(policy) }
        assert_equal "no supported sandbox backend is available", error.message
        assert_raises(Saiph::Unsupported) { Saiph.spawn(RbConfig.ruby, policy: policy) }
      end
    end
  end

  def test_explains_why_the_probe_failed
    skip("needs fork") unless Process.respond_to?(:fork)
    failing = ->(&apply) { Backend.new(available: false).tap { |backend| backend.define_singleton_method(:apply!) { |_policy, command:| apply.call(command) } } }
    {
      ->(_command) { raise "no\nway \xFF" } => "the fake probe exited with 1: RuntimeError: no\nway \uFFFD",
      ->(_command) { exit!(7) } => "the fake probe exited with 7",
      ->(_command) { Process.kill("KILL", Process.pid); sleep } => "the fake probe was killed by SIGKILL",
      ->(command) { command == [File.realpath(RbConfig.ruby), "-e", "exit!(0)"] } => "the fake probe exited with 0"
    }.each { |apply, reason| with_platform(failing.call(&apply)) { assert_equal reason, Saiph.unavailable_reason } }
  end

  def test_hands_the_backend_a_checked_policy
    Dir.mktmpdir do |directory|
      root = File.realpath(directory)
      file = File.join(root, "file")
      File.write(file, "")
      selected = policy(read_paths: [file, root, file], write_paths: file, network: true, env: [:A, "B", "A"])
      _command, checked, options = spawned(RbConfig.ruby, selected, out: :err)

      assert_equal [[file, root], [file], true, false, %w[A B]], checked.to_h.values
      assert_equal({out: :err}, options)
      assert_predicate checked, :frozen?
      [checked.read_paths, checked.write_paths, checked.env, checked.read_paths[0], checked.env[0]].each { |value| assert_predicate value, :frozen? }
      assert_equal [true, [], []], spawned(RbConfig.ruby, policy(exec: true, read_paths: nil, env: nil))[1].then { |value| [value.exec, value.read_paths, value.env] }

      missing = File.join(root, "missing")
      {
        {read_paths: ["relative"]} => "read_paths must contain absolute paths", {write_paths: [File.join(root, "..", "x")]} => "write_paths must contain absolute paths",
        {read_paths: [missing]} => "read_paths path does not exist: #{missing}", {write_paths: [missing]} => "write_paths path does not exist: #{missing}",
        {network: nil} => "network must be true or false", {network: 1} => "network must be true or false", {exec: nil} => "exec must be true or false", {exec: "true"} => "exec must be true or false",
        {env: [""]} => "invalid environment name", {env: ["A=B"]} => "invalid environment name", {env: ["A\0"]} => "invalid environment name"
      }.each do |changes, message|
        assert_equal message, assert_raises(ArgumentError) { spawned(RbConfig.ruby, policy(**changes)) }.message
      end
      assert_equal "policy must be a Saiph::Policy", assert_raises(ArgumentError) { spawned(RbConfig.ruby, {}) }.message
    end
  end

  def test_follows_links_to_the_files_that_a_policy_names
    skip("links need privileges on Windows") if Gem.win_platform?
    Dir.mktmpdir do |directory|
      root = File.realpath(directory)
      File.write(File.join(root, "file"), "")
      File.symlink("file", File.join(root, "link"))
      program = File.join(root, "program")
      File.write(program, "")
      File.chmod(0o755, program)
      File.symlink("program", File.join(root, "tool"))

      assert_equal [File.join(root, "file")], spawned(RbConfig.ruby, policy(read_paths: [File.join(root, "link")]))[1].read_paths
      assert_equal [program, "tool"], spawned([File.join(root, "tool"), "tool"])[0]
    end
  end

  def test_finds_the_command
    ruby = File.realpath(RbConfig.ruby)
    assert_equal [ruby, "-e", "1", "2"], spawned([RbConfig.ruby, "-e", 1, :"2"])[0]
    assert_equal [ruby], spawned(RbConfig.ruby)[0]
    assert_predicate spawned(RbConfig.ruby)[0], :frozen?
    ["", nil, [], [""], ["a\0b"], [RbConfig.ruby, "a\0b"], "./missing", __dir__, __FILE__].each do |command|
      next if command == __FILE__ && Gem.win_platform?

      assert_raises(ArgumentError, command.inspect) { spawned(command) }
    end
    assert_equal "command contains a null byte", assert_raises(ArgumentError) { spawned([RbConfig.ruby, "\0"]) }.message
  end

  def test_searches_the_path_in_order
    skip("needs executable bits") if Gem.win_platform?
    previous = ENV["PATH"]
    Dir.mktmpdir do |directory|
      root = File.realpath(directory)
      plain, folder, first, second = %w[plain folder first second].map { |name| File.join(root, name).tap { |path| Dir.mkdir(path) } }
      File.write(File.join(plain, "tool"), "")
      Dir.mkdir(File.join(folder, "tool"))
      [first, second].each { |path| File.join(path, "tool").then { |file| File.write(file, ""); File.chmod(0o755, file) } }
      ENV["PATH"] = [plain, folder, first, second].join(File::PATH_SEPARATOR)

      assert_equal [File.join(first, "tool"), "x"], spawned(%w[tool x])[0]
      ENV["PATH"] = [plain, folder].join(File::PATH_SEPARATOR)
      assert_equal "command executable was not found", assert_raises(ArgumentError) { spawned("tool") }.message
      ENV.delete("PATH")
      assert_raises(ArgumentError) { spawned("tool") }
      Dir.chdir(first) { assert_equal [File.join(first, "tool")], spawned("./tool")[0] }
    end
  ensure
    ENV["PATH"] = previous
  end

  def test_applies_the_policy_and_drops_other_variables
    previous = ENV.to_h
    with_platform(Backend.new) do |backend|
      ENV["SAIPH_A"], ENV["SAIPH_B"] = "a", "b"
      assert_equal true, Saiph.apply!(policy(env: %w[SAIPH_A SAIPH_C]))
      assert_equal({"SAIPH_A" => "a"}, ENV.to_h)
      assert_equal [nil, %w[SAIPH_A SAIPH_C]], backend.calls.fetch(0).then { |command, applied| [command, applied.env] }
      ENV.replace(previous)
    end
  ensure
    ENV.replace(previous)
  end

  def launch(command, selected = policy, **options)
    skip("Process.spawn cannot pass descriptor 3 on Windows") if Gem.win_platform?
    reader, writer = IO.pipe
    backend = Backend.new(launcher: [RbConfig.ruby, "-rjson", "-e", ECHO, "--"])
    pid = Saiph::Backends::Spawn.call(backend, command, policy: selected, out: writer, **options)
    writer.close
    JSON.parse(reader.read.force_encoding("UTF-8")).tap { assert_predicate wait_for(pid), :success? }
  ensure
    [reader, writer].compact.each { |io| io.close unless io.closed? }
  end

  def test_gives_the_launcher_the_command_and_nothing_else
    ENV["SAIPH_HOST"] = "host"
    selected = policy(read_paths: ["/a"], write_paths: ["/b"], network: true, env: %w[SAIPH_HOST GIVEN EMPTY REMOVED ABSENT])
    found = launch(["tool", "日本"], selected, env: {GIVEN: :value, "EMPTY" => "", "REMOVED" => nil})

    assert_equal ["fake", "3"], found["environment"].values_at("SAIPH_BACKEND", "SAIPH_PAYLOAD_FD")
    refute found["environment"].key?("SAIPH_HOST")
    refute found["environment"].key?("HOME")
    assert_equal [RbConfig.ruby, "-I", File.expand_path("../lib", __dir__), "-rsaiph/runner", "-e", "Saiph::Runner.run"], found["arguments"]
    assert_equal ["tool", "日本"], found["payload"]["command"]
    assert_equal({"SAIPH_HOST" => "host", "GIVEN" => "value", "EMPTY" => ""}, found["payload"]["environment"].transform_values { |value| value.unpack1("m0") })
    assert_equal({"read_paths" => ["/a"], "write_paths" => ["/b"], "network" => true, "exec" => false, "env" => selected.env}, found["payload"]["policy"])
  ensure
    ENV.delete("SAIPH_HOST")
  end

  def test_keeps_other_descriptors_from_the_launcher
    skip("Process.spawn cannot pass descriptor 3 on Windows") if Gem.win_platform?
    File.open(__FILE__) do |file|
      inherited = IO.for_fd(file.fcntl(Fcntl::F_DUPFD, 200)) # Other programs open files without the flag that closes them.
      inherited.close_on_exec = false
      code = "begin; IO.for_fd(#{inherited.fileno}); exit!(1); rescue Errno::EBADF; IO.for_fd(3).read; exit!(7); end"
      pid = Saiph::Backends::Spawn.call(Backend.new(launcher: [RbConfig.ruby, "-e", code, "--"]), ["x"], policy: policy)
      assert_equal 7, wait_for(pid).exitstatus
    ensure
      inherited&.close
    end
  end

  def test_refuses_variables_that_the_policy_does_not_name
    call = ->(variables) { Saiph::Backends::Spawn.call(Backend.new, ["x"], policy: policy(env: ["A"]), env: variables) }
    assert_equal "environment variable is not allowed: B", assert_raises(ArgumentError) { call.call("A" => "1", "B" => "2") }.message
    assert_equal "environment variable is not allowed: B", assert_raises(ArgumentError) { call.call(B: nil) }.message
    assert_equal "env must be a hash", assert_raises(ArgumentError) { call.call([]) }.message
  end

  def test_leaves_no_descriptor_or_process_when_the_launcher_fails
    skip("Process.spawn cannot pass descriptor 3 on Windows") if Gem.win_platform?
    GC.start
    open_pipes = -> { ObjectSpace.each_object(IO).count { |io| !io.closed? } }
    before = open_pipes.call
    assert_raises(SystemCallError) { Saiph::Backends::Spawn.call(Backend.new(launcher: ["/missing/launcher"]), ["x"], policy: policy) }
    assert_equal before, open_pipes.call
    # The launcher stops reading and goes on.
    assert_raises(Errno::EPIPE) { Saiph::Backends::Spawn.call(Backend.new(launcher: [RbConfig.ruby, "-e", "IO.for_fd(3).close; sleep", "--"]), ["x" * 1_000_000], policy: policy) }
    assert_equal before, open_pipes.call
    assert_raises(Errno::ECHILD) { Process.wait(-1, Process::WNOHANG) }
  end

  # Runs the launcher in a child of this process, whose exit status and error output it returns.
  def run_launcher(command, backend: Backend.new, requested: "fake", environment: {}, selected: {})
    skip("needs fork") unless Process.respond_to?(:fork)
    payload = JSON.generate("command" => command, "environment" => environment.transform_values { |value| [value].pack("m0") },
      "policy" => {"read_paths" => [], "write_paths" => [], "network" => false, "exec" => false, "env" => []}.merge(selected))
    input, writer = IO.pipe
    errors, error_writer = IO.pipe
    writer.write(payload)
    writer.close
    pid = Process.fork do
      $stderr.reopen(error_writer)
      replace_platform(backend)
      ENV["SAIPH_PAYLOAD_FD"], ENV["SAIPH_BACKEND"] = input.fileno.to_s, requested
      Saiph::Runner.run
    end
    error_writer.close
    [wait_for(pid).exitstatus, errors.read]
  ensure
    [input, errors].compact.each(&:close)
  end

  def test_starts_the_command_with_its_own_environment
    code = 'exit!(ENV.key?("SAIPH_PAYLOAD_FD") || ENV.key?("HOME") || ENV["A"].b != "\u00E9".b || ARGV != ["x y"] ? 1 : 5)'
    assert_equal 5, run_launcher([RbConfig.ruby, "-e", code, "x y"], environment: {"A" => "é"})[0]

    applied = Backend.new.tap { |backend| backend.define_singleton_method(:apply!) { |found, command:| exit!(9) if [found.read_paths, found.write_paths, found.network, found.exec, found.env, command] == [["/a"], ["/b"], true, true, ["C"], ["x"]] } }
    assert_equal 9, run_launcher(["x"], backend: applied, selected: {"read_paths" => ["/a"], "write_paths" => ["/b"], "network" => true, "exec" => true, "env" => ["C"]})[0]
    launching = Backend.new.tap { |backend| backend.define_singleton_method(:launch) { |command, policy:| command == ["x"] && policy.env == ["C"] ? 11 : 1 } }
    assert_equal 11, run_launcher(["x"], backend: launching, selected: {"env" => ["C"]})[0]
  end

  def test_never_starts_the_command_when_the_sandbox_fails
    failing = Backend.new.tap { |backend| backend.define_singleton_method(:apply!) { |*, **| raise Saiph::Error, "refused" } }
    assert_equal [126, "saiph: refused\n"], run_launcher([RbConfig.ruby, "-e", "exit!(0)"], backend: failing)
    ["other", ""].each { |requested| assert_equal [126, "saiph: sandbox backend changed while starting\n"], run_launcher([RbConfig.ruby, "-e", "exit!(0)"], requested: requested) }
    assert_equal [126, "saiph: sandbox backend changed while starting\n"], run_launcher([RbConfig.ruby, "-e", "exit!(0)"], backend: nil)
    status, errors = run_launcher(["/missing/program"])
    assert_equal 126, status
    assert_match(/\Asaiph: No such file or directory/, errors)
  end
end
