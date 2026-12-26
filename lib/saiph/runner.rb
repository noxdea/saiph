# frozen_string_literal: true

require_relative "../saiph" unless defined?(Saiph::Policy)

module Saiph
  module Runner
    module_function

    def run
      fd = Integer(ENV.delete("SAIPH_PAYLOAD_FD"), 10)
      requested = ENV.delete("SAIPH_BACKEND")
      input = IO.for_fd(fd, "r:UTF-8")
      payload = JSON.parse(input.read)
      input.close
      values = payload.fetch("policy").values_at("read_paths", "write_paths", "network", "exec", "env")
      policy = Policy.new(*values)
      # The parent has probed the backend. Without it, applying the policy fails and the command never starts.
      implementation = Saiph.send(:platform)
      raise Unsupported, "sandbox backend changed while starting" unless implementation&.name.to_s == requested

      command = payload.fetch("command")
      ENV.replace(payload.fetch("environment").transform_values { |value| value.unpack1("m0").force_encoding("UTF-8") })
      exit!(implementation.launch(command, policy: policy)) if implementation.respond_to?(:launch)

      implementation.apply!(policy, command: command)
      # The pair form keeps a lone executable path with spaces or metacharacters away from the shell.
      exec([command.first, command.first], *command.drop(1))
    rescue Exception => error
      warn("saiph: #{error.message}")
      exit!(126)
    end
  end
end
