# frozen_string_literal: true
require "minitest/autorun"
require "socket"
require "tmpdir"
require_relative "../lib/myst"

class MystClientTest < Minitest::Test
  FIXTURE = JSON.parse(File.read(File.expand_path("../../../protocol/testdata/snapshot.json", __dir__)))

  def setup
    @dir = Dir.mktmpdir("myst-test-")
    @servers = []
    @old_env = ENV.to_h.slice("MYST_DSN", "MYST_ENVIRONMENT", "KAI_SECRETS_API_URL")
    %w[MYST_DSN MYST_ENVIRONMENT KAI_SECRETS_API_URL].each { |key| ENV.delete(key) }
  end

  def teardown
    @servers.each { |server, thread| server.close; thread.kill; thread.join }
    FileUtils.remove_entry(@dir)
    %w[MYST_DSN MYST_ENVIRONMENT KAI_SECRETS_API_URL].each { |key| @old_env.key?(key) ? ENV[key] = @old_env[key] : ENV.delete(key) }
  end

  def server(&response)
    socket = TCPServer.new("127.0.0.1", 0)
    thread = Thread.new do
      loop do
        client = socket.accept
        begin
          request = +""
          while (line = client.gets)
            request << line
            break if line == "\r\n"
          end
          status, body = response.call(request)
          client.write("HTTP/1.1 #{status} Test\r\nContent-Type: application/json\r\nContent-Length: #{body.bytesize}\r\nConnection: close\r\n\r\n#{body}")
        ensure
          client.close
        end
      end
    rescue IOError, Errno::EBADF
      nil
    end
    @servers << [socket, thread]
    "http://127.0.0.1:#{socket.addr[1]}"
  end

  def config(api, **extra)
    { dsn: FIXTURE.fetch("dsn"), api_url: api, backup_url: api, cache_dir: @dir }.merge(extra)
  end

  def test_fixture_and_tampering
    assert_equal FIXTURE["values"], Myst.decrypt(FIXTURE["snapshot"], FIXTURE["key"], "fixture-app", "local")
    %w[version revision nonce ciphertext application environment].each do |field|
      bad = FIXTURE["snapshot"].merge(field => (field == "revision" || field == "version" ? 8 : "corrupt"))
      assert_raises(Myst::Error) { Myst.decrypt(bad, FIXTURE["key"], "fixture-app", "local") }
    end
    assert_raises(Myst::Error) { Myst.decrypt(FIXTURE["snapshot"].merge("nonce" => 5), FIXTURE["key"], "fixture-app", "local") }
    assert_raises(Myst::Error) { Myst.decrypt(FIXTURE["snapshot"], Base64.strict_encode64("x" * 32), "fixture-app", "local") }
  end

  def test_api_backup_disk_and_memory
    api_down = backup_down = false
    requests = 0
    api = server do |request|
      requests += 1
      refute_includes request, FIXTURE["key"]
      assert_equal "GET /api/v1/applications/fixture-app/environments/local HTTP/1.1\r\n", request.lines.first
      api_down ? [503, "down"] : [200, JSON.generate(FIXTURE["snapshot"])]
    end
    backup = server do |request|
      assert_equal "GET /applications/fixture-app/local.json HTTP/1.1\r\n", request.lines.first
      refute_includes request, FIXTURE["key"]
      backup_down ? [503, "down"] : [200, JSON.generate(FIXTURE["snapshot"])]
    end
    options = config(api + "/", backup_url: backup + "/")
    client = Myst::Client.new(**options)
    loaded = client.load
    assert_equal :api, loaded.source
    assert_equal FIXTURE["values"], loaded.values
    loaded.values["DATABASE_URL"] = "mutated"
    assert_equal FIXTURE["values"], client.load.values
    assert_equal 1, requests
    assert_equal :memory, client.load.source
    cache = Dir[File.join(@dir, "*.json")].fetch(0)
    refute_includes File.read(cache), "postgres://"
    refute_includes File.read(cache), FIXTURE["key"]
    assert_equal 0o600, File.stat(cache).mode & 0o777
    api_down = true
    assert_equal :backup, client.load(refresh: true).source
    backup_down = true
    assert_equal :disk, Myst::Client.new(**options).load.source
    assert_equal :memory, client.load(refresh: true).source
    item = JSON.parse(File.read(cache))
    item["fetched_at"] = (Time.now - 172_800).utc.iso8601
    File.write(cache, JSON.generate(item))
    assert_raises(Myst::Error) { Myst::Client.new(**options).load }
    File.write(cache, "corrupt")
    assert_raises(Myst::Error) { Myst::Client.new(**options).load }
  end

  def test_malformed_remote_does_not_poison_cache
    body = JSON.generate(FIXTURE["snapshot"])
    api = server { [200, body] }
    client = Myst::Client.new(**config(api))
    client.load
    cache = Dir[File.join(@dir, "*.json")].fetch(0)
    original = File.read(cache)
    ["garbage", "null", "[]", JSON.generate(FIXTURE["snapshot"].merge("ciphertext" => nil)), "x" * (Myst::MAX_BYTES + 1)].each do |bad|
      body = bad
      assert_equal :memory, client.load(refresh: true).source
    end
    assert_equal original, File.read(cache)
    assert_raises(Myst::Error) { Myst::Client.new(**config(api, dsn: "fixture-app:local:#{Base64.strict_encode64('a' * 32)}")).load }
  end

  def test_read_only_runtime_and_injection
    api = server { [200, JSON.generate(FIXTURE["snapshot"])] }
    blocked = File.join(@dir, "not-a-directory")
    File.write(blocked, "x")
    client = Myst::Client.new(**config(api, cache_dir: blocked))
    assert_equal :api, client.load.source
    saved = FIXTURE["values"].keys.to_h { |k| [k, ENV[k]] }
    begin
      ENV["DATABASE_URL"] = "existing"
      client.inject!
      assert_equal "existing", ENV["DATABASE_URL"]
      client.inject!(overwrite: true)
      assert_equal FIXTURE["values"]["DATABASE_URL"], ENV["DATABASE_URL"]
    ensure
      saved.each { |k, v| v ? ENV[k] = v : ENV.delete(k) }
    end
  end

  def test_dsn_and_invalid_configuration
    assert_equal ["fixture-app", "local", FIXTURE["key"]], Myst.parse_dsn(FIXTURE["dsn"])
    key = Base64.strict_encode64("\xFB".b * 32)
    assert_equal ["app", "preview-123", key], Myst.parse_dsn("app:preview-123:#{key}")
    [nil, "", "app", "app:local", ":local:#{key}", "app::#{key}", "app:local:", "app:local:#{key}:", "app:local:#{key}:extra", "app:local:#{key}\n", " app:local:#{key}", "../app:local:#{key}", "app:../local:#{key}", "app:local:#{key.delete_suffix('=')}", "app:local:#{Base64.strict_encode64('x' * 16)}", "app:local:bad", "https://old.example/api#key=#{key}", "#{'a' * 65}:local:#{key}"].each do |bad|
      error = assert_raises(Myst::Error) { Myst::Client.new(dsn: bad, disable_disk: true) }
      refute_includes error.message, key
    end
    assert_raises(Myst::Error) { Myst::Client.new(**config("http://example.com")) }
    assert_raises(Myst::Error) { Myst::Client.new(**config("http://localhost", backup_url: "https://user:pass@example.com")) }
    assert_raises(Myst::Error) { Myst::Client.new(**config("http://localhost", backup_url: "https://example.com/?key=secret")) }
    # Identity/environment cannot be configured separately anymore.
    assert_raises(ArgumentError) { Myst::Client.new(dsn: FIXTURE["dsn"], environment: "production") }
  end

  def test_api_url_from_environment
    ENV["KAI_SECRETS_API_URL"] = "https://secrets.example.test/"
    client = Myst::Client.new(dsn: FIXTURE["dsn"], disable_disk: true)
    assert_equal "https://secrets.example.test/api/v1/applications/fixture-app/environments/local", client.instance_variable_get(:@endpoint)
    pinned = Myst::Client.new(dsn: FIXTURE["dsn"], api_url: "https://pinned.example.test", disable_disk: true)
    assert_equal "https://pinned.example.test/api/v1/applications/fixture-app/environments/local", pinned.instance_variable_get(:@endpoint)
    ENV["KAI_SECRETS_API_URL"] = "http://secrets.example.test"
    assert_raises(Myst::Error) { Myst::Client.new(dsn: FIXTURE["dsn"], disable_disk: true) }
  end

  def test_retired_endpoint_is_named
    ["https://myst.kiasaki.com", "https://MYST.kiasaki.com:8443/base"].each do |url|
      error = assert_raises(Myst::RetiredEndpointError) { Myst::Client.new(dsn: FIXTURE["dsn"], api_url: url, disable_disk: true) }
      assert_includes error.message, "https://secrets.kai.cafe"
      assert_includes error.message, "KAI_SECRETS_API_URL"
      refute_includes error.message, FIXTURE["key"]
    end
    ENV["KAI_SECRETS_API_URL"] = "https://myst.kiasaki.com"
    assert_raises(Myst::RetiredEndpointError) { Myst::Client.new(dsn: FIXTURE["dsn"], disable_disk: true) }
  end

  def test_defaults_from_env_and_failover
    assert_raises(Myst::Error) { Myst::Client.from_env }
    ENV["MYST_DSN"] = FIXTURE["dsn"]
    ENV["MYST_ENVIRONMENT"] = "production" # Must not override the DSN.
    client = Myst::Client.from_env
    client.instance_variable_set(:@path, nil)
    calls = []
    item = { "snapshot" => FIXTURE["snapshot"], "fetched_at" => Time.now.utc.iso8601(6) }
    client.stub(:fetch, ->(endpoint) { calls << endpoint; calls.size == 1 ? nil : item }) do
      loaded = client.load
      assert_equal :backup, loaded.source
      assert_equal FIXTURE["values"], loaded.values
    end
    assert_equal ["https://secrets.kai.cafe/api/v1/applications/fixture-app/environments/local", "https://mystsecrets.s3.us-east-1.amazonaws.com/applications/fixture-app/local.json"], calls
    production = Myst::Client.new(dsn: "fixture-app:production:#{FIXTURE['key']}", disable_disk: true)
    assert_equal "https://secrets.kai.cafe/api/v1/applications/fixture-app/environments/production", production.instance_variable_get(:@endpoint)
    assert_equal "https://mystsecrets.s3.us-east-1.amazonaws.com/applications/fixture-app/production.json", production.instance_variable_get(:@backup)
  end
end
