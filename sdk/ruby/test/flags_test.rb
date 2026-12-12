# frozen_string_literal: true
require "minitest/autorun"
require "socket"
require_relative "../lib/myst"

# The fake flag server speaks the three endpoints by hand — snapshot, WebSocket
# stream and metrics intake — so the client meets a real socket and a real
# RFC 6455 handshake instead of a stub of one.
class FlagServer
  GUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"
  OP_TEXT = 0x1
  OP_CLOSE = 0x8
  OP_PING = 0x9

  attr_reader :metrics, :violations, :pongs
  attr_accessor :metrics_status, :drop_first_stream, :token

  def initialize(set, token:)
    @token = token
    @lock = Mutex.new
    @set = set
    @snapshots = 0
    @handshakes = 0
    @metrics = []
    @violations = []
    @pongs = []
    @streams = []
    @metrics_status = nil
    @drop_first_stream = false
    @dropped = 0
    @server = TCPServer.new("127.0.0.1", 0)
    @threads = []
    @thread = Thread.new { accept_loop }
  end

  def url = "http://127.0.0.1:#{@server.addr[1]}"

  def stop
    @server.close
    @thread.kill
    @thread.join
    @lock.synchronize { @streams.dup }.each { |stream| stream[:conn].close rescue nil }
    @threads.each { |thread| thread.kill; thread.join }
  end

  # A flag edit: the server's snapshot becomes this one and every open stream is
  # sent it, which is what a real edit does.
  def push(set)
    @lock.synchronize do
      @set = set
      @streams.dup
    end.each { |stream| write_frame(stream, OP_TEXT, message(set)) }
  end

  def ping(payload)
    @lock.synchronize { @streams.dup }.each { |stream| write_frame(stream, OP_PING, payload) }
  end

  # Close every open stream without a close frame: what a restarted server looks
  # like to a client.
  def drop_streams
    streams = @lock.synchronize { @streams.dup; @streams = [] }
    streams.each { |stream| stream[:conn].close rescue nil }
  end

  def counts
    @lock.synchronize { [@snapshots, @handshakes] }
  end

  # Replace the snapshot without pushing it: what an environment deleted and
  # recreated underneath a client looks like — the version goes backwards.
  def replace_snapshot(set)
    @lock.synchronize { @set = set }
  end

  private

  def accept_loop
    loop do
      conn = @server.accept
      @threads << Thread.new { serve(conn) }
    end
  rescue IOError, Errno::EBADF
    nil
  end

  def serve(conn)
    head = read_head(conn)
    return conn.close unless head
    lines = head.split("\r\n")
    method, path, = lines.shift.to_s.split(" ")
    headers = lines.to_h { |line| key, value = line.split(":", 2); [key.to_s.downcase, value.to_s.strip] }
    unless headers["authorization"] == "Bearer #{@token}"
      @lock.synchronize { @violations << "Authorization: #{headers['authorization'].inspect} for #{path}" }
      return respond(conn, 401, "unauthorized")
    end
    case path
    when %r{/flags/stream\z} then stream(conn, headers)
    when %r{/flags\z} then snapshot(conn, path)
    when %r{/flag-metrics\z} then metric(conn, headers)
    else respond(conn, 404, "not found")
    end
  rescue IOError, SystemCallError
    nil
  ensure
    conn.close rescue nil
  end

  def snapshot(conn, path)
    unless path == "/api/v1/applications/42/environments/production/flags"
      @lock.synchronize { @violations << "snapshot path #{path}" }
    end
    set = @lock.synchronize { @snapshots += 1; @set }
    respond(conn, 200, JSON.generate(set))
  end

  def metric(conn, headers)
    length = headers["content-length"].to_i
    body = length.positive? ? conn.read(length) : ""
    batch = JSON.parse(body.to_s)
    @lock.synchronize { @metrics << batch }
    status = @lock.synchronize { @metrics_status } || 204
    respond(conn, status, "")
  end

  def stream(conn, headers)
    key = headers["sec-websocket-key"].to_s
    unless headers["upgrade"].to_s.casecmp?("websocket") && headers["sec-websocket-version"] == "13" && !key.empty?
      return respond(conn, 400, "not a websocket handshake")
    end
    accept = Base64.strict_encode64(Digest::SHA1.digest(key + GUID))
    conn.write("HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n" \
               "Sec-WebSocket-Accept: #{accept}\r\n\r\n")
    first = @lock.synchronize do
      @handshakes += 1
      set = @set
      drop = @drop_first_stream && @dropped.zero?
      @dropped += 1 if drop
      @set = { "version" => set["version"] + 1, "flags" => [{ "key" => "checkout-v2", "enabled" => true, "percentage" => 10_000 }] } if drop
      { set: set, drop: drop }
    end
    stream = { conn: conn, lock: Mutex.new }
    @lock.synchronize { @streams << stream }
    write_frame(stream, OP_TEXT, message(first[:set]))
    if first[:drop]
      # The client saw this snapshot and the socket ends without a close frame.
      @lock.synchronize { @streams.delete(stream) }
      return conn.close
    end
    while (frame = read_frame(conn))
      case frame[:opcode]
      when OP_CLOSE
        write_frame(stream, OP_CLOSE, frame[:payload][0, 2].to_s)
        return
      when 0xa
        @lock.synchronize { @pongs << frame[:payload] }
      end
    end
  ensure
    @lock.synchronize { @streams.delete_if { |item| item[:conn] == conn } }
  end

  def respond(conn, status, body)
    text = body.to_s
    conn.write("HTTP/1.1 #{status} Test\r\nContent-Type: application/json\r\nContent-Length: #{text.bytesize}\r\nConnection: close\r\n\r\n#{text}")
  end

  def message(set)
    JSON.generate({ "type" => "flags", "version" => set["version"], "flags" => set["flags"] })
  end

  def write_frame(stream, opcode, payload)
    bytes = payload.to_s.b
    frame = [+"\x80".b, nil, bytes]
    frame[0] = (0x80 | opcode).chr.b
    head = bytes.bytesize < 126 ? (bytes.bytesize.chr.b) : ([126].pack("C") + [bytes.bytesize].pack("n"))
    stream[:lock].synchronize do
      stream[:conn].write(frame[0] + head + bytes)
    end
  rescue IOError, SystemCallError
    nil
  end

  def read_head(conn)
    head = +""
    while (line = conn.gets("\r\n"))
      head << line
      return nil if head.bytesize > 16_384
      break if line == "\r\n"
    end
    head
  end

  # Client frames must be masked (RFC 6455 §5.3), so an unmasked one is a
  # violation rather than something to tolerate.
  def read_frame(conn)
    head = conn.read(2)
    return nil unless head && head.bytesize == 2
    opcode = head.getbyte(0) & 0x0f
    masked = head.getbyte(1) & 0x80 != 0
    @lock.synchronize { @violations << "unmasked client frame" } unless masked
    length = head.getbyte(1) & 0x7f
    length = (extended = conn.read(2)) && extended.unpack1("n") if length == 126
    length = (extended = conn.read(8)) && extended.unpack1("Q>") if length == 127
    return nil unless length
    mask = conn.read(4)
    return nil unless mask
    payload = length.zero? ? +"" : conn.read(length).to_s
    payload = payload.bytes.each_with_index.map { |byte, i| byte ^ mask.getbyte(i % 4) }.pack("C*")
    { opcode: opcode, payload: payload }
  end
end

class MystFlagsTest < Minitest::Test
  VECTORS = JSON.parse(File.read(File.expand_path("../../../protocol/testdata/flag-vectors.json", __dir__)))

  KEY = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="
  DSN = "42:production:#{KEY}"

  def setup
    @servers = []
    @old_env = ENV["KAI_SECRETS_API_URL"]
    ENV.delete("KAI_SECRETS_API_URL")
  end

  def teardown
    @servers.each(&:stop)
    @old_env ? ENV["KAI_SECRETS_API_URL"] = @old_env : ENV.delete("KAI_SECRETS_API_URL")
  end

  def server(set, **options)
    server = FlagServer.new(set, token: Myst::Flags.token("42", "production", KEY))
    options.each { |name, value| server.public_send("#{name}=", value) }
    @servers << server
    server
  end

  def client(server, **options)
    @flags = Myst::Flags.new(dsn: DSN, api_url: server.url, timeout: 1, reconnect_min: 0.05, reconnect_max: 0.2, **options)
  end

  def teardown_client
    @flags&.close
  end

  # Poll with a deadline: never a fixed sleep for a state that arrives when it
  # arrives.
  def wait_for(message, seconds = 3)
    deadline = Time.now + seconds
    until yield
      flunk(message) if Time.now > deadline
      sleep 0.01
    end
  end

  def snapshot(version, flags)
    { "version" => version, "flags" => flags }
  end

  def checkout(percentage, **overrides)
    { "key" => "checkout-v2", "enabled" => true, "default" => false, "percentage" => percentage, "allow" => [] }.merge(overrides.transform_keys(&:to_s))
  end

  def test_bucket_vectors_match_the_shared_file
    assert_equal 10_000, VECTORS.fetch("bucket_max")
    refute_empty VECTORS.fetch("buckets")
    VECTORS.fetch("buckets").each do |vector|
      key, subject = vector.fetch("flag_key"), vector.fetch("subject")
      digest = Digest::SHA256.digest("#{key}\0#{subject}".b)
      assert_equal vector.fetch("value"), digest[0, 8].unpack1("Q>"), "value for #{key}/#{subject.inspect}"
      assert_equal vector.fetch("bucket"), Myst::Flags.bucket(key, subject), "bucket for #{key}/#{subject.inspect}"
    end
  end

  def test_evaluation_vectors_match_the_shared_file
    VECTORS.fetch("evaluations").each do |vector|
      flag = { "key" => vector.fetch("flag_key"), "enabled" => vector.fetch("enabled"),
               "default" => vector.fetch("default"), "percentage" => vector.fetch("percentage"),
               "allow" => vector.fetch("allow") }
      assert_equal vector.fetch("want"), Myst::Flags.evaluate(flag, vector.fetch("subject")),
                   "#{vector.fetch('name')}: #{vector['flag_key']}/#{vector['subject'].inspect} at #{vector['percentage']}"
    end
  end

  def test_token_vector_matches_the_shared_file
    VECTORS.fetch("tokens").each do |vector|
      token = Myst::Flags.token(vector.fetch("application"), vector.fetch("environment"), vector.fetch("key"))
      assert_equal vector.fetch("token"), token
      refute_equal token, Myst::Flags.token(vector.fetch("application"), "#{vector['environment']}-other", vector.fetch("key"))
      refute_equal token, Myst::Flags.token("#{vector['application']}-other", vector.fetch("environment"), vector.fetch("key"))
    end
  end

  def test_unreachable_server_answers_the_fallback
    socket = TCPServer.new("127.0.0.1", 0)
    port = socket.addr[1]
    socket.close
    started = Time.now
    flags = Myst::Flags.new(dsn: DSN, api_url: "http://127.0.0.1:#{port}", timeout: 0.5, disable_metrics: true)
    elapsed = Time.now - started
    assert_operator elapsed, :<, 2, "construction against a refused port took #{elapsed}s"
    assert_equal 0, flags.version
    %w[checkout-v2 never-declared].each { |key| refute flags.enabled?(key, "user-123") }
    flags.close
  ensure
    flags&.close
  end

  def test_invalid_configuration_is_refused
    assert_raises(Myst::Error) { Myst::Flags.new(dsn: "42/production:#{KEY}", disable_metrics: true) }
    assert_raises(Myst::Error) { Myst::Flags.new(dsn: DSN, api_url: "http://example.com", disable_metrics: true) }
    assert_raises(Myst::Error) { Myst::Flags.new(dsn: DSN, api_url: "https://example.com?x=1", disable_metrics: true) }
    assert_raises(Myst::Error) { Myst::Flags.new(dsn: DSN, timeout: 0, disable_metrics: true) }
    assert_raises(Myst::Error) { Myst::Flags.new(dsn: DSN, reconnect_min: 2, reconnect_max: 1, disable_metrics: true) }
    error = assert_raises(Myst::RetiredEndpointError) { Myst::Flags.new(dsn: DSN, api_url: "https://MYST.kiasaki.com", disable_metrics: true) }
    assert_includes error.message, "https://secrets.kai.cafe"
    refute_includes error.message, KEY
    ENV["KAI_SECRETS_API_URL"] = "https://myst.kiasaki.com"
    assert_raises(Myst::RetiredEndpointError) { Myst::Flags.new(dsn: DSN, disable_metrics: true) }
  end

  # The stream to a real host carries the same finding as any other client: a
  # certificate this process does not trust is refused, not accepted silently.
  # A local self-signed server is the cheapest way to prove verification is on.
  def test_tls_verifies_the_server_certificate
    key = OpenSSL::PKey::RSA.new(2048)
    cert = OpenSSL::X509::Certificate.new
    cert.version = 2
    cert.serial = 1
    cert.subject = OpenSSL::X509::Name.parse("/CN=localhost")
    cert.issuer = cert.subject
    cert.public_key = key.public_key
    cert.not_before = Time.now - 60
    cert.not_after = Time.now + 3600
    cert.sign(key, OpenSSL::Digest.new("SHA256"))
    context = OpenSSL::SSL::SSLContext.new
    context.cert = cert
    context.key = key

    tcp = TCPServer.new("127.0.0.1", 0)
    listener = Thread.new do
      raw = tcp.accept
      ssl = OpenSSL::SSL::SSLSocket.new(raw, context)
      ssl.accept
    rescue StandardError
      nil
    ensure
      ssl.close rescue nil
    end

    io = Socket.tcp("127.0.0.1", tcp.addr[1], connect_timeout: 2)
    assert_raises(OpenSSL::SSL::SSLError) { Myst::Flags::Stream.start_tls(io, "localhost", 2) }
  ensure
    tcp&.close
    listener&.kill
    listener&.join
  end

  def test_snapshot_stream_push_and_ignored_older_version
    live = server(snapshot(7, [checkout(0)]))
    flags = client(live, disable_metrics: true)
    wait_for("the client never opened the stream") { live.counts[1] >= 1 }
    assert_equal 7, flags.version
    refute flags.enabled?("checkout-v2", "user-456")
    assert_equal [], live.violations

    live.push(snapshot(8, [checkout(10_000), { "key" => "staff", "enabled" => true, "percentage" => 0, "allow" => ["user-123"] }]))
    wait_for("the pushed snapshot did not reach enabled?") { flags.enabled?("checkout-v2", "user-456") }
    assert_equal 8, flags.version
    # Allowlist beats the percentage, and only for the listed subject.
    assert flags.enabled?("staff", "user-123")
    refute flags.enabled?("staff", "user-456")

    # A duplicate or older version is not a state change: the stream is full
    # snapshots, but only a newer one applies. Frames are ordered on one socket,
    # so a pong for a ping sent after them proves the client read both without
    # applying either — no sleep guessing at delivery.
    live.push(snapshot(8, [checkout(0)]))
    live.push(snapshot(6, [checkout(0)]))
    live.ping("keepalive")
    wait_for("the client did not answer a ping") { live.pongs.any? }
    assert_equal "keepalive", live.pongs.first
    assert_equal 8, flags.version
    assert flags.enabled?("checkout-v2", "user-456")
    assert_equal [], live.violations
  ensure
    teardown_client
  end

  def test_empty_subject_evaluates_against_the_snapshot
    live = server(snapshot(3, [{ "key" => "everyone", "enabled" => true, "percentage" => 10_000 },
                               { "key" => "empty-subject", "enabled" => true, "percentage" => 8479 }]))
    flags = client(live, disable_metrics: true)
    wait_for("the client never fetched a snapshot") { flags.version == 3 }
    assert flags.enabled?("everyone")
    assert flags.enabled?("everyone", "")
    assert flags.enabled?("empty-subject")
  ensure
    teardown_client
  end

  def test_metrics_batch_counts_missing_and_survives_close
    live = server(snapshot(7, [checkout(5550)]))
    flags = client(live)
    wait_for("the client never fetched a snapshot") { flags.version == 7 }
    3.times { assert flags.enabled?("checkout-v2", "user-123") }
    2.times { refute flags.enabled?("checkout-v2", "user-456") }
    refute flags.enabled?("never-declared", "user-123")
    flags.close
    wait_for("the flush on close never posted") { live.metrics.size == 1 }
    batch = live.metrics.first
    assert_equal Time.now.utc.strftime("%Y-%m-%d"), batch.fetch("day")
    want = [
      { "key" => "checkout-v2", "true" => 3, "false" => 2, "missing" => 0 },
      { "key" => "never-declared", "true" => 0, "false" => 0, "missing" => 1 }
    ]
    assert_equal want, batch.fetch("counts")
    # Close stops the stream, not the answers.
    assert flags.enabled?("checkout-v2", "user-123")
    assert_equal [], live.violations
  ensure
    teardown_client
  end

  def test_a_fallback_flag_answers_true_for_a_key_the_snapshot_lacks
    live = server(snapshot(2, []))
    flags = client(live, fallback: true, disable_metrics: true)
    wait_for("the client never fetched a snapshot") { flags.version == 2 }
    assert flags.enabled?("never-declared", "user-123")
  ensure
    teardown_client
  end

  def test_a_dropped_stream_refetches_and_reconnects
    live = server(snapshot(7, [checkout(0)]), drop_first_stream: true)
    flags = client(live, disable_metrics: true)
    wait_for("no reconnect after the drop", 5) { live.counts[0] >= 2 && live.counts[1] >= 2 }
    # The refetched snapshot is the server's newer one, and it serves.
    wait_for("the refetched snapshot did not serve") { flags.enabled?("checkout-v2", "user-456") }
    assert_equal 8, flags.version
    snapshots, handshakes = live.counts
    assert_operator snapshots, :>=, 2, "the reconnect did not refetch over HTTP (#{snapshots} fetches, #{handshakes} handshakes)"
    assert_equal [], live.violations
  ensure
    teardown_client
  end

  def test_a_reconnected_snapshot_is_authoritative_even_when_older
    live = server(snapshot(8, [checkout(10_000)]))
    flags = client(live, disable_metrics: true)
    wait_for("the client never fetched a snapshot") { flags.version == 8 }
    # The environment was deleted and recreated: the version goes backwards,
    # and the snapshot after a reconnect still wins.
    live.replace_snapshot(snapshot(3, [checkout(0)]))
    live.drop_streams
    wait_for("the reconnected snapshot did not win with its lower version", 5) { flags.version == 3 }
    refute flags.enabled?("checkout-v2", "user-456")
  ensure
    teardown_client
  end

  def test_a_refused_metrics_flush_is_silent
    live = server(snapshot(1, [checkout(10_000)]), metrics_status: 500)
    flags = client(live)
    wait_for("the client never fetched a snapshot") { flags.version == 1 }
    assert flags.enabled?("checkout-v2", "user-123")
    flags.close # a refused flush must not surface out of close
    wait_for("the refused batch was never sent") { live.metrics.size == 1 }
    assert flags.enabled?("checkout-v2", "user-123"), "a refused flush stopped evaluation"
  ensure
    teardown_client
  end

  def test_close_stops_the_threads_and_the_reconnect_loop
    live = server(snapshot(7, [checkout(5550)]))
    flags = client(live)
    wait_for("the client never opened the stream") { live.counts[1] >= 1 }
    before = live.counts
    flags.close
    # Close stops both threads, not just the socket under them.
    %i[@stream_thread @flush_thread].each do |name|
      thread = flags.instance_variable_get(name)
      assert thread, "#{name} was never started"
      refute thread.alive?, "#{name} outlived close"
    end
    sleep 0.3 # several reconnect floors: a live loop would have retried by now
    assert_equal before, live.counts, "the client kept reconnecting after close"
    assert_equal [], live.violations
  ensure
    teardown_client
  end
end
