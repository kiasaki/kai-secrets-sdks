# frozen_string_literal: true

# Standard library only: the WebSocket client below is RFC 6455 by hand rather
# than a gem, so `require "myst"` adds no runtime dependency beyond base64.
require "base64"
require "digest"
require "io/wait"
require "json"
require "net/http"
require "openssl"
require "socket"
require "timeout"
require "uri"

module Myst
  # Feature flags for one application environment. The snapshot is plaintext and
  # held in memory, so an evaluation is a hash lookup and one SHA-256: it never
  # touches the network and never waits on the stream. A new snapshot arrives
  # over a WebSocket, and an unreachable server is never a startup error — the
  # application starts with the fallback answer and the stream retries behind it.
  #
  # The rules are protocol/flags.go's, and both SDKs read
  # protocol/testdata/flag-vectors.json, so the two cannot drift apart quietly.
  class Flags
    # The rollout denominator: percentage is in basis points, so 55.5% is 5550
    # and no float decides anything.
    BUCKET_MAX = 10_000
    TOKEN_PREFIX = "fl1_"
    TOKEN_MESSAGE = "myst:flags:v1:"
    SNAPSHOT_BYTES = 1 << 20
    FRAME_BYTES = 1 << 20
    HEAD_BYTES = 16 * 1024

    # The metrics intake refuses more than 500 entries whole, so a full buffer
    # is trimmed rather than lost, and the buffer itself is capped so a bug that
    # asks for a fresh key per call cannot grow the process.
    METRICS_CAP = 512
    METRICS_BATCH_MAX = 500

    CONNECT_TIMEOUT = 5   # WebSocket dial, whatever the snapshot timeout is.
    IDLE_TIMEOUT = 60     # No frame for this long is a dead stream.
    HEALTHY_STREAM = 10   # A stream that lasted this long resets the backoff.
    FLUSH_TIMEOUT = 5

    WS_GUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"
    OP_TEXT = 0x1
    OP_CLOSE = 0x8
    OP_PING = 0x9
    OP_PONG = 0xa

    # h = sha256(flag_key + "\x00" + subject); bucket = big-endian uint64 of
    # h[0,8] % 10000. The key is inside the hash so one flag's rollout never
    # reshuffles another flag's subjects.
    def self.bucket(flag_key, subject)
      Digest::SHA256.digest("#{flag_key}\0#{subject}".b)[0, 8].unpack1("Q>") % BUCKET_MAX
    end

    # The evaluation, in the one order every SDK must use: an allowlisted
    # subject serves true even when the flag is off, a flag that is not enabled
    # serves its off variation, and the percentage decides the rest with a
    # strict `<`.
    def self.evaluate(flag, subject)
      allow = flag["allow"]
      return true if allow.is_a?(Array) && allow.include?(subject)
      return !!flag["default"] unless flag["enabled"]
      bucket(flag["key"].to_s, subject.to_s) < flag["percentage"].to_i
    end

    # The bearer token the three flag endpoints accept: a PRF of the
    # environment's DSN key, so the key itself never travels and the token opens
    # nothing else. `key` is the DSN's key field as written.
    def self.token(application, environment, key)
      mac = OpenSSL::HMAC.digest("SHA256", key, "#{TOKEN_MESSAGE}#{application}:#{environment}")
      TOKEN_PREFIX + Base64.urlsafe_encode64(mac, padding: false)
    end

    # An explicit base URL wins; otherwise the environment, then the hosted
    # default. Same rules as Myst::Client, without the disk cache.
    def self.resolve_api_url(api_url)
      api_url = ENV[API_URL_ENV] if api_url.nil? || api_url.empty?
      api_url.nil? || api_url.empty? ? DEFAULT_API_URL : api_url
    end

    def self.parse_url(raw)
      uri = URI.parse(raw)
      loopback = %w[localhost 127.0.0.1 ::1].include?(uri.hostname)
      raise Error, "URLs must use HTTPS (HTTP only on loopback), without credentials or query" unless uri.host && (uri.scheme == "https" || uri.scheme == "http" && loopback) && !uri.userinfo && !uri.query && !uri.fragment
      uri
    rescue URI::InvalidURIError, ArgumentError
      raise Error, "invalid Myst configuration"
    end

    def initialize(dsn:, api_url: nil, fallback: false, timeout: 2, reconnect_min: 0.5,
                   reconnect_max: 30, flush_interval: 30, disable_metrics: false)
      application, environment, key = Myst.parse_dsn(dsn)
      @application, @environment = application, environment
      unless [timeout, reconnect_min, reconnect_max, flush_interval].all? { |value| value.is_a?(Numeric) && value.positive? } && reconnect_min <= reconnect_max
        raise Error, "require positive durations and reconnect_min <= reconnect_max"
      end
      @uri = Flags.parse_url(Flags.resolve_api_url(api_url))
      if @uri.hostname.to_s.casecmp?(RETIRED_HOST)
        raise RetiredEndpointError, "https://#{RETIRED_HOST} is retired; use #{DEFAULT_API_URL} or set #{API_URL_ENV}"
      end
      @base = "#{@uri.scheme}://#{host_header}#{@uri.path.sub(%r{/+\z}, '')}"
      @path = "/api/v1/applications/#{@application}/environments/#{@environment}"
      @endpoint = "#{@base}#{@path}"
      @token = Flags.token(application, environment, key)
      @fallback, @timeout, @flush_interval = fallback, timeout, flush_interval
      @reconnect_min, @reconnect_max = reconnect_min, reconnect_max
      @disable_metrics = disable_metrics
      @state_lock = Mutex.new
      @set = nil
      @flags = {}
      @metrics_lock = Mutex.new
      @counters = {}
      @stop_lock = Mutex.new
      @stop_cv = ConditionVariable.new
      @stopped = false
      @socket_lock = Mutex.new
      @socket = nil
      @last_frame_at = monotonic
      @closed = false
      @close_lock = Mutex.new
      set = fetch_snapshot
      apply(set, authoritative: true) if set
      @flush_thread = Thread.new { flush_loop } unless disable_metrics
      @stream_thread = Thread.new { stream_loop }
    end

    # Answers for one subject. It does no I/O and takes no lock on the network:
    # one snapshot read, one hash lookup, one SHA-256 for a rollout.
    def enabled?(key, subject = "")
      key = key.to_s
      set, flags = @state_lock.synchronize { [@set, @flags] }
      if set.nil? || !flags.key?(key)
        count(key, :missing)
        return @fallback
      end
      on = Flags.evaluate(flags[key], subject.to_s)
      count(key, on ? :true : :false)
      on
    end

    # The snapshot generation currently serving, 0 before the first one arrives.
    def version
      @state_lock.synchronize { @set ? @set["version"] : 0 }
    end

    # Stops the stream and flushes the counters once. Safe to call twice, and
    # enabled? keeps answering from the last snapshot afterwards.
    def close
      @close_lock.synchronize do
        return if @closed
        @closed = true
      end
      @stop_lock.synchronize do
        @stopped = true
        @stop_cv.broadcast
      end
      drop_socket
      [@stream_thread, @flush_thread].compact.each do |thread|
        next if thread.join(5)
        thread.kill # A thread the socket close did not wake must not outlive close.
        thread.join(1)
      end
      flush_metrics
      nil
    end

    private

    # installs a snapshot. authoritative marks the first message of a connection
    # (or the snapshot refetched before one), which wins even with a lower
    # version, because an environment can be deleted and recreated underneath
    # it; every other message must be newer.
    def apply(set, authoritative:)
      flags = {}
      set["flags"].each { |flag| flags[flag["key"]] = flag }
      @state_lock.synchronize do
        return if @set && !authoritative && set["version"] <= @set["version"]
        @set = set
        @flags = flags
      end
    end

    def stream_loop
      backoff = @reconnect_min
      until stopped?
        set = fetch_snapshot
        apply(set, authoritative: true) if set
        break if stopped?
        connected = monotonic
        if (socket = open_stream)
          watch(socket)
          break if stopped?
          # A stream that lasted is a healthy server with a hiccup: start over
          # from the floor rather than from whatever the last outage climbed to.
          backoff = @reconnect_min if monotonic - connected >= HEALTHY_STREAM
        end
        break if pause(jitter(backoff))
        backoff = [backoff * 2, @reconnect_max].min
      end
    rescue StandardError
      nil
    end

    # watch waits for one connection's reader, dropping the socket when the
    # stream goes quiet or the client closes, because a blocked read only comes
    # back when the socket under it does.
    def watch(socket)
      @socket_lock.synchronize { @socket = socket }
      # A connection is young whatever the last one did: the idle check below
      # must not close a socket that has not had its first frame yet.
      @last_frame_at = monotonic
      reader = Thread.new { read_stream(socket) }
      while reader.alive?
        if stopped? || monotonic - @last_frame_at > IDLE_TIMEOUT
          socket.close
          break
        end
        reader.join(0.25)
      end
      reader.join(1) || reader.kill
    end

    def read_stream(socket)
      first = true
      loop do
        frame = socket.read_frame
        break unless frame
        case frame[:opcode]
        when OP_TEXT
          break unless frame[:final]
          message = parse_message(frame[:payload])
          break unless message
          unless message == :ignore
            apply(message, authoritative: first)
            first = false
          end
        when OP_PING
          break unless socket.write_frame(OP_PONG, frame[:payload])
        when OP_PONG
          nil
        when OP_CLOSE
          socket.write_frame(OP_CLOSE, frame[:payload].byteslice(0, 2) || "")
          break
        else
          break
        end
        @last_frame_at = monotonic
      end
    rescue StandardError
      nil
    ensure
      forget(socket)
      socket.close
    end

    # A text frame carries a whole snapshot, never a delta; a kind this client
    # does not know is ignored rather than guessed at.
    def parse_message(payload)
      data = JSON.parse(payload)
      return nil unless data.is_a?(Hash)
      return :ignore unless data["type"] == "flags"
      normalize(data["version"], data["flags"])
    rescue JSON::ParserError, EncodingError
      nil
    end

    def fetch_snapshot
      uri = URI.parse("#{@endpoint}/flags")
      body = +""
      Timeout.timeout(@timeout) do
        Net::HTTP.start(uri.hostname, uri.port, use_ssl: uri.scheme == "https", open_timeout: @timeout,
                        read_timeout: @timeout, write_timeout: @timeout) do |http|
          request = Net::HTTP::Get.new(uri.request_uri, "Accept" => "application/json", "Authorization" => "Bearer #{@token}")
          http.request(request) do |response|
            return nil unless response.code == "200"
            response.read_body do |part|
              body << part
              return nil if body.bytesize > SNAPSHOT_BYTES
            end
          end
        end
      end
      data = JSON.parse(body)
      return nil unless data.is_a?(Hash)
      normalize(data["version"], data["flags"])
    rescue StandardError
      nil # An unreachable flag service is the fallback answer, not a failure.
    end

    # One snapshot or none: an entry without a string key is not a flag, and a
    # half-understood snapshot must not become half the state.
    def normalize(version, flags)
      return nil unless version.is_a?(Integer) && flags.is_a?(Array)
      return nil unless flags.all? { |flag| flag.is_a?(Hash) && flag["key"].is_a?(String) }
      {
        "version" => version,
        "flags" => flags.map do |flag|
          { "key" => flag["key"], "enabled" => !!flag["enabled"], "default" => !!flag["default"],
            "percentage" => flag["percentage"].is_a?(Integer) ? flag["percentage"] : 0,
            "allow" => flag["allow"].is_a?(Array) ? flag["allow"].select { |s| s.is_a?(String) } : [] }
        end
      }
    end

    def open_stream
      raw = ::Socket.tcp(@uri.hostname, @uri.port, connect_timeout: [@timeout, CONNECT_TIMEOUT].min)
      Stream.open(raw, tls: @uri.scheme == "https", host: @uri.hostname, timeout: [@timeout, CONNECT_TIMEOUT].min,
                       path: "#{@path}/flags/stream", host_header: host_header, token: @token)
    rescue StandardError
      raw&.close
      nil
    end

    def host_header
      @uri.port == @uri.default_port ? @uri.host : "#{@uri.host}:#{@uri.port}"
    end

    def drop_socket
      socket = @socket_lock.synchronize { @socket }
      socket&.close
    end

    def forget(socket)
      @socket_lock.synchronize { @socket = nil if @socket.equal?(socket) }
    end

    def stopped?
      @stop_lock.synchronize { @stopped }
    end

    # pause waits for the given seconds or until the client closes, and answers
    # true when it was the close that woke it.
    def pause(seconds)
      deadline = monotonic + seconds
      @stop_lock.synchronize do
        until @stopped
          remaining = deadline - monotonic
          break if remaining <= 0
          @stop_cv.wait(@stop_lock, remaining)
        end
        @stopped
      end
    end

    # Jitter spreads reconnects so a restarted server does not meet every client
    # at the same instant. The floor of half the cap is deliberate: pure full
    # jitter returns near-zero often enough to spin the loop against a server
    # that refuses instantly.
    def jitter(seconds)
      return seconds if seconds <= 0.001
      half = seconds / 2.0
      half + rand * (seconds - half)
    end

    def monotonic
      Process.clock_gettime(Process::CLOCK_MONOTONIC)
    end

    def count(key, outcome)
      index = [key, outcome]
      @metrics_lock.synchronize do
        if @counters.key?(index)
          @counters[index] += 1
        elsif @counters.size < METRICS_CAP
          @counters[index] = 1
        end
      end
    end

    # take drains the counters: rows keyed by flag, sorted by key, trimmed to
    # the intake's batch limit.
    def take_metrics
      drained = @metrics_lock.synchronize do
        current = @counters
        @counters = {}
        current
      end
      rows = {}
      drained.each do |(key, outcome), n|
        row = (rows[key] ||= { "key" => key, "true" => 0, "false" => 0, "missing" => 0 })
        row[outcome == :true ? "true" : outcome == :false ? "false" : "missing"] += n
      end
      rows.values.sort_by { |row| row["key"] }.first(METRICS_BATCH_MAX)
    end

    def flush_loop
      until pause(@flush_interval)
        flush_metrics
      end
    rescue StandardError
      nil
    end

    # Every failure is dropped: a metric path that can fail an application is
    # worse than a missing row.
    def flush_metrics
      return if @disable_metrics
      rows = take_metrics
      return if rows.empty?
      uri = URI.parse("#{@endpoint}/flag-metrics")
      body = JSON.generate("day" => Time.now.utc.strftime("%Y-%m-%d"), "counts" => rows)
      Timeout.timeout(FLUSH_TIMEOUT) do
        Net::HTTP.start(uri.hostname, uri.port, use_ssl: uri.scheme == "https", open_timeout: FLUSH_TIMEOUT,
                        read_timeout: FLUSH_TIMEOUT, write_timeout: FLUSH_TIMEOUT) do |http|
          request = Net::HTTP::Post.new(uri.request_uri, "Content-Type" => "application/json",
                                                          "Authorization" => "Bearer #{@token}")
          http.request(request, body)
        end
      end
      nil
    rescue StandardError
      nil
    end

    # One upgraded connection, by hand: RFC 6455 is a handshake and a frame
    # header, and a flag stream needs no more of it than that. Reads block and
    # are interrupted by closing the socket; connect, handshake and writes carry
    # deadlines.
    class Stream
      def self.open(io, tls:, host:, timeout:, path:, host_header:, token:)
        socket = new(tls ? start_tls(io, host, timeout) : io, timeout: timeout)
        socket.handshake(path: path, host: host_header, token: token) ? socket : (socket.close || nil)
      end

      def self.start_tls(io, host, timeout)
        # set_params turns on peer verification against the system trust store,
        # and the hostname below becomes both SNI and the name the certificate
        # is checked against: a stream to secrets.kai.cafe must not accept
        # another origin's certificate.
        context = OpenSSL::SSL::SSLContext.new
        context.set_params
        ssl = OpenSSL::SSL::SSLSocket.new(io, context)
        ssl.hostname = host
        ssl.sync_close = true
        deadline = now + timeout
        loop do
          case ssl.connect_nonblock(exception: false)
          when :wait_readable then wait(ssl.io, :read, deadline)
          when :wait_writable then wait(ssl.io, :write, deadline)
          else
            ssl.post_connection_check(host)
            return ssl
          end
        end
      rescue StandardError
        io.close
        raise
      end

      def self.wait(io, direction, deadline)
        remaining = deadline - now
        raise Timeout::Error, "myst: flags stream timed out" if remaining <= 0
        ready = direction == :read ? io.wait_readable(remaining) : io.wait_writable(remaining)
        raise Timeout::Error, "myst: flags stream timed out" unless ready
      end

      def self.now
        Process.clock_gettime(Process::CLOCK_MONOTONIC)
      end

      def self.accept_for(key)
        Base64.strict_encode64(Digest::SHA1.digest(key + WS_GUID))
      end

      def initialize(io, timeout:)
        @io = io
        @timeout = timeout
        @buffer = +"".b
        @wlock = Mutex.new
      end

      def close
        @io.close
      rescue StandardError
        nil
      end

      # The handshake: a random Sec-WebSocket-Key, the bearer token, and a
      # verified Sec-WebSocket-Accept.
      def handshake(path:, host:, token:)
        key = Base64.strict_encode64(OpenSSL::Random.random_bytes(16))
        request = "GET #{path} HTTP/1.1\r\nHost: #{host}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n" \
                  "Sec-WebSocket-Key: #{key}\r\nSec-WebSocket-Version: 13\r\n" \
                  "Authorization: Bearer #{token}\r\n\r\n"
        return false unless write_all(request.b)
        head = read_head
        return false unless head
        lines = head.split("\r\n")
        status = lines.shift.to_s
        headers = lines.to_h { |line| k, v = line.split(":", 2); [k.to_s.downcase, v.to_s.strip] }
        return false unless status.split(" ")[1] == "101"
        headers["sec-websocket-accept"] == Stream.accept_for(key)
      end

      def read_frame
        head = read_exactly(2)
        return nil unless head
        final = head.getbyte(0) & 0x80 != 0
        opcode = head.getbyte(0) & 0x0f
        masked = head.getbyte(1) & 0x80 != 0
        length = head.getbyte(1) & 0x7f
        if length == 126
          extended = read_exactly(2)
          return nil unless extended
          length = extended.unpack1("n")
        elsif length == 127
          extended = read_exactly(8)
          return nil unless extended
          length = extended.unpack1("Q>")
        end
        # A frame this large is not a snapshot, and reading it would only make
        # the process grow: drop the connection and let the loop reconnect.
        return nil if length > FRAME_BYTES
        mask = masked ? read_exactly(4) : nil
        return nil if masked && mask.nil?
        payload = length.zero? ? +"".b : read_exactly(length)
        return nil unless payload
        payload = payload.bytes.each_with_index.map { |byte, i| byte ^ mask.getbyte(i % 4) }.pack("C*") if mask
        return nil if opcode & 0x8 != 0 && (!final || length > 125) # Malformed control frame.
        { opcode: opcode, final: final, payload: payload }
      end

      # Frames the client sends are masked, and control frames never exceed 125
      # bytes (RFC 6455 §5.5).
      def write_frame(opcode, payload)
        bytes = payload.to_s.b
        return false if opcode & 0x8 != 0 && bytes.bytesize > 125
        mask = OpenSSL::Random.random_bytes(4)
        frame = +"".b
        frame << [0x80 | opcode].pack("C")
        # Every client frame is masked, so the mask bit is always set.
        frame << case bytes.bytesize
                 when 0..125 then [0x80 | bytes.bytesize].pack("C")
                 when 126..0xffff then [0x80 | 126].pack("C") + [bytes.bytesize].pack("n")
                 else [0x80 | 127].pack("C") + [bytes.bytesize].pack("Q>")
                 end
        frame << mask
        frame << bytes.bytes.each_with_index.map { |byte, i| byte ^ mask.getbyte(i % 4) }.pack("C*")
        write_all(frame)
      end

      private

      def write_all(bytes)
        deadline = Stream.now + @timeout
        offset = 0
        @wlock.synchronize do
          while offset < bytes.bytesize
            case written = @io.write_nonblock(bytes.byteslice(offset, bytes.bytesize - offset), exception: false)
            when :wait_writable then Stream.wait(@io.to_io, :write, deadline)
            when :wait_readable then Stream.wait(@io.to_io, :read, deadline)
            else offset += written
            end
          end
        end
        true
      rescue StandardError
        false
      end

      def read_head
        loop do
          return nil if @buffer.bytesize > HEAD_BYTES
          index = @buffer.index("\r\n\r\n")
          if index
            head = @buffer.byteslice(0, index)
            @buffer = @buffer.byteslice(index + 4, @buffer.bytesize - index - 4) || +"".b
            return head
          end
          return nil unless fill
        end
      end

      def read_exactly(count)
        # A fill that fails is the end of the stream: looping on it would spin
        # on a socket that has already answered EOF.
        while @buffer.bytesize < count
          return nil unless fill
        end
        out = @buffer.byteslice(0, count)
        @buffer = @buffer.byteslice(count, @buffer.bytesize - count) || +"".b
        out
      end

      def fill
        @buffer << @io.readpartial(4096)
        true
      rescue EOFError, IOError, SystemCallError, OpenSSL::SSL::SSLError
        false
      end
    end
  end
end
