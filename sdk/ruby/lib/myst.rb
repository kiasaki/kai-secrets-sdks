# frozen_string_literal: true

require "base64"
require "digest"
require "fileutils"
require "io/wait"
require "json"
require "net/http"
require "openssl"
require "socket"
require "tempfile"
require "time"
require "timeout"
require "uri"

module Myst
  class Error < StandardError; end
  # Raised by Client.new when a caller pins the API origin the hosted service
  # left in December 2026, so the failure names the replacement instead of
  # surfacing later as a network error.
  class RetiredEndpointError < Error; end
  Result = Struct.new(:values, :source, :revision, :fetched_at, keyword_init: true)
  MAX_BYTES = 2 << 20
  API_URL_ENV = "KAI_SECRETS_API_URL"
  DEFAULT_API_URL = "https://secrets.kai.cafe"
  RETIRED_HOST = "myst.kiasaki.com"
  DEFAULT_BACKUP_URL = "https://mystsecrets.s3.us-east-1.amazonaws.com"
  IDENTIFIER = /\A[A-Za-z0-9_-]{1,64}\z/
  VARIABLE = /\A[A-Za-z_][A-Za-z0-9_]{0,127}\z/

  # Shared AES-256-GCM wire format. Keys never leave the consuming process.
  def self.decrypt(snapshot, key, application, environment)
    raise Error, "invalid encrypted snapshot or decryption key" unless
      snapshot.is_a?(Hash) && snapshot["version"].is_a?(Integer) && snapshot["version"] == 1 &&
      snapshot["nonce"].is_a?(String) && snapshot["ciphertext"].is_a?(String) &&
      snapshot["application"] == application && snapshot["environment"] == environment &&
      snapshot["revision"].is_a?(Integer) && snapshot["revision"].positive?
    raw_key = Base64.strict_decode64(key)
    nonce = Base64.strict_decode64(snapshot.fetch("nonce"))
    ciphertext = Base64.strict_decode64(snapshot.fetch("ciphertext"))
    raise Error, "invalid encrypted snapshot or decryption key" unless raw_key.bytesize == 32 && nonce.bytesize == 12 && ciphertext.bytesize.between?(16, MAX_BYTES)
    cipher = OpenSSL::Cipher.new("aes-256-gcm").decrypt
    cipher.key = raw_key
    cipher.iv = nonce
    cipher.auth_tag = ciphertext.byteslice(-16, 16)
    cipher.auth_data = "myst:v1:#{application}:#{environment}:#{snapshot['revision']}"
    plaintext = cipher.update(ciphertext.byteslice(0, ciphertext.bytesize - 16)) + cipher.final
    values = JSON.parse(plaintext)
    raise Error, "invalid encrypted snapshot or decryption key" unless values.is_a?(Hash) && values.size <= 1000 && values.all? { |k, v| VARIABLE.match?(k) && v.is_a?(String) && v.valid_encoding? && !v.include?("\0") && v.bytesize <= (64 << 10) }
    values
  rescue ArgumentError, KeyError, TypeError, JSON::ParserError, OpenSSL::Cipher::CipherError
    raise Error, "invalid encrypted snapshot or decryption key"
  end

  # Exactly three colon-separated fields. No URL decoding, environment override,
  # or legacy format detection; errors must never echo the supplied secret.
  def self.parse_dsn(dsn)
    invalid = "invalid Myst DSN: expected application:environment:base64-key"
    raise Error, invalid unless dsn.is_a?(String) && dsn.valid_encoding? && dsn.bytesize <= 174
    parts = dsn.split(":", -1)
    raise Error, invalid unless parts.size == 3 && IDENTIFIER.match?(parts[0]) && IDENTIFIER.match?(parts[1])
    raw_key = Base64.strict_decode64(parts[2])
    raise Error, invalid unless raw_key.bytesize == 32 && Base64.strict_encode64(raw_key) == parts[2]
    parts
  rescue ArgumentError
    raise Error, invalid
  end

  class Client
    def self.from_env
      new(dsn: ENV["MYST_DSN"])
    end

    def initialize(dsn:, api_url: nil, backup_url: DEFAULT_BACKUP_URL,
                   cache_dir: nil, disable_disk: false, ttl: 60, max_stale: 86_400, timeout: 3)
      @application, @environment, @key = Myst.parse_dsn(dsn)
      raise Error, "require positive durations and max_stale >= ttl" unless ttl.positive? && max_stale >= ttl && timeout.positive?
      api_url = resolve_api_url(api_url)
      validate_url(api_url)
      refuse_retired(api_url)
      validate_url(backup_url)
      @endpoint = "#{api_url.sub(%r{/+\z}, '')}/api/v1/applications/#{@application}/environments/#{@environment}"
      @backup = "#{backup_url.sub(%r{/+\z}, '')}/applications/#{@application}/#{@environment}.json"
      @ttl, @max_stale, @timeout = ttl, max_stale, timeout
      @mutex = Mutex.new
      return if disable_disk
      begin
        cache_dir ||= File.join(ENV["XDG_CACHE_HOME"] || File.join(Dir.home, ".cache"), "myst")
        @path = File.join(cache_dir, "#{Digest::SHA256.hexdigest("#{@endpoint}\0#{@key}")}.json")
      rescue ArgumentError, SystemCallError
        @path = nil # HOME-less/read-only runtimes still work in memory.
      end
    rescue URI::InvalidURIError, ArgumentError
      raise Error, "invalid Myst configuration"
    end

    def load(refresh: false)
      @mutex.synchronize do
        return result(@cached, :memory) if !refresh && usable?(@cached) && Time.now - Time.iso8601(@cached.fetch("fetched_at")) < @ttl
        fallback, source = @cached, :memory
        disk = read_disk
        fallback, source = disk, :disk if disk && (!fallback || disk["snapshot"]["revision"] > fallback["snapshot"]["revision"])
        [[@endpoint, :api], [@backup, :backup]].each do |endpoint, remote|
          next if endpoint.nil? || endpoint.empty?
          item = fetch(endpoint)
          next unless item
          next if fallback && item["snapshot"]["revision"] < fallback["snapshot"]["revision"]
          @cached = item
          persist(item)
          return result(item, remote)
        end
        if usable?(fallback)
          @cached = fallback
          return result(fallback, source)
        end
        raise Error, "no valid configuration available from API, backup, or cache"
      end
    end

    # Call at boot before starting threads. Prefer result.values for in-memory use.
    def inject!(overwrite: false)
      loaded = load
      loaded.values.each { |k, v| ENV[k] = v if overwrite || !ENV.key?(k) }
      loaded
    end

    private

    # An explicit base URL wins; otherwise the environment, then the hosted default.
    def resolve_api_url(api_url)
      api_url = ENV[API_URL_ENV] if api_url.nil? || api_url.empty?
      api_url.nil? || api_url.empty? ? DEFAULT_API_URL : api_url
    end

    def refuse_retired(api_url)
      return unless URI.parse(api_url).hostname.to_s.casecmp?(RETIRED_HOST)
      raise RetiredEndpointError, "https://#{RETIRED_HOST} is retired; use #{DEFAULT_API_URL} or set #{API_URL_ENV}"
    end

    def validate_url(raw)
      uri = URI.parse(raw)
      loopback = %w[localhost 127.0.0.1 ::1].include?(uri.hostname)
      raise Error, "URLs must use HTTPS (HTTP only on loopback), without credentials or query" unless uri.host && (uri.scheme == "https" || uri.scheme == "http" && loopback) && !uri.userinfo && !uri.query && !uri.fragment
      uri
    end

    def result(item, source)
      Result.new(values: Myst.decrypt(item.fetch("snapshot"), @key, @application, @environment), source: source,
                 revision: item.fetch("snapshot").fetch("revision"), fetched_at: Time.iso8601(item.fetch("fetched_at")))
    end

    def usable?(item)
      return false unless item.is_a?(Hash) && item["fetched_at"].is_a?(String)
      age = Time.now - Time.iso8601(item.fetch("fetched_at"))
      return false unless age >= 0 && age <= @max_stale
      result(item, :memory)
      true
    rescue Error, ArgumentError, KeyError, TypeError
      false
    end

    def read_disk
      return unless @path
      data = File.open(@path, "rb") { |f| f.read(MAX_BYTES + 1025) }
      return if data.bytesize > MAX_BYTES + 1024
      item = JSON.parse(data)
      usable?(item) ? item : nil
    rescue SystemCallError, IOError, JSON::ParserError
      nil
    end

    def persist(item)
      return unless @path
      dir = File.dirname(@path)
      FileUtils.mkdir_p(dir, mode: 0o700)
      Tempfile.create([".myst-", ".json"], dir) do |file|
        file.chmod(0o600)
        file.write(JSON.generate(item))
        file.flush
        file.fsync
        File.rename(file.path, @path)
      end
    rescue SystemCallError, IOError
      nil # Disk persistence is best-effort, never required for a successful load.
    end

    def fetch(endpoint)
      uri = validate_url(endpoint)
      body = +""
      Timeout.timeout(@timeout) do
        Net::HTTP.start(uri.hostname, uri.port, use_ssl: uri.scheme == "https", open_timeout: @timeout,
                        read_timeout: @timeout, write_timeout: @timeout) do |http|
          http.request(Net::HTTP::Get.new(uri.request_uri, "Accept" => "application/json")) do |response|
            return unless response.code == "200" # Never follow redirects.
            response.read_body do |part|
              body << part
              return if body.bytesize > MAX_BYTES
            end
          end
        end
      end
      item = { "snapshot" => JSON.parse(body), "fetched_at" => Time.now.utc.iso8601(6) }
      result(item, :api) # Authenticate before accepting or persisting anything.
      item
    rescue Error, Timeout::Error, SocketError, SystemCallError, IOError, EOFError, JSON::ParserError,
           OpenSSL::SSL::SSLError, Net::HTTPBadResponse, Net::ProtocolError
      nil
    end
  end
end

require_relative "myst/flags"
