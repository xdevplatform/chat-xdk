# frozen_string_literal: true

require "socket"

# Lightweight local HTTP/1.1 server for feature-switch tests.
class FeatureServer
  attr_reader :endpoint

  def self.keep_offline
    # Point the default endpoint at a closed local port so non-feature tests
    # never touch the network.
    sock = TCPServer.new("127.0.0.1", 0)
    port = sock.addr[1]
    sock.close
    ChatXdk.const_get(:FeatureFetch, false).set_default_endpoint("http://127.0.0.1:#{port}/2/chat/features")
  end

  def initialize
    @server = TCPServer.new("127.0.0.1", 0)
    @port = @server.addr[1]
    @endpoint = "http://127.0.0.1:#{@port}/2/chat/features"

    @mutex = Mutex.new
    @status = 200
    @body = '{"features":{"v1_send":false}}'
    @delay_ms = 0
    @cookie = nil
    @challenge = nil
    @redirect = false
    @chunked = false
    @queries = []
    @headers = []
    @followed_redirects = 0
    @closed = false

    @thread = Thread.new { accept_loop }
    @thread.report_on_exception = false if @thread.respond_to?(:report_on_exception=)
  end

  def set(status, body, delay_ms = 0)
    @mutex.synchronize do
      @status = status
      @body = body
      @delay_ms = delay_ms
      @challenge = nil
      @redirect = false
    end
  end

  def set_cookie(value)
    @mutex.synchronize { @cookie = value }
  end

  def set_chunked(enabled)
    @mutex.synchronize { @chunked = enabled }
  end

  def challenge(value)
    @mutex.synchronize do
      @status = 401
      @challenge = value
      @body = ""
    end
  end

  def redirect
    @mutex.synchronize { @redirect = true }
  end

  def queries
    @mutex.synchronize { @queries.dup }
  end

  def headers
    @mutex.synchronize { @headers.dup }
  end

  def followed_redirects
    @mutex.synchronize { @followed_redirects }
  end

  def close
    @mutex.synchronize { @closed = true }
    @server.close unless @server.closed?
    @thread.join(2)
  rescue StandardError
    nil
  end

  def self.open
    srv = new
    return srv unless block_given?

    begin
      yield(srv)
    ensure
      srv.close
    end
  end

  private

  def accept_loop
    loop do
      client = @server.accept
      Thread.new(client) { |c| handle(c) }
    rescue IOError, Errno::EBADF, Errno::EINVAL
      break
    end
  end

  def handle(client)
    request_line = client.gets
    return unless request_line

    req_headers = {}
    while (line = client.gets)
      line = line.chomp
      break if line.empty?

      colon = line.index(":")
      next unless colon

      req_headers[line[0, colon].strip.downcase] = line[(colon + 1)..].strip
    end

    target = request_line.split(" ")[1].to_s
    path, query = target.split("?", 2)
    query ||= ""

    if path == "/redirected"
      @mutex.synchronize { @followed_redirects += 1 }
      body = '{"features":{"v1_send":false}}'
      write_response(client, 200, body, {}, false)
      return
    end

    status, body, delay_ms, cookie, challenge_hdr, do_redirect, chunked = @mutex.synchronize do
      @queries << query
      @headers << req_headers
      [@status, @body, @delay_ms, @cookie, @challenge, @redirect, @chunked]
    end

    sleep(delay_ms.to_f / 1000.0) if delay_ms > 0

    extra = {}
    extra["Set-Cookie"] = cookie if cookie
    if do_redirect
      extra["Location"] = "http://127.0.0.1:#{@port}/redirected"
      write_response(client, 302, "", extra, false)
    elsif challenge_hdr
      extra["WWW-Authenticate"] = challenge_hdr
      write_response(client, 401, "", extra, false)
    else
      write_response(client, status, body, extra, chunked)
    end
  rescue StandardError
    nil
  ensure
    begin
      client.close unless client.closed?
    rescue StandardError
      nil
    end
  end

  def write_response(client, status, body, extra_headers, chunked)
    raw = body.b
    resp = +"HTTP/1.1 #{status} OK\r\nContent-Type: application/json\r\nConnection: close\r\n"
    extra_headers.each { |k, v| resp << "#{k}: #{v}\r\n" }
    if chunked
      resp << "Transfer-Encoding: chunked\r\n\r\n"
      mid = raw.bytesize / 2
      if mid > 0
        part1 = raw.byteslice(0, mid)
        part2 = raw.byteslice(mid, raw.bytesize - mid)
        resp << "#{part1.bytesize.to_s(16)}\r\n#{part1}\r\n"
        resp << "#{part2.bytesize.to_s(16)}\r\n#{part2}\r\n"
      elsif !raw.empty?
        resp << "#{raw.bytesize.to_s(16)}\r\n#{raw}\r\n"
      end
      resp << "0\r\n\r\n"
    else
      resp << "Content-Length: #{raw.bytesize}\r\n\r\n"
      resp << raw
    end
    client.write(resp)
  end
end
