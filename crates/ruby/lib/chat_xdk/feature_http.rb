# frozen_string_literal: true

require "ipaddr"
require "openssl"
require "socket"
require "uri"

module ChatXdk
  # Anonymous HTTP/1.1 GET for feature switches over raw sockets.
  # Sends no cookies or credentials, stores nothing from responses, follows no
  # redirects, honors HTTP(S)_PROXY / ALL_PROXY / NO_PROXY, and enforces a
  # strict total deadline and body byte cap.
  module FeatureHttp
    EMPTY = "".b.freeze
    MAX_HEAD_BYTES = 64 * 1024
    MAX_CHUNK_LINE_BYTES = 1024
    STATUS_LINE = %r{\AHTTP/1\.[01] (\d{3})(?: .*)?\z}.freeze
    CHUNK_SIZE = /\A([0-9A-Fa-f]{1,8})\s*(?:;.*)?\z/.freeze

    Answer = Struct.new(:status, :body)

    module_function

    # Perform GET url within timeout_ms total milliseconds, reading the body up
    # to max_bytes + 1 bytes. Raises on any I/O, TLS, framing, or timeout error.
    # Optional register_socket/unregister_socket procs let shutdown abort an
    # in-flight request.
    def get(url, timeout_ms, max_bytes, register_socket: nil, unregister_socket: nil)
      uri = URI.parse(url)
      scheme = uri.scheme&.downcase
      secure = scheme == "https"
      raise IOError, "not an http or https URL" unless (secure || scheme == "http") && uri.host && !uri.host.empty?

      deadline = monotonic + (timeout_ms.to_f / 1000.0)
      authority_host = uri.host
      host = authority_host.start_with?("[") && authority_host.end_with?("]") ? authority_host[1..-2] : authority_host
      default_port = secure ? 443 : 80
      port = uri.port || default_port
      authority = uri.port && uri.port != default_port ? "#{authority_host}:#{port}" : authority_host
      path = uri.path.nil? || uri.path.empty? ? "/" : uri.path
      target = uri.query ? "#{path}?#{uri.query}" : path

      proxy = proxy_for(scheme, host, port)
      connect_host, connect_port, proxy_auth = proxy ? [proxy[:host], proxy[:port], proxy[:auth]] : [host, port, nil]

      sock = connect_tcp(connect_host, connect_port, deadline)
      register_socket&.call(sock)
      io = sock
      begin
        if secure
          open_tunnel(sock, "#{authority_host}:#{port}", proxy_auth, deadline) if proxy
          io = start_tls(sock, host, deadline)
          register_socket&.call(io)
        elsif proxy
          target = "http://#{authority}#{target}"
        end

        request = +"GET #{target} HTTP/1.1\r\n" \
                   "Host: #{authority}\r\n" \
                   "Accept: application/json\r\n" \
                   "Accept-Encoding: identity\r\n" \
                   "Connection: close\r\n"
        request << "Proxy-Authorization: #{proxy_auth}\r\n" if proxy && !secure && proxy_auth
        request << "\r\n"
        write_all(io, request.b, deadline)

        reader = BufferedReader.new(io, deadline)
        head = nil
        status = 0
        loop do
          head = read_head(reader)
          status = parse_status(head)
          break if status >= 200
        end

        body = read_body(reader, head, status, max_bytes + 1)
        Answer.new(status, body)
      ensure
        unregister_socket&.call
        close_quietly(io)
        close_quietly(sock) unless io.equal?(sock)
      end
    end

    def monotonic
      Process.clock_gettime(Process::CLOCK_MONOTONIC)
    end

    def remaining_time(deadline)
      rem = deadline - monotonic
      raise IOError, "timed out" if rem <= 0

      rem
    end

    def connect_tcp(host, port, deadline)
      Socket.tcp(host, port, connect_timeout: remaining_time(deadline))
    end

    def open_tunnel(sock, target, proxy_auth, deadline)
      request = +"CONNECT #{target} HTTP/1.1\r\nHost: #{target}\r\n"
      request << "Proxy-Authorization: #{proxy_auth}\r\n" if proxy_auth
      request << "\r\n"
      write_all(sock, request.b, deadline)

      # Read one byte at a time so no TLS bytes are buffered past the CONNECT response.
      head = read_head_unbuffered(sock, deadline)
      status = parse_status(head)
      raise IOError, "proxy answered CONNECT with #{status}" if status < 200 || status > 299
    end

    def start_tls(sock, host, deadline)
      ctx = OpenSSL::SSL::SSLContext.new
      ctx.verify_mode = OpenSSL::SSL::VERIFY_PEER
      store = OpenSSL::X509::Store.new
      store.set_default_paths
      ctx.cert_store = store

      ssl = OpenSSL::SSL::SSLSocket.new(sock, ctx)
      ssl.sync_close = true
      ssl.hostname = host if ssl.respond_to?(:hostname=)

      loop do
        case ssl.connect_nonblock(exception: false)
        when :wait_readable
          wait_io(ssl, :read, deadline)
        when :wait_writable
          wait_io(ssl, :write, deadline)
        else
          break
        end
      end

      ssl.post_connection_check(host)
      ssl
    end

    def wait_io(io, mode, deadline)
      rem = remaining_time(deadline)
      ready = mode == :read ? IO.select([io], nil, nil, rem) : IO.select(nil, [io], nil, rem)
      raise IOError, "timed out" unless ready
    end

    def write_all(io, data, deadline)
      offset = 0
      while offset < data.bytesize
        result = io.write_nonblock(data.byteslice(offset, data.bytesize - offset), exception: false)
        case result
        when :wait_readable
          wait_io(io, :read, deadline)
        when :wait_writable
          wait_io(io, :write, deadline)
        else
          offset += result
        end
      end
    end

    def read_head_unbuffered(sock, deadline)
      head = +"".b
      line_ends = 0
      while line_ends < 2
        byte = read_one_byte(sock, deadline)
        raise IOError, "no complete status line and headers" if byte.nil? || head.bytesize >= MAX_HEAD_BYTES

        if byte == "\n".b
          line_ends += 1
        elsif byte != "\r".b
          line_ends = 0
        end
        head << byte
      end
      head.force_encoding(Encoding::ISO_8859_1).split(/\r?\n/)
    end

    def read_one_byte(io, deadline)
      loop do
        chunk = io.read_nonblock(1, exception: false)
        case chunk
        when :wait_readable
          wait_io(io, :read, deadline)
        when :wait_writable
          wait_io(io, :write, deadline)
        when nil
          return nil
        else
          return chunk
        end
      end
    end

    def read_head(reader)
      head = +"".b
      line_ends = 0
      while line_ends < 2
        byte = reader.read_byte
        raise IOError, "no complete status line and headers" if byte.nil? || head.bytesize >= MAX_HEAD_BYTES

        if byte == 10 # \n
          line_ends += 1
        elsif byte != 13 # \r
          line_ends = 0
        end
        head << byte
      end
      head.force_encoding(Encoding::ISO_8859_1).split(/\r?\n/)
    end

    def parse_status(head)
      m = STATUS_LINE.match(head[0].to_s)
      raise IOError, "not an HTTP/1 status line" unless m

      m[1].to_i
    end

    def header_value(head, name)
      value = nil
      down = name.downcase
      head[1..].each do |line|
        colon = line.index(":")
        next unless colon && colon > 0
        next unless line[0, colon].downcase == down

        raise IOError, "more than one #{name}" unless value.nil?

        value = line[(colon + 1)..].strip
      end
      value
    end

    def read_body(reader, head, status, limit)
      return EMPTY if status == 204 || status == 304

      body = +"".b
      coding = header_value(head, "transfer-encoding")
      length = header_value(head, "content-length")

      if coding
        raise IOError, "unknown transfer coding" unless coding.downcase == "chunked"

        while body.bytesize < limit
          size = read_chunk_size(reader)
          break if size == 0

          reader.copy_into(body, size, limit)
          if body.bytesize < limit
            trail = read_line(reader)
            raise IOError, "no line end after a chunk" unless trail.empty?
          end
        end
      elsif length
        raise IOError, "not a content length" unless /\A\d{1,18}\z/.match?(length)

        reader.copy_into(body, length.to_i, limit)
      else
        reader.copy_into(body, -1, limit)
      end
      body
    end

    def read_chunk_size(reader)
      m = CHUNK_SIZE.match(read_line(reader))
      raise IOError, "not a chunk size" unless m

      m[1].to_i(16)
    end

    def read_line(reader)
      line = +"".b
      loop do
        b = reader.read_byte
        raise IOError, "no complete line" if b.nil? || line.bytesize >= MAX_CHUNK_LINE_BYTES
        break if b == 10 # \n

        line << b
      end
      text = line.force_encoding(Encoding::ISO_8859_1)
      text.end_with?("\r") ? text[0..-2] : text
    end

    def proxy_for(scheme, host, port)
      return nil if proxy_bypass?(host, port)

      raw = env_ci("#{scheme}_proxy") || env_ci("all_proxy")
      return nil if raw.nil? || raw.empty?

      raw = "http://#{raw}" unless raw.include?("://")
      uri = URI.parse(raw)
      return nil unless uri.scheme&.downcase == "http" && uri.host && !uri.host.empty?

      auth = nil
      if uri.user
        creds = "#{URI.decode_www_form_component(uri.user)}:#{URI.decode_www_form_component(uri.password.to_s)}"
        auth = "Basic #{[creds.b].pack('m0')}"
      end

      proxy_host = uri.host
      proxy_host = proxy_host[1..-2] if proxy_host.start_with?("[") && proxy_host.end_with?("]")
      { host: proxy_host, port: uri.port || 80, auth: auth }
    rescue URI::InvalidURIError
      nil
    end

    def proxy_bypass?(host, port)
      no_proxy = env_ci("no_proxy")
      return false if no_proxy.nil? || no_proxy.empty?

      host_down = host.downcase
      no_proxy.split(",").each do |raw_entry|
        entry = raw_entry.strip.downcase
        next if entry.empty?
        return true if entry == "*"

        entry_host, entry_port = split_host_port(entry)
        next if entry_port && entry_port != port

        clean = entry_host.sub(/\A\./, "")
        return true if host_down == clean || host_down.end_with?(".#{clean}")
      end
      false
    end

    def split_host_port(entry)
      if entry.start_with?("[")
        bracket = entry.index("]")
        return [entry, nil] unless bracket

        h = entry[1...bracket]
        rest = entry[(bracket + 1)..]
        p = rest.start_with?(":") ? rest[1..].to_i : nil
        [h, p]
      elsif entry.count(":") == 1
        h, p = entry.split(":", 2)
        [h, p.to_i]
      else
        [entry, nil]
      end
    end

    def env_ci(name)
      ENV[name.downcase] || ENV[name.upcase]
    end

    def close_quietly(io)
      return unless io

      io.close unless io.closed?
    rescue StandardError
      nil
    end

    # Deadline-bounded buffered reader over a non-blocking socket or SSLSocket.
    class BufferedReader
      def initialize(io, deadline)
        @io = io
        @deadline = deadline
        @buf = +"".b
        @pos = 0
        @eof = false
      end

      def read_byte
        return nil unless ensure_bytes

        b = @buf.getbyte(@pos)
        @pos += 1
        b
      end

      def copy_into(dest, count, limit)
        remaining = count
        while remaining != 0 && dest.bytesize < limit
          unless ensure_bytes
            return if remaining < 0

            raise EOFError, "the body ended early"
          end

          avail = @buf.bytesize - @pos
          want = limit - dest.bytesize
          want = remaining if remaining > 0 && remaining < want
          take = avail < want ? avail : want
          dest << @buf.byteslice(@pos, take)
          @pos += take
          remaining -= take if remaining > 0
        end
      end

      private

      def ensure_bytes
        return true if @pos < @buf.bytesize
        return false if @eof

        @buf = +"".b
        @pos = 0
        loop do
          chunk = @io.read_nonblock(4096, exception: false)
          case chunk
          when :wait_readable
            FeatureHttp.wait_io(@io, :read, @deadline)
          when :wait_writable
            FeatureHttp.wait_io(@io, :write, @deadline)
          when nil
            @eof = true
            return false
          else
            @buf = chunk.b
            return true
          end
        end
      end
    end
  end
  private_constant :FeatureHttp
end
