# frozen_string_literal: true

require "json"

module ChatXdk
  # Drives a chat's background feature-switch reads (GET /2/chat/features).
  # The native core holds the schedule, sharing, retry, and validation policy;
  # this module performs each GET the core hands out after its delay and reports
  # the status and body back. Nothing here is public API.
  module FeatureFetch
    @mutex = Mutex.new
    @cond = ConditionVariable.new
    @waiting = []
    @timer = nil
    @in_flight = {}
    @generation = 0
    @pid = Process.pid

    class << self
      # Start a chat's feature-switch reads for its current identity.
      def start(chat_handle)
        reset_if_forked!
        json = Native.consume(Native.chat_xdk_internal_feature_start(chat_handle))
        schedule(json)
      rescue StandardError
        # Feature switches never fail or block SDK calls.
        nil
      end

      # Configure a chat's feature-switch endpoint/timings (tests only).
      def configure(chat_handle, endpoint, timeout_ms, refresh_ms)
        Native.consume(
          Native.chat_xdk_internal_feature_configure(
            chat_handle,
            Native.utf8_ptr(endpoint),
            timeout_ms,
            refresh_ms
          )
        )
      end

      # Set the default feature-switch endpoint for new chats (tests only).
      def set_default_endpoint(endpoint)
        ptr = endpoint.nil? ? FFI::Pointer::NULL : Native.utf8_ptr(endpoint)
        Native.consume(Native.chat_xdk_internal_feature_set_default_endpoint(ptr))
      end

      # Stop the current generation's scheduled reads, abort any in-flight
      # sockets, and wait briefly for worker threads so process exit does not
      # race OpenSSL cleanup. Using a generation counter instead of a permanent
      # flag allows later at_exit hooks (such as Minitest/RSpec) to keep working.
      def shutdown
        return if Process.pid != @pid

        threads = nil
        timer = nil
        @mutex.synchronize do
          @generation += 1
          @waiting.clear
          @cond.broadcast
          timer = @timer
          @timer = nil
          @in_flight.each_value do |sock|
            close_socket(sock)
          end
          threads = @in_flight.keys
        end

        deadline = Process.clock_gettime(Process::CLOCK_MONOTONIC) + 2.0
        threads.each do |t|
          rem = deadline - Process.clock_gettime(Process::CLOCK_MONOTONIC)
          t.join(rem > 0 ? rem : 0)
        end
        if timer && timer.alive?
          rem = deadline - Process.clock_gettime(Process::CLOCK_MONOTONIC)
          timer.join(rem > 0 ? rem : 0)
        end
      rescue StandardError
        nil
      end

      private

      def reset_if_forked!
        return if Process.pid == @pid

        @mutex = Mutex.new
        @cond = ConditionVariable.new
        @waiting = []
        @timer = nil
        @in_flight = {}
        @generation = 0
        @pid = Process.pid
      end

      def schedule(json, gen = nil)
        return if json.nil? || json.empty?

        fetch = JSON.parse(json)
        id = fetch.fetch("id").to_i
        url = fetch.fetch("url").to_s
        timeout_ms = fetch.fetch("timeout_ms").to_i
        max_bytes = fetch.fetch("max_bytes").to_i
        delay_ms = fetch.fetch("delay_ms", 0).to_i

        current_gen = @mutex.synchronize do
          return if gen && gen != @generation

          @generation
        end

        if delay_ms <= 0
          spawn_worker(id, url, timeout_ms, max_bytes, current_gen)
          return
        end

        due = Process.clock_gettime(Process::CLOCK_MONOTONIC) + (delay_ms.to_f / 1000.0)
        @mutex.synchronize do
          return if current_gen != @generation

          @waiting << [due, id, url, timeout_ms, max_bytes, current_gen]
          @waiting.sort_by! { |entry| entry[0] }
          ensure_timer_locked(current_gen)
          @cond.signal
        end
      end

      def ensure_timer_locked(gen)
        return if @timer && @timer.alive?

        @timer = Thread.new(gen) { |g| timer_loop(g) }
        @timer.name = "chat-xdk-features-timer" if @timer.respond_to?(:name=)
        @timer.report_on_exception = false if @timer.respond_to?(:report_on_exception=)
      end

      def timer_loop(gen)
        loop do
          entry = nil
          @mutex.synchronize do
            loop do
              return if gen != @generation

              if @waiting.empty?
                @cond.wait(@mutex)
              else
                wait_sec = @waiting[0][0] - Process.clock_gettime(Process::CLOCK_MONOTONIC)
                if wait_sec <= 0
                  entry = @waiting.shift
                  break
                end
                @cond.wait(@mutex, wait_sec)
              end
            end
          end

          _, id, url, timeout_ms, max_bytes, entry_gen = entry
          spawn_worker(id, url, timeout_ms, max_bytes, entry_gen)
        end
      end

      def spawn_worker(id, url, timeout_ms, max_bytes, gen)
        t = Thread.new do
          perform(id, url, timeout_ms, max_bytes, gen)
        end
        t.name = "chat-xdk-features" if t.respond_to?(:name=)
        t.report_on_exception = false if t.respond_to?(:report_on_exception=)
      rescue ThreadError
        complete(id, 0, FeatureHttp::EMPTY, gen)
      end

      def perform(id, url, timeout_ms, max_bytes, gen)
        status = 0
        body = FeatureHttp::EMPTY
        thread = Thread.current

        @mutex.synchronize do
          return if gen != @generation

          @in_flight[thread] = nil
        end

        register = lambda do |sock|
          aborted = false
          @mutex.synchronize do
            if gen != @generation
              aborted = true
            else
              @in_flight[thread] = sock
            end
          end
          if aborted
            close_socket(sock)
            raise IOError, "exiting"
          end
        end

        unregister = lambda do
          @mutex.synchronize { @in_flight.delete(thread) }
        end

        begin
          answer = FeatureHttp.get(
            url,
            timeout_ms,
            max_bytes,
            register_socket: register,
            unregister_socket: unregister
          )
          status = answer.status
          body = answer.body
        rescue StandardError
          status = 0
          body = FeatureHttp::EMPTY
        ensure
          @mutex.synchronize { @in_flight.delete(thread) }
        end

        return if @mutex.synchronize { gen != @generation }

        complete(id, status, body, gen)
      end

      def complete(id, status, body, gen)
        next_json = Native.with_bytes(body) do |ptr, len|
          Native.consume(Native.chat_xdk_internal_feature_complete(id, status, ptr, len))
        end
        schedule(next_json, gen)
      rescue StandardError
        nil
      end

      def close_socket(sock)
        return unless sock

        begin
          sock.shutdown(Socket::SHUT_RDWR) if sock.respond_to?(:shutdown)
        rescue StandardError
          nil
        end
        sock.close unless sock.closed?
      rescue StandardError
        nil
      end
    end
  end
  private_constant :FeatureFetch

  at_exit { ChatXdk.const_get(:FeatureFetch, false).shutdown }
end
