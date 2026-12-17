# frozen_string_literal: true

require_relative "chat_core"

module ChatBot
  PUBLIC_KEYS_TTL_SECONDS = 300.0

  # Process-wide public-key resolver shared by all chats.
  #
  # - Deduplicates concurrent lookups for the same user_id.
  # - Drops failed lookups so the next call retries.
  # - Expires cached entries after ttl_seconds so newly registered keys appear.
  class SharedPublicKeys
    # One in-flight or completed lookup for a single user.
    class Lookup
      attr_reader :expires

      def initialize(expires)
        @expires = expires
        @mutex = Mutex.new
        @cond = ConditionVariable.new
        @done = false
        @value = nil
      end

      def complete(value)
        @mutex.synchronize do
          @value = value
          @done = true
          @cond.broadcast
        end
      end

      def result
        @mutex.synchronize do
          @cond.wait(@mutex) until @done
          @value
        end
      end
    end
    private_constant :Lookup

    def initialize(fetcher, ttl_seconds: PUBLIC_KEYS_TTL_SECONDS, clock: -> { Process.clock_gettime(Process::CLOCK_MONOTONIC) })
      @fetcher = fetcher
      @ttl_seconds = ttl_seconds
      @clock = clock
      @mutex = Mutex.new
      @lookups = {}
    end

    # Batch resolver hook compatible with Chat#set_resolve_public_keys.
    def resolve(user_ids)
      user_ids.each_with_object({}) do |user_id, out|
        records = look_up(user_id)
        out[user_id] = records unless records.nil?
      end
    end

    # Evict cached entries for user_ids so the next resolve fetches fresh keys.
    def invalidate(user_ids)
      @mutex.synchronize do
        Array(user_ids).each { |user_id| @lookups.delete(user_id.to_s) }
      end
      nil
    end

    private

    def look_up(user_id)
      now = @clock.call
      lookup = nil
      fetching = false

      @mutex.synchronize do
        existing = @lookups[user_id]
        if existing.nil? || existing.expires <= now
          @lookups.delete_if { |_, v| v.expires <= now }
          lookup = Lookup.new(now + @ttl_seconds)
          @lookups[user_id] = lookup
          fetching = true
        else
          lookup = existing
        end
      end

      fetch_into(lookup, user_id) if fetching
      lookup.result
    end

    def fetch_into(lookup, user_id)
      records = @fetcher.call(user_id)
      lookup.complete(records)
    rescue StandardError => e
      @mutex.synchronize do
        @lookups.delete(user_id) if @lookups[user_id].equal?(lookup)
      end
      lookup.complete(nil)
      warn "public_keys_fetch_failed user=#{user_id} err=#{e}"
    rescue Exception # rubocop:disable Lint/RescueException
      @mutex.synchronize do
        @lookups.delete(user_id) if @lookups[user_id].equal?(lookup)
      end
      lookup.complete(nil)
      raise
    end
  end

  # Keeps one ChatCore per signed-in user, all sharing one public-key resolver.
  class UserChats
    def initialize(resolve_public_keys)
      @resolve_public_keys = resolve_public_keys
      @mutex = Mutex.new
      @chats = {}
    end

    def chat_for(user_id, private_keys_b64, signing_key_version)
      @mutex.synchronize do
        @chats[user_id] ||= open_chat(user_id, private_keys_b64, signing_key_version)
      end
    end

    def close(user_id)
      chat = @mutex.synchronize { @chats.delete(user_id) }
      chat&.close
    end

    def close_all
      chats = @mutex.synchronize do
        all = @chats.values
        @chats.clear
        all
      end
      chats.each(&:close)
    end

    private

    def open_chat(user_id, private_keys_b64, signing_key_version)
      core = ChatCore.new
      begin
        core.load_keys(private_keys_b64, signing_key_version)
        core.set_identity(user_id)
        core.resolve_public_keys_with(@resolve_public_keys)
      rescue StandardError
        core.close
        raise
      end
      core
    end
  end
end
