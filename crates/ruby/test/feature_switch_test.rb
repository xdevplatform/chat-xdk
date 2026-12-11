# frozen_string_literal: true

require_relative "test_helper"

class FeatureSwitchTest < Minitest::Test
  DEFAULT_REFRESH_MS = 300_000

  def new_chat(endpoint, timeout_ms: 2000, refresh_ms: DEFAULT_REFRESH_MS)
    chat = ChatXdk::Chat.send(:new_with_features, nil, endpoint, timeout_ms, refresh_ms)
    chat.generate_keypairs
    chat
  end

  def send_version(chat)
    chat.encrypt_message(
      ChatXdk::EncryptMessageParams.new(
        conversation_id: "conv-1",
        text: "hello",
        sender_id: "1001",
        signing_key_version: "1",
        conversation_key: ("\x00" * 32).b,
        conversation_key_version: "1"
      )
    ).signature_info.signature_version
  end

  def wait_for(what, timeout: 10.0)
    deadline = Process.clock_gettime(Process::CLOCK_MONOTONIC) + timeout
    while Process.clock_gettime(Process::CLOCK_MONOTONIC) < deadline
      return if yield

      sleep 0.02
    end
    assert yield, "timed out waiting for #{what}"
  end

  def test_feature_switches_are_not_public_api
    ChatXdk::Chat.public_instance_methods(false).each do |m|
      refute_includes m.to_s.downcase, "feature", "unexpected public Chat method: #{m}"
    end
    ChatXdk.constants.each do |c|
      refute_includes c.to_s.downcase, "feature", "unexpected public constant: #{c}"
    end
    refute_includes ChatXdk.constants, :Native
    refute_includes ChatXdk.constants, :NativeLoader
  end

  def test_a_chat_reads_its_senders_bucket_once_its_identity_is_set
    FeatureServer.open do |server|
      chat = new_chat(server.endpoint)
      begin
        wait_for("the request") { server.queries.size == 1 }
        assert_equal "", server.queries[0], "no identity: no bucket"
        wait_for("v0") { send_version(chat) == "7" }

        chat.set_identity(ChatXdk::SetIdentityParams.new(user_id: "1234561001", signing_key_version: "1"))
        wait_for("the bucket's request") { server.queries.size == 2 }
        assert_equal "bucket=1001", server.queries[1]
        wait_for("v0 for the bucket") { send_version(chat) == "7" }

        chat.set_identity(ChatXdk::SetIdentityParams.new(user_id: "9991001", signing_key_version: "1"))
        5.times { send_version(chat) }
        sleep 0.3
        assert_equal 2, server.queries.size, "same bucket reads nothing new: #{server.queries}"
      ensure
        chat.close
      end
    end
  end

  def test_chats_of_one_sender_share_their_buckets_read
    FeatureServer.open do |server|
      first = new_chat(server.endpoint)
      second = new_chat(server.endpoint)
      other = new_chat(server.endpoint)
      begin
        server.set(200, '{"features":{"v1_send":false}}', 400)
        first.set_identity(ChatXdk::SetIdentityParams.new(user_id: "1001", signing_key_version: "1"))
        second.set_identity(ChatXdk::SetIdentityParams.new(user_id: "51001", signing_key_version: "1"))
        other.set_identity(ChatXdk::SetIdentityParams.new(user_id: "2002", signing_key_version: "1"))
        wait_for("v0 everywhere") { [first, second, other].all? { |c| send_version(c) == "7" } }

        bucketed = server.queries.reject(&:empty?).sort
        assert_equal ["bucket=1001", "bucket=2002"], bucketed
      ensure
        first.close
        second.close
        other.close
      end
    end
  end

  def test_a_refresh_reaches_a_running_chat
    FeatureServer.open do |server|
      chat = new_chat(server.endpoint, timeout_ms: 2000, refresh_ms: 300)
      begin
        wait_for("v0") { send_version(chat) == "7" }
        server.set(200, '{"features":{}}', 0)
        wait_for("v1 after refresh") { send_version(chat) == "10" }
        server.set(200, '{"features":{"v1_send":false}}', 0)
        wait_for("v0 again") { send_version(chat) == "7" }
      ensure
        chat.close
      end
    end
  end

  def test_the_public_constructor_reads_the_default_endpoint
    FeatureServer.open do |server|
      ChatXdk.const_get(:FeatureFetch, false).set_default_endpoint(server.endpoint)
      begin
        ChatXdk::Chat.open do |chat|
          wait_for("the request") { server.queries.size == 1 }
          chat.generate_keypairs
          wait_for("v0") { send_version(chat) == "7" }
        end
      ensure
        FeatureServer.keep_offline
      end
    end
  end

  def test_a_send_never_waits_for_the_request
    FeatureServer.open do |server|
      server.set(200, '{"features":{"v1_send":false}}', 1500)
      chat = new_chat(server.endpoint, timeout_ms: 3000)
      begin
        started = Process.clock_gettime(Process::CLOCK_MONOTONIC)
        assert_equal "10", send_version(chat)
        assert_operator(Process.clock_gettime(Process::CLOCK_MONOTONIC) - started, :<, 1.0)
      ensure
        chat.close
      end
    end
  end

  def test_chats_created_while_a_request_is_in_flight_share_it
    FeatureServer.open do |server|
      server.set(200, '{"features":{"v1_send":false}}', 600)
      chats = 4.times.map { new_chat(server.endpoint) }
      begin
        wait_for("v0 everywhere") { chats.all? { |c| send_version(c) == "7" } }
        assert_equal 1, server.queries.size

        later = new_chat(server.endpoint)
        begin
          assert_equal "7", send_version(later)
          sleep 0.2
          assert_equal 1, server.queries.size
        ensure
          later.close
        end
      ensure
        chats.each(&:close)
      end
    end
  end

  def test_the_answer_holds_until_the_next_refresh
    FeatureServer.open do |server|
      chat = new_chat(server.endpoint)
      begin
        wait_for("v0") { send_version(chat) == "7" }
        server.set(200, '{"features":{}}', 0)
        other = new_chat(server.endpoint)
        begin
          sleep 0.25
          assert_equal 1, server.queries.size
          assert_equal "7", send_version(other)
          assert_equal "7", send_version(chat)
        ensure
          other.close
        end
      ensure
        chat.close
      end
    end
  end

  def test_any_failure_leaves_sends_on_v1
    cases = [
      [404, '{"features":{"v1_send":false}}', 0],
      [500, '{"features":{"v1_send":false}}', 0],
      [200, "not json", 0],
      [200, '{"v1_send":false}', 0],
      [200, '{"features":{"v1_send":"false"}}', 0],
      [200, '{"features":{"v1_send":false}}' + (" " * (64 * 1024)), 0],
      [200, '{"features":{"v1_send":false}}', 800]
    ]
    cases.each do |status, body, delay_ms|
      label = "#{status} #{body.bytesize} bytes #{delay_ms} ms"
      FeatureServer.open do |server|
        server.set(status, body, delay_ms)
        chat = new_chat(server.endpoint, timeout_ms: 400)
        begin
          wait_for("request (#{label})") { server.queries.size == 1 }
          sleep((delay_ms + 200) / 1000.0)
          assert_equal "10", send_version(chat), label
        ensure
          chat.close
        end
      end
    end
  end

  def test_a_failed_read_is_retried_and_applies
    FeatureServer.open do |server|
      server.set(503, '{"features":{"v1_send":false}}', 0)
      chat = new_chat(server.endpoint, timeout_ms: 2000)
      begin
        wait_for("first request") { server.queries.size == 1 }
        server.set(200, '{"features":{"v1_send":false}}', 0)
        assert_equal "10", send_version(chat)
        wait_for("v0 from retry") { send_version(chat) == "7" }
        assert_equal 2, server.queries.size
      ensure
        chat.close
      end
    end
  end

  def test_an_unreachable_endpoint_leaves_sends_on_v1
    endpoint = nil
    FeatureServer.open { |s| endpoint = s.endpoint }
    chat = new_chat(endpoint, timeout_ms: 400)
    begin
      sleep 0.5
      assert_equal "10", send_version(chat)
    ensure
      chat.close
    end
  end

  def test_a_request_ends_safely_for_a_closed_chat
    FeatureServer.open do |server|
      server.set(200, '{"features":{"v1_send":false}}', 500)
      new_chat(server.endpoint).close
      kept = new_chat(server.endpoint)
      begin
        wait_for("v0") { send_version(kept) == "7" }
        assert_equal 1, server.queries.size
      ensure
        kept.close
      end
    end
  end

  def test_a_chat_created_after_the_last_one_is_gone_takes_its_answer
    FeatureServer.open do |server|
      server.set(200, '{"features":{"v1_send":false}}', 400)
      first = new_chat(server.endpoint)
      assert_equal "10", send_version(first)
      first.close
      sleep 0.8
      5.times do
        c = new_chat(server.endpoint)
        begin
          assert_equal "7", send_version(c)
        ensure
          c.close
        end
      end
      sleep 0.2
      assert_equal 1, server.queries.size
    end
  end

  def test_a_chat_that_takes_a_kept_answer_follows_its_refresh
    FeatureServer.open do |server|
      server.set(200, '{"features":{"v1_send":false}}', 150)
      new_chat(server.endpoint, timeout_ms: 2000, refresh_ms: 1500).close
      sleep 0.45
      chat = new_chat(server.endpoint, timeout_ms: 2000, refresh_ms: 1500)
      begin
        assert_equal "7", send_version(chat)
        assert_equal 1, server.queries.size
        server.set(200, '{"features":{}}', 0)
        wait_for("v1 after refresh") { send_version(chat) == "10" }
        assert_equal 2, server.queries.size
      ensure
        chat.close
      end
    end
  end

  def test_a_kept_answer_ages_out_at_the_refresh_interval
    FeatureServer.open do |server|
      server.set(200, '{"features":{"v1_send":false}}', 200)
      new_chat(server.endpoint, timeout_ms: 2000, refresh_ms: 400).close
      sleep 0.9
      assert_equal 1, server.queries.size
      late = new_chat(server.endpoint, timeout_ms: 2000, refresh_ms: 400)
      begin
        assert_equal "10", send_version(late)
        wait_for("v0 from its own read") { send_version(late) == "7" }
        assert_equal 2, server.queries.size
      ensure
        late.close
      end
    end
  end

  def test_the_read_sends_no_cookies_or_credentials
    FeatureServer.open do |server|
      server.set_cookie("session=from-the-first-answer; Path=/")
      chat = new_chat(server.endpoint, timeout_ms: 2000, refresh_ms: 200)
      begin
        wait_for("first answer") { send_version(chat) == "7" }
        wait_for("refresh after cookie") { server.queries.size >= 2 }
      ensure
        chat.close
      end
      server.headers.each do |hdrs|
        assert_nil hdrs["cookie"]
        assert_nil hdrs["authorization"]
      end
    end
  end

  def test_a_redirect_is_not_followed
    FeatureServer.open do |server|
      server.redirect
      chat = new_chat(server.endpoint, timeout_ms: 500)
      begin
        wait_for("request") { server.queries.size == 1 }
        sleep 0.5
        assert_equal "10", send_version(chat)
        assert_equal 0, server.followed_redirects
      ensure
        chat.close
      end
    end
  end

  def test_chunked_response_is_parsed
    FeatureServer.open do |server|
      server.set_chunked(true)
      chat = new_chat(server.endpoint)
      begin
        wait_for("v0 from chunked response") { send_version(chat) == "7" }
      ensure
        chat.close
      end
    end
  end
end
