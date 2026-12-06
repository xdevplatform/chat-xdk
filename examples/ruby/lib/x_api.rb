# frozen_string_literal: true

require "json"
require "net/http"
require "uri"

module ChatBot
  # Minimal HTTP client for the X Chat API endpoints used by the example bot.
  class XApi
    def initialize(access_token:, base_url: "https://api.x.com")
      @access_token = access_token
      @base_url = base_url.chomp("/")
    end

    def get_public_keys(user_id)
      get("/2/users/#{user_id}/public_keys")["data"] || []
    end

    # GET /2/chat/conversations/{id}/keys.
    # conversation_id goes straight into the path because the SDK's
    # set_resolve_conversation_keys hook already supplies the REST id
    # ("A-B" for 1:1, "g..." for groups) with no ":" -> "-" conversion.
    def get_conversation_keys(conversation_id, key_versions = [])
      qs = key_versions.empty? ? "" : "?key_versions=#{URI.encode_www_form_component(key_versions.join(','))}"
      get("/2/chat/conversations/#{URI.encode_www_form_component(conversation_id)}/keys#{qs}")["data"] || []
    end

    def get_conversations
      get("/2/chat/conversations")["data"] || []
    end

    def get_conversation_events(conversation_id)
      path_id = conversation_id.tr(":", "-")
      body = get("/2/chat/conversations/#{path_id}/events")
      key_events = body.dig("meta", "conversation_key_events") || []
      data_events = body["data"] || []
      (key_events + data_events).filter_map { |e| e.is_a?(Hash) ? e["encoded_event"] : e }
    end

    def send_message(conversation_id, payload)
      path_id = conversation_id.tr(":", "-")
      post(
        "/2/chat/conversations/#{path_id}/messages",
        {
          "message_id" => payload.message_id,
          "encoded_message_create_event" => payload.encoded_message_create_event,
          "encoded_message_event_signature" => payload.encoded_message_event_signature,
          "xdk_version" => payload.xdk_version
        }
      )
    end

    private

    def get(path)
      uri = URI.parse("#{@base_url}#{path}")
      req = Net::HTTP::Get.new(uri)
      req["Authorization"] = "Bearer #{@access_token}"
      req["Accept"] = "application/json"
      perform(uri, req)
    end

    def post(path, body)
      uri = URI.parse("#{@base_url}#{path}")
      req = Net::HTTP::Post.new(uri)
      req["Authorization"] = "Bearer #{@access_token}"
      req["Content-Type"] = "application/json"
      req.body = JSON.generate(body)
      perform(uri, req)
    end

    def perform(uri, req)
      http = Net::HTTP.new(uri.host, uri.port)
      http.use_ssl = uri.scheme == "https"
      http.open_timeout = 10
      http.read_timeout = 15
      res = http.request(req)
      raise "X API HTTP #{res.code}: #{res.body}" unless res.code.to_i.between?(200, 299)

      res.body.to_s.empty? ? {} : JSON.parse(res.body)
    end
  end
end
