#!/usr/bin/env ruby
# frozen_string_literal: true

# Ruby binding parity, cross-binding interop, and live-worker driver.
#
# Drives the real ChatXdk Ruby FFI binding in both direct mode and connected-app
# mode, verifies error kinds, produces/verifies the shared InteropBundle JSON
# format, and serves line-delimited JSON-RPC for the live X API runner.

require "base64"
require "digest"
require "json"

$LOAD_PATH.unshift(File.expand_path("../../crates/ruby/lib", __dir__))
require "chat_xdk"

PARITY_CLIENT_APP_ID = "900001"

def parity_thrift_str(field_id, value)
  raw = value.to_s.b
  [11, field_id, raw.bytesize].pack("CnN") + raw
end

def parity_thrift_struct(field_id, body)
  [12, field_id].pack("Cn") + body.b
end

def parity_b64_decode(str)
  s = str.to_s
  rem = s.bytesize % 4
  s += "=" * (4 - rem) unless rem == 0
  Base64.strict_decode64(s)
end

def parity_deliver_send(event_b64, seq)
  Base64.strict_encode64(parity_thrift_str(1, seq) + parity_b64_decode(event_b64))
end

def parity_deliver_action(action, sender_id, conv_id, seq)
  sig = action.message_event_signature
  sig_buf = +"".b
  sig_buf << parity_thrift_str(1, sig.signature) unless sig.signature.to_s.empty?
  sig_buf << parity_thrift_str(2, sig.public_key_version) unless sig.public_key_version.to_s.empty?
  sig_buf << parity_thrift_str(3, sig.signature_version) unless sig.signature_version.to_s.empty?
  unless sig.third_party_app_signature.nil?
    app = sig.third_party_app_signature
    inner = +"".b
    inner << parity_thrift_str(1, app.client_application_id) unless app.client_application_id.to_s.empty?
    inner << parity_thrift_str(2, app.owner_user_id) unless app.owner_user_id.to_s.empty?
    inner << parity_thrift_str(3, app.signature)
    inner << parity_thrift_str(4, app.public_key_version)
    inner << parity_thrift_str(5, app.signature_version)
    inner << "\x00".b
    sig_buf << parity_thrift_struct(6, inner)
  end
  sig_buf << "\x00".b

  delivered = parity_thrift_str(1, seq) +
              parity_thrift_str(2, action.message_id) +
              parity_thrift_str(3, sender_id) +
              parity_thrift_str(4, conv_id) +
              parity_thrift_str(6, "1700000000000") +
              parity_thrift_struct(7, parity_b64_decode(action.encoded_message_event_detail)) +
              parity_thrift_struct(9, sig_buf) +
              "\x00".b
  Base64.strict_encode64(delivered)
end

def write_parity_bundle(out_path)
  alice = ChatXdk::Chat.new
  bob = ChatXdk::Chat.new
  app_owner = ChatXdk::Chat.new
  begin
    alice_reg = alice.generate_keypairs.public_key
    alice.set_identity(ChatXdk::SetIdentityParams.new(user_id: "1111", signing_key_version: "1"))
    alice.set_cache_keys(true)

    bob_reg = bob.generate_keypairs.public_key
    bob.set_identity(ChatXdk::SetIdentityParams.new(user_id: "2222", signing_key_version: "1"))
    bob.set_cache_keys(true)

    app_reg = app_owner.generate_keypairs.public_key
    app_owner.set_identity(
      ChatXdk::SetIdentityParams.new(user_id: "9999", signing_key_version: "1", client_app_id: PARITY_CLIENT_APP_ID)
    )
    app_owner.set_cache_keys(true)

    app_entry = {
      "client_app_id" => PARITY_CLIENT_APP_ID,
      "owner_id" => "9999",
      "public_key" => app_reg.public_key,
      "public_key_version" => "1",
      "signing_public_key" => app_reg.signing_public_key,
      "identity_public_key_signature" => app_reg.identity_public_key_signature
    }
    alice_rec = {
      "public_key_version" => "1",
      "public_key" => alice_reg.public_key,
      "signing_public_key" => alice_reg.signing_public_key,
      "identity_public_key_signature" => alice_reg.identity_public_key_signature,
      "connected_apps" => [app_entry]
    }
    bob_rec = {
      "public_key_version" => "1",
      "public_key" => bob_reg.public_key,
      "signing_public_key" => bob_reg.signing_public_key,
      "identity_public_key_signature" => bob_reg.identity_public_key_signature
    }
    app_rec = {
      "public_key_version" => "1",
      "public_key" => app_reg.public_key,
      "signing_public_key" => app_reg.signing_public_key,
      "identity_public_key_signature" => app_reg.identity_public_key_signature
    }
    roster = { "1111" => [alice_rec], "2222" => [bob_rec], "9999" => [app_rec] }
    alice.add_public_keys(roster)
    bob.add_public_keys(roster)
    app_owner.add_public_keys(roster)

    ck = alice.prepare_conversation_key_change(
      ChatXdk::ConversationKeyChangeParams.new(
        public_keys: [
          ChatXdk::PublicKeyInput.new(
            user_id: "1111",
            identity_public_key: alice_reg.public_key,
            public_key_version: "1",
            connected_apps: [ChatXdk::ConnectedApp.from_h(app_entry)]
          ),
          ChatXdk::PublicKeyInput.new(
            user_id: "2222",
            identity_public_key: bob_reg.public_key,
            public_key_version: "1"
          )
        ]
      )
    )
    ck_ver = ck.conversation_key_version
    ck_ev = parity_deliver_action(ck.action_signatures[0], "1111", "1111:2222", "90010")

    app_init = app_owner.decrypt_events(ChatXdk::DecryptEventsParams.new(events: [ck_ev]))
    if !app_init.errors.empty? || !app_init.conversation_keys.keys.key?(ck_ver)
      raise "Ruby app_owner failed initial CKCE decrypt: #{app_init.errors.inspect}"
    end

    direct_text = "Direct hello from ruby-ffi café"
    m1 = alice.encrypt_message(
      ChatXdk::EncryptMessageParams.new(
        conversation_id: "1111:2222",
        text: direct_text,
        quick_reply: ChatXdk::QuickReply.new(
          request: ChatXdk::QuickReplyRequest.new(
            options: ChatXdk::QuickReplyOptionsRequest.new(
              id: "qr-ruby",
              options: [ChatXdk::QuickReplyOption.new(id: "1", label: "Yes")]
            )
          )
        ),
        ctas: [ChatXdk::CallToAction.new(label: "Open", url: "https://x.com")]
      )
    )
    m1_ev = parity_deliver_send(m1.event_b64, "90011")
    r1 = alice.encrypt_reply(ChatXdk::EncryptReplyParams.new(conversation_id: "1111:2222", text: "Ruby reply", reply_to_event: m1_ev))
    r1_ev = parity_deliver_send(r1.event_b64, "90012")
    rx1 = alice.encrypt_add_reaction(ChatXdk::EncryptReactionParams.new(emoji: "🔥", target_event: m1_ev))
    rx1_ev = parity_deliver_send(rx1.event_b64, "90013")
    ed1 = alice.encrypt_edit(ChatXdk::EncryptEditParams.new(updated_text: "Edited from ruby", target_event: m1_ev))
    ed1_ev = parity_deliver_send(ed1.event_b64, "90014")
    fw1 = alice.encrypt_forward(ChatXdk::EncryptForwardParams.new(conversation_id: "1111:2222", forwarded_text: "Forwarded from ruby"))
    fw1_ev = parity_deliver_send(fw1.event_b64, "90015")
    rd1 = alice.prepare_mark_conversation_read(ChatXdk::MarkConversationReadParams.new(conversation_id: "1111:2222", seen_until_sequence_id: "90011", seen_at_msec: 1_700_000_001_000))
    rd1_ev = parity_deliver_action(rd1.action_signatures[0], "1111", "1111:2222", "90016")
    ar1 = alice.prepare_conversation_archive(ChatXdk::ConversationArchiveParams.new(conversation_id: "1111:2222", archived: true))
    ar1_ev = parity_deliver_action(ar1.action_signatures[0], "1111", "1111:2222", "90017")
    mu1 = alice.prepare_conversation_mute(ChatXdk::ConversationMuteParams.new(conversation_id: "1111:2222", muted: true))
    mu1_ev = parity_deliver_action(mu1.action_signatures[0], "1111", "1111:1111", "90018")
    tt1 = alice.prepare_message_ttl_change(ChatXdk::MessageTtlChangeParams.new(conversation_id: "1111:2222", ttl_msec: 60_000))
    tt1_ev = parity_deliver_action(tt1.action_signatures[0], "1111", "1111:2222", "90019")
    sc1 = alice.prepare_screen_capture(ChatXdk::ScreenCaptureParams.new(conversation_id: "1111:2222", change: ChatXdk::ScreenCaptureChange::BLOCKING_ENABLED))
    sc1_ev = parity_deliver_action(sc1.action_signatures[0], "1111", "1111:2222", "90020")
    dl1 = alice.prepare_message_delete(ChatXdk::MessageDeleteParams.new(conversation_id: "1111:2222", sequence_ids: ["90011"], delete_for_all: false))
    dl1_ev = parity_deliver_action(dl1.action_signatures[0], "1111", "1111:2222", "90021")

    app_text = "Connected-app hello from ruby-ffi"
    am1 = app_owner.encrypt_message(ChatXdk::EncryptMessageParams.new(conversation_id: "1111:2222", text: app_text))
    am1_ev = parity_deliver_send(am1.event_b64, "90030")
    ar_app = app_owner.encrypt_reply(ChatXdk::EncryptReplyParams.new(conversation_id: "1111:2222", text: "Connected-app reply", reply_to_event: am1_ev))
    ar_app_ev = parity_deliver_send(ar_app.event_b64, "90031")
    ard = app_owner.prepare_mark_conversation_read(ChatXdk::MarkConversationReadParams.new(conversation_id: "1111:2222", seen_until_sequence_id: "90030", seen_at_msec: 1_700_000_002_000))
    ard_ev = parity_deliver_action(ard.action_signatures[0], "1111", "1111:2222", "90032")

    media_pt = Array.new(2048) { |i| (i * 23 + 5) & 0xFF }.pack("C*")
    mhk = "ruby-interop-media-1"
    mm = alice.encrypt_message(
      ChatXdk::EncryptMessageParams.new(
        conversation_id: "1111:2222",
        text: "ruby media",
        attachments: [
          ChatXdk::AttachmentDescriptor.new(
            attachment_type: "media",
            media_hash_key: mhk,
            width: 100,
            height: 100,
            filesize_bytes: ChatXdk.encrypted_file_size(media_pt.bytesize),
            filename: "ruby.bin",
            media_type: 5,
            plaintext_sha256: Base64.strict_encode64(Digest::SHA256.digest(media_pt))
          )
        ]
      )
    )
    mm_ev = parity_deliver_send(mm.event_b64, "90040")
    media_enc = alice.encrypt_file(ChatXdk::EncryptFileParams.new(file: media_pt, event_b64: mm.event_b64, media_hash_key: mhk))
    standalone_key = ("\x5A".b * 32)
    standalone_enc = alice.encrypt_file_with_key(ChatXdk::EncryptFileWithKeyParams.new(file: media_pt, key: standalone_key))

    gid = "g77777"
    gc = alice.prepare_group_create(
      ChatXdk::GroupCreateParams.new(
        conversation_id: gid,
        member_ids: ["1111", "2222"],
        admin_ids: ["1111"],
        public_keys: [
          ChatXdk::PublicKeyInput.new(user_id: "1111", identity_public_key: alice_reg.public_key, public_key_version: "1"),
          ChatXdk::PublicKeyInput.new(user_id: "2222", identity_public_key: bob_reg.public_key, public_key_version: "1")
        ],
        title: "Ruby Group"
      )
    )
    g_events = gc.action_signatures.each_with_index.map do |a, idx|
      parity_deliver_action(a, "1111", gid, (91_000 + idx).to_s)
    end
    g_text = "Group hello from ruby-ffi"
    gm = alice.encrypt_message(ChatXdk::EncryptMessageParams.new(conversation_id: gid, text: g_text))
    g_events << parity_deliver_send(gm.event_b64, "91010")

    got_invalid = false
    begin
      alice.set_identity(ChatXdk::SetIdentityParams.new(user_id: "not-numeric", signing_key_version: "1"))
    rescue ChatXdk::InvalidInputError
      got_invalid = true
    end
    raise "Expected InvalidInputError on non-numeric user_id" unless got_invalid

    signed_payload = "chat-xdk-ruby-parity-payload-v1"
    sig = alice.sign(signed_payload)

    bob_entry = ck.conversation_participant_keys.find { |k| k.user_id == "2222" }
    raise "Missing Bob participant key" if bob_entry.nil?
    ecies_pt = bob.decrypt_conversation_key(bob_entry.encrypted_conversation_key)

    bundle = {
      "producer" => "ruby-ffi",
      "v1_send" => true,
      "alice_id" => "1111",
      "bob_id" => "2222",
      "app_owner_id" => "9999",
      "client_app_id" => PARITY_CLIENT_APP_ID,
      "key_version" => "1",
      "alice_private_keys_b64" => Base64.strict_encode64(alice.export_keys),
      "bob_private_keys_b64" => Base64.strict_encode64(bob.export_keys),
      "app_owner_private_keys_b64" => Base64.strict_encode64(app_owner.export_keys),
      "alice_public_key_record" => alice_rec,
      "bob_public_key_record" => bob_rec,
      "app_owner_public_key_record" => app_rec,
      "conversation_id" => "1111:2222",
      "conversation_key_version" => ck_ver,
      "conversation_key_b64" => Base64.strict_encode64(ecies_pt),
      "ckce_event_b64" => ck_ev,
      "direct_events" => [m1_ev, r1_ev, rx1_ev, ed1_ev, fw1_ev, rd1_ev, ar1_ev, mu1_ev, tt1_ev, sc1_ev, dl1_ev],
      "direct_expected_text" => direct_text,
      "connected_app_events" => [am1_ev, ar_app_ev, ard_ev],
      "connected_app_expected_text" => app_text,
      "media_event_b64" => mm_ev,
      "media_hash_key" => mhk,
      "media_plaintext_b64" => Base64.strict_encode64(media_pt),
      "media_encrypted_b64" => Base64.strict_encode64(media_enc),
      "standalone_key_b64" => Base64.strict_encode64(standalone_key),
      "standalone_encrypted_b64" => Base64.strict_encode64(standalone_enc),
      "group_id" => gid,
      "group_events" => g_events,
      "group_expected_text" => g_text,
      "ecies_plaintext_b64" => Base64.strict_encode64(ecies_pt),
      "ecies_ciphertext_for_bob_b64" => bob_entry.encrypted_conversation_key,
      "secretbox_plaintext_b64" => Base64.strict_encode64("ruby-placeholder"),
      "secretbox_ciphertext_b64" => "",
      "signed_payload_utf8" => signed_payload,
      "alice_signature_b64" => Base64.strict_encode64(sig)
    }

    File.write(out_path, JSON.pretty_generate(bundle))
    puts "Ruby wrote parity bundle to #{out_path}"
  ensure
    alice.close
    bob.close
    app_owner.close
  end
end

def verify_parity_bundle(in_path)
  b = JSON.parse(File.read(in_path))
  roster = {
    b["alice_id"].to_s => [b["alice_public_key_record"]],
    b["bob_id"].to_s => [b["bob_public_key_record"]],
    b["app_owner_id"].to_s => [b["app_owner_public_key_record"]]
  }

  bob = ChatXdk::Chat.new
  app = ChatXdk::Chat.new
  fresh = ChatXdk::Chat.new
  begin
    bob.import_keys(ChatXdk::ImportKeysParams.new(keys: parity_b64_decode(b["bob_private_keys_b64"]), signing_key_version: b["key_version"].to_s))
    bob.set_identity(ChatXdk::SetIdentityParams.new(user_id: b["bob_id"].to_s, signing_key_version: b["key_version"].to_s))
    bob.set_cache_keys(true)
    bob.add_public_keys(roster)

    events = [b["ckce_event_b64"].to_s] + b["direct_events"] + b["connected_app_events"] + [b["media_event_b64"].to_s]
    res = bob.decrypt_events(ChatXdk::DecryptEventsParams.new(events: events))
    raise "Ruby Bob failed decrypting #{b['producer']}: #{res.errors.inspect}" unless res.errors.empty?

    keys_map = res.conversation_keys.keys
    expected_key = parity_b64_decode(b["conversation_key_b64"])
    unless keys_map[b["conversation_key_version"].to_s] == expected_key
      raise "Ruby conversation key mismatch for #{b['producer']}"
    end

    texts = res.events.filter_map do |item|
      ev = item.event
      ev.dig("content", "text") if ev["type"] == "Message" && ev["verified"]
    end
    raise "Missing direct text from #{b['producer']}" unless texts.include?(b["direct_expected_text"])
    raise "Missing connected-app text from #{b['producer']}" unless texts.include?(b["connected_app_expected_text"])

    media_pt = parity_b64_decode(b["media_plaintext_b64"])
    dec_media = bob.decrypt_file(
      ChatXdk::DecryptFileParams.new(
        encrypted: parity_b64_decode(b["media_encrypted_b64"]),
        event_b64: b["media_event_b64"].to_s,
        media_hash_key: b["media_hash_key"].to_s,
        conversation_keys: keys_map
      )
    )
    raise "Media decrypt mismatch from #{b['producer']}" unless dec_media == media_pt

    dec_standalone = bob.decrypt_file_with_key(
      ChatXdk::DecryptFileWithKeyParams.new(
        encrypted: parity_b64_decode(b["standalone_encrypted_b64"]),
        key: parity_b64_decode(b["standalone_key_b64"])
      )
    )
    raise "Standalone file decrypt mismatch from #{b['producer']}" unless dec_standalone == media_pt

    gres = bob.decrypt_events(ChatXdk::DecryptEventsParams.new(events: b["group_events"]))
    raise "Ruby group errors for #{b['producer']}: #{gres.errors.inspect}" unless gres.errors.empty?
    gtexts = gres.events.filter_map { |item| item.event.dig("content", "text") if item.event["type"] == "Message" }
    raise "Missing group text from #{b['producer']}" unless gtexts.include?(b["group_expected_text"])

    app.import_keys(ChatXdk::ImportKeysParams.new(keys: parity_b64_decode(b["app_owner_private_keys_b64"]), signing_key_version: b["key_version"].to_s))
    app.set_identity(ChatXdk::SetIdentityParams.new(user_id: b["app_owner_id"].to_s, signing_key_version: b["key_version"].to_s, client_app_id: b["client_app_id"].to_s))
    app.set_cache_keys(true)
    app.add_public_keys(roster)
    app_res = app.decrypt_events(ChatXdk::DecryptEventsParams.new(events: [b["ckce_event_b64"].to_s, b["direct_events"][0].to_s]))
    raise "Ruby connected-app errors for #{b['producer']}: #{app_res.errors.inspect}" unless app_res.errors.empty?

    threw_verify = false
    begin
      fresh.decrypt_event(ChatXdk::DecryptEventParams.new(event_b64: b["direct_events"][0].to_s, conversation_keys: keys_map))
    rescue ChatXdk::VerificationError
      threw_verify = true
    end
    raise "Expected VerificationError without signing keys" unless threw_verify

    sig_ok = bob.verify(
      b["alice_public_key_record"]["signing_public_key"].to_s,
      parity_b64_decode(b["alice_signature_b64"]),
      b["signed_payload_utf8"].to_s
    )
    raise "Signature verify failed for #{b['producer']}" unless sig_ok

    puts "Ruby verified bundle from '#{b['producer']}' cleanly"
  ensure
    bob.close
    app.close
    fresh.close
  end
end

def run_live_worker
  chats = {}
  next_id = 1
  $stdout.sync = true

  $stdin.each_line do |line|
    line = line.strip
    next if line.empty?

    begin
      req = JSON.parse(line)
      op = req["op"]
      result =
        case op
        when "create_chat"
          cid = "c#{next_id}"
          next_id += 1
          chat = ChatXdk::Chat.new
          chat.set_reject_unverified(req.key?("reject_unverified") ? !!req["reject_unverified"] : true)
          chat.set_cache_keys(true)
          gen_pk = nil
          if req["private_keys_b64"]
            chat.import_keys(ChatXdk::ImportKeysParams.new(
              keys: parity_b64_decode(req["private_keys_b64"]),
              signing_key_version: req["key_version"].to_s
            ))
          else
            reg = chat.generate_keypairs.public_key
            gen_pk = {
              "public_key" => reg.public_key,
              "signing_public_key" => reg.signing_public_key,
              "identity_public_key_signature" => reg.identity_public_key_signature
            }
          end
          chat.set_identity(ChatXdk::SetIdentityParams.new(
            user_id: req["user_id"].to_s,
            signing_key_version: req["key_version"].to_s,
            client_app_id: req["client_app_id"]
          ))
          chat.add_public_keys(req["public_keys"]) if req["public_keys"] && !req["public_keys"].empty?
          chats[cid] = chat
          { "chat_id" => cid, "generated_public_key" => gen_pk }
        when "close_chat"
          c = chats.delete(req["chat_id"])
          c&.close
          {}
        when "add_public_keys"
          chats.fetch(req["chat_id"]).add_public_keys(req["public_keys"])
          {}
        when "encrypted_file_size"
          { "encrypted_size" => ChatXdk.encrypted_file_size(req["plaintext_size"].to_i) }
        when "prepare_conversation_key_change"
          c = chats.fetch(req["chat_id"])
          p = c.prepare_conversation_key_change(ChatXdk::ConversationKeyChangeParams.new(
            conversation_id: req["conversation_id"],
            member_ids: req["member_ids"],
            sender_id: req["sender_id"]
          ))
          {
            "request_body" => p.request_body,
            "conversation_key_b64" => Base64.strict_encode64(p.conversation_key),
            "conversation_key_version" => p.conversation_key_version
          }
        when "encrypt_message"
          c = chats.fetch(req["chat_id"])
          atts = nil
          if req["attachments"]
            atts = req["attachments"].map do |a|
              ChatXdk::AttachmentDescriptor.new(
                attachment_type: a["attachment_type"],
                media_hash_key: a["media_hash_key"],
                width: a["width"],
                height: a["height"],
                filesize_bytes: a["filesize_bytes"],
                filename: a["filename"],
                media_type: a["media_type"],
                plaintext_sha256: a["plaintext_sha256"]
              )
            end
          end
          p = c.encrypt_message(ChatXdk::EncryptMessageParams.new(
            conversation_id: req["conversation_id"],
            text: req["text"],
            sender_id: req["sender_id"],
            attachments: atts,
            conversation_key: req["conversation_key_b64"] ? parity_b64_decode(req["conversation_key_b64"]) : nil,
            conversation_key_version: req["conversation_key_version"]
          ))
          { "request_body" => p.request_body, "event_b64" => p.event_b64 }
        when "encrypt_file"
          c = chats.fetch(req["chat_id"])
          enc = c.encrypt_file(ChatXdk::EncryptFileParams.new(
            file: parity_b64_decode(req["plaintext_b64"]),
            event_b64: req["event_b64"],
            media_hash_key: req["media_hash_key"]
          ))
          { "ciphertext_b64" => Base64.strict_encode64(enc) }
        when "decrypt_file"
          c = chats.fetch(req["chat_id"])
          ckm = {}
          (req["conversation_keys"] || {}).each { |k, v| ckm[k.to_s] = parity_b64_decode(v) }
          dec = c.decrypt_file(ChatXdk::DecryptFileParams.new(
            encrypted: parity_b64_decode(req["ciphertext_b64"]),
            event_b64: req["event_b64"],
            media_hash_key: req["media_hash_key"],
            conversation_keys: ckm
          ))
          { "plaintext_b64" => Base64.strict_encode64(dec) }
        when "encrypt_reply"
          c = chats.fetch(req["chat_id"])
          p = c.encrypt_reply(ChatXdk::EncryptReplyParams.new(
            conversation_id: req["conversation_id"],
            text: req["text"],
            reply_to_event: req["reply_to_event"]
          ))
          { "request_body" => p.request_body }
        when "encrypt_reaction"
          c = chats.fetch(req["chat_id"])
          rp = ChatXdk::EncryptReactionParams.new(emoji: req["emoji"], target_event: req["target_event"])
          p = req["add"] ? c.encrypt_add_reaction(rp) : c.encrypt_remove_reaction(rp)
          { "request_body" => p.request_body }
        when "encrypt_edit"
          c = chats.fetch(req["chat_id"])
          p = c.encrypt_edit(ChatXdk::EncryptEditParams.new(updated_text: req["text"], target_event: req["target_event"]))
          { "request_body" => p.request_body }
        when "prepare_message_delete"
          c = chats.fetch(req["chat_id"])
          p = c.prepare_message_delete(ChatXdk::MessageDeleteParams.new(
            conversation_id: req["conversation_id"],
            sequence_ids: req["sequence_ids"],
            delete_for_all: !!req["delete_for_all"],
            sender_id: req["sender_id"]
          ))
          { "request_body" => p.request_body }
        when "prepare_conversation_archive"
          c = chats.fetch(req["chat_id"])
          p = c.prepare_conversation_archive(ChatXdk::ConversationArchiveParams.new(
            conversation_id: req["conversation_id"],
            archived: !!req["archived"],
            sender_id: req["sender_id"]
          ))
          { "request_body" => p.request_body }
        when "prepare_message_ttl_change"
          c = chats.fetch(req["chat_id"])
          p = c.prepare_message_ttl_change(ChatXdk::MessageTtlChangeParams.new(
            conversation_id: req["conversation_id"],
            ttl_msec: req["ttl_msec"].to_i,
            sender_id: req["sender_id"]
          ))
          { "request_body" => p.request_body }
        when "prepare_message_ttl_remove"
          c = chats.fetch(req["chat_id"])
          p = c.prepare_message_ttl_remove(ChatXdk::MessageTtlRemoveParams.new(
            conversation_id: req["conversation_id"],
            sender_id: req["sender_id"]
          ))
          { "request_body" => p.request_body }
        when "prepare_screen_capture"
          c = chats.fetch(req["chat_id"])
          p = c.prepare_screen_capture(ChatXdk::ScreenCaptureParams.new(
            conversation_id: req["conversation_id"],
            change: req["change"],
            sender_id: req["sender_id"]
          ))
          { "request_body" => p.request_body }
        when "prepare_conversation_mute"
          c = chats.fetch(req["chat_id"])
          p = c.prepare_conversation_mute(ChatXdk::ConversationMuteParams.new(
            conversation_id: req["conversation_id"],
            muted: !!req["muted"],
            sender_id: req["sender_id"]
          ))
          { "request_body" => p.request_body }
        when "prepare_mark_conversation_read"
          c = chats.fetch(req["chat_id"])
          p = c.prepare_mark_conversation_read(ChatXdk::MarkConversationReadParams.new(
            conversation_id: req["conversation_id"],
            seen_until_sequence_id: req["seen_until_sequence_id"],
            sender_id: req["sender_id"]
          ))
          { "request_body" => p.request_body }
        when "prepare_conversation_delete"
          c = chats.fetch(req["chat_id"])
          p = c.prepare_conversation_delete(ChatXdk::ConversationDeleteParams.new(
            conversation_id: req["conversation_id"],
            sender_id: req["sender_id"]
          ))
          { "request_body" => p.request_body }
        when "prepare_group_create"
          c = chats.fetch(req["chat_id"])
          p = c.prepare_group_create(ChatXdk::GroupCreateParams.new(
            conversation_id: req["conversation_id"],
            member_ids: req["member_ids"],
            admin_ids: req["admin_ids"],
            title: req["title"],
            sender_id: req["sender_id"]
          ))
          {
            "request_body" => p.request_body,
            "conversation_key_b64" => Base64.strict_encode64(p.conversation_key),
            "conversation_key_version" => p.conversation_key_version
          }
        when "prepare_group_title_change"
          c = chats.fetch(req["chat_id"])
          p = c.prepare_group_title_change(ChatXdk::GroupTitleChangeParams.new(
            conversation_id: req["conversation_id"],
            new_title: req["new_title"],
            sender_id: req["sender_id"],
            conversation_key: req["conversation_key_b64"] ? parity_b64_decode(req["conversation_key_b64"]) : nil,
            conversation_key_version: req["conversation_key_version"]
          ))
          { "request_body" => p.request_body }
        when "prepare_group_description_change"
          c = chats.fetch(req["chat_id"])
          p = c.prepare_group_description_change(ChatXdk::GroupDescriptionChangeParams.new(
            conversation_id: req["conversation_id"],
            new_description: req["new_description"],
            sender_id: req["sender_id"],
            conversation_key: req["conversation_key_b64"] ? parity_b64_decode(req["conversation_key_b64"]) : nil,
            conversation_key_version: req["conversation_key_version"]
          ))
          { "request_body" => p.request_body }
        when "prepare_group_admins_add"
          c = chats.fetch(req["chat_id"])
          p = c.prepare_group_admins_add(ChatXdk::GroupAdminsAddParams.new(
            conversation_id: req["conversation_id"],
            user_ids: req["user_ids"],
            sender_id: req["sender_id"]
          ))
          { "request_body" => p.request_body }
        when "prepare_group_admins_remove"
          c = chats.fetch(req["chat_id"])
          p = c.prepare_group_admins_remove(ChatXdk::GroupAdminsRemoveParams.new(
            conversation_id: req["conversation_id"],
            user_ids: req["user_ids"],
            sender_id: req["sender_id"]
          ))
          { "request_body" => p.request_body }
        when "prepare_group_invite_enable"
          c = chats.fetch(req["chat_id"])
          p = c.prepare_group_invite_enable(ChatXdk::GroupInviteEnableParams.new(
            conversation_id: req["conversation_id"],
            invite_url: req["invite_url"],
            sender_id: req["sender_id"]
          ))
          { "request_body" => p.request_body }
        when "prepare_group_invite_disable"
          c = chats.fetch(req["chat_id"])
          p = c.prepare_group_invite_disable(ChatXdk::GroupInviteDisableParams.new(
            conversation_id: req["conversation_id"],
            sender_id: req["sender_id"]
          ))
          { "request_body" => p.request_body }
        when "prepare_group_members_remove"
          c = chats.fetch(req["chat_id"])
          p = c.prepare_group_members_remove(ChatXdk::GroupMembersRemoveParams.new(
            conversation_id: req["conversation_id"],
            user_ids: req["user_ids"],
            remaining_member_ids: req["remaining_member_ids"],
            title: req["title"],
            description: req["description"],
            sender_id: req["sender_id"]
          ))
          {
            "request_body" => p.request_body,
            "conversation_key_b64" => Base64.strict_encode64(p.conversation_key),
            "conversation_key_version" => p.conversation_key_version
          }
        when "prepare_group_members_change"
          c = chats.fetch(req["chat_id"])
          p = c.prepare_group_members_change(ChatXdk::GroupMembersChangeParams.new(
            conversation_id: req["conversation_id"],
            new_member_ids: req["new_member_ids"],
            current_member_ids: req["current_member_ids"],
            current_admin_ids: req["current_admin_ids"],
            current_pending_member_ids: req["current_pending_member_ids"],
            current_title: req["current_title"],
            current_description: req["current_description"],
            sender_id: req["sender_id"]
          ))
          {
            "request_body" => p.request_body,
            "conversation_key_b64" => Base64.strict_encode64(p.conversation_key),
            "conversation_key_version" => p.conversation_key_version
          }
        when "prepare_group_leave"
          c = chats.fetch(req["chat_id"])
          p = c.prepare_group_leave(ChatXdk::GroupLeaveParams.new(
            conversation_id: req["conversation_id"],
            sender_id: req["sender_id"]
          ))
          { "request_body" => p.request_body }
        when "decrypt_events"
          c = chats.fetch(req["chat_id"])
          res = c.decrypt_events(ChatXdk::DecryptEventsParams.new(events: req["events"]))
          keys_b64 = {}
          res.conversation_keys.keys.each { |k, v| keys_b64[k.to_s] = Base64.strict_encode64(v) }
          unv = {}
          res.unverified_key_changes.each { |k, v| unv[k.to_s] = v.respond_to?(:to_h) ? v.to_h : v }
          undec = {}
          res.undecryptable_key_changes.each { |k, v| undec[k.to_s] = v.respond_to?(:to_h) ? v.to_h : v }
          {
            "events" => res.events.map { |e| { "event" => e.event, "original_b64" => e.original_b64 } },
            "conversation_keys" => { "keys" => keys_b64 },
            "unverified_key_changes" => unv,
            "undecryptable_key_changes" => undec,
            "errors" => res.errors
          }
        when "decrypt_event_strict"
          fresh = ChatXdk::Chat.new
          begin
            fresh.set_reject_unverified(true)
            ckm = {}
            (req["conversation_keys"] || {}).each { |k, v| ckm[k.to_s] = parity_b64_decode(v) }
            rejected = false
            err_msg = nil
            begin
              fresh.decrypt_event(ChatXdk::DecryptEventParams.new(event_b64: req["event_b64"], conversation_keys: ckm.empty? ? nil : ckm))
            rescue ChatXdk::VerificationError => e
              rejected = true
              err_msg = e.message
            end
            { "rejected" => rejected, "error" => err_msg }
          ensure
            fresh.close
          end
        else
          raise "Unknown op: #{op}"
        end
      puts JSON.generate({ "ok" => true, "result" => result })
    rescue StandardError => e
      puts JSON.generate({ "ok" => false, "error" => "#{e.class}: #{e.message}" })
    end
  end
ensure
  chats.each_value(&:close)
end

if ARGV.length == 1 && ARGV[0] == "live-worker"
  run_live_worker
elsif ARGV.length == 2 && ARGV[0] == "write"
  write_parity_bundle(ARGV[1])
elsif ARGV.length == 2 && ARGV[0] == "verify"
  verify_parity_bundle(ARGV[1])
else
  warn "Usage: ruby_parity.rb <write|verify> <path> | live-worker"
  exit 2
end
