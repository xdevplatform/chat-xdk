# frozen_string_literal: true

require_relative "lib/chat_xdk/version"

Gem::Specification.new do |spec|
  spec.name = "chat_xdk"
  spec.version = ChatXdk::VERSION
  spec.authors = ["X Developer Platform"]
  spec.summary = "X Chat SDK - encryption for X Direct Messages (Ruby bindings)"
  spec.description = <<~DESC.strip
    Ruby bindings for the X Chat encryption SDK (chat-xdk). Wraps the native
    chat_xdk_ffi shared library via Ruby FFI for end-to-end encrypted X Direct
    Messages: key generation, Juicebox key recovery, message/file encryption
    and decryption, and signed group/conversation actions.
  DESC
  spec.homepage = "https://github.com/xdevplatform/chat-xdk"
  spec.license = "MIT"
  spec.required_ruby_version = ">= 3.0"

  spec.metadata = {
    "source_code_uri" => "https://github.com/xdevplatform/chat-xdk",
    "changelog_uri" => "https://github.com/xdevplatform/chat-xdk/blob/main/CHANGELOG.md",
    "documentation_uri" => "https://github.com/xdevplatform/chat-xdk/blob/main/docs/API.md",
    "bug_tracker_uri" => "https://github.com/xdevplatform/chat-xdk/issues"
  }

  # Set CHAT_XDK_GEM_PLATFORM during release packaging to build a
  # platform-specific gem that bundles only that target's cdylib.
  gem_platform = ENV["CHAT_XDK_GEM_PLATFORM"]
  spec.platform = gem_platform if gem_platform && !gem_platform.empty?

  files = Dir.glob("lib/**/*.rb") + Dir.glob("lib/chat_xdk/native/**/*").select { |p| File.file?(p) }
  %w[README.md LICENSE THIRD_PARTY_NOTICES.md].each do |extra|
    files << extra if File.file?(extra)
  end
  spec.files = files.uniq.sort
  spec.require_paths = ["lib"]

  spec.add_dependency "ffi", "~> 1.15"
end
