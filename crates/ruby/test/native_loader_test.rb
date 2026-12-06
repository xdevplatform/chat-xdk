# frozen_string_literal: true

require_relative "test_helper"

class NativeLoaderTest < Minitest::Test
  def loader
    ChatXdk.const_get(:NativeLoader, false)
  end

  def test_detect_rid_all_supported_platforms
    assert_equal "osx-arm64", loader.detect_rid("darwin23.0.0", "arm64")
    assert_equal "osx-arm64", loader.detect_rid("darwin24", "aarch64")
    assert_equal "osx-x64", loader.detect_rid("darwin23.0.0", "x86_64")
    assert_equal "linux-x64", loader.detect_rid("linux-gnu", "x86_64")
    assert_equal "linux-arm64", loader.detect_rid("linux-gnu", "aarch64")
    assert_equal "win-x64", loader.detect_rid("mingw32", "x64")
    assert_equal "win-x64", loader.detect_rid("mswin64", "x86_64")
    assert_nil loader.detect_rid("freebsd14", "x86_64")
    assert_nil loader.detect_rid("linux-gnu", "riscv64")
  end

  def test_library_file_name
    assert_equal "libchat_xdk_ffi.dylib", loader.library_file_name("osx-arm64")
    assert_equal "libchat_xdk_ffi.dylib", loader.library_file_name("osx-x64")
    assert_equal "libchat_xdk_ffi.so", loader.library_file_name("linux-x64")
    assert_equal "libchat_xdk_ffi.so", loader.library_file_name("linux-arm64")
    assert_equal "chat_xdk_ffi.dll", loader.library_file_name("win-x64")
    assert_raises(ArgumentError) { loader.library_file_name("unsupported-rid") }
  end
end
