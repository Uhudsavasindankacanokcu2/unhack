class Unhack < Formula
  desc "Static, dependency, and local HTTP security verifier with signed proof-of-fix receipts"
  homepage "https://github.com/Uhudsavasindankacanokcu2/unhack"
  version "1.4.0"
  license "MIT"

  on_macos do
    on_arm do
      url "https://github.com/Uhudsavasindankacanokcu2/unhack/releases/download/v#{version}/unhack_#{version}_darwin_arm64.tar.gz"
      sha256 "9413a80a896a63340ee6263a76fdd2f9696bf39e4229d0ef62f8b42bea90c178"
    end
    on_intel do
      url "https://github.com/Uhudsavasindankacanokcu2/unhack/releases/download/v#{version}/unhack_#{version}_darwin_amd64.tar.gz"
      sha256 "53bc57dfda5c7ea63464d2c60489eea2be62ba232ab0059d49debd2081f0af24"
    end
  end

  on_linux do
    on_arm do
      url "https://github.com/Uhudsavasindankacanokcu2/unhack/releases/download/v#{version}/unhack_#{version}_linux_arm64.tar.gz"
      sha256 "b26efa880f3e5bbb98de9d5346fc19130faa24b956324b8393d3164a3bab0ff1"
    end
    on_intel do
      url "https://github.com/Uhudsavasindankacanokcu2/unhack/releases/download/v#{version}/unhack_#{version}_linux_amd64.tar.gz"
      sha256 "79a9f28755192ef1fe7ca13b7853606716488c28533a2aca7edd3549360e5e46"
    end
  end

  def install
    bin.install "unhack"
  end

  test do
    assert_match "VERIFIED_FIXED", shell_output("#{bin}/unhack test")
  end
end
