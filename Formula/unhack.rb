class Unhack < Formula
  desc "Static, dependency, and local HTTP security verifier with signed proof-of-fix receipts"
  homepage "https://github.com/Uhudsavasindankacanokcu2/unhack"
  version "1.3.0"
  license "MIT"

  on_macos do
    on_arm do
      url "https://github.com/Uhudsavasindankacanokcu2/unhack/releases/download/v#{version}/unhack_#{version}_darwin_arm64.tar.gz"
      sha256 "48a8a6c583fc81a714dba0313cbfe07cbcc8a795c5716a5c9cec8a1d4bbeee90"
    end
    on_intel do
      url "https://github.com/Uhudsavasindankacanokcu2/unhack/releases/download/v#{version}/unhack_#{version}_darwin_amd64.tar.gz"
      sha256 "8a8727e6333e2c944b31107757670a64fc7541d2f1dc4699f4fc7913e36bed40"
    end
  end

  on_linux do
    on_arm do
      url "https://github.com/Uhudsavasindankacanokcu2/unhack/releases/download/v#{version}/unhack_#{version}_linux_arm64.tar.gz"
      sha256 "098e76ff0d90f6669f6acc8b24cd6ccf787a4cf34994f0fceabc2ecd4da19323"
    end
    on_intel do
      url "https://github.com/Uhudsavasindankacanokcu2/unhack/releases/download/v#{version}/unhack_#{version}_linux_amd64.tar.gz"
      sha256 "778f2bb75466e29fddd06679388414083093d10baa3f876492490c65ce7314c4"
    end
  end

  def install
    bin.install "unhack"
  end

  test do
    assert_match "VERIFIED_FIXED", shell_output("#{bin}/unhack test")
  end
end
