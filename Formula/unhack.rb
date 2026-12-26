class Unhack < Formula
  desc "Verify what you ship and prove every fix with receipt-hashed security evidence"
  homepage "https://github.com/Uhudsavasindankacanokcu2/unhack"
  version "1.0.0"
  license "MIT"

  on_macos do
    on_arm do
      url "https://github.com/Uhudsavasindankacanokcu2/unhack/releases/download/v#{version}/unhack_#{version}_darwin_arm64.tar.gz"
      sha256 "REPLACE_AFTER_RELEASE"
    end
    on_intel do
      url "https://github.com/Uhudsavasindankacanokcu2/unhack/releases/download/v#{version}/unhack_#{version}_darwin_amd64.tar.gz"
      sha256 "REPLACE_AFTER_RELEASE"
    end
  end

  on_linux do
    on_arm do
      url "https://github.com/Uhudsavasindankacanokcu2/unhack/releases/download/v#{version}/unhack_#{version}_linux_arm64.tar.gz"
      sha256 "REPLACE_AFTER_RELEASE"
    end
    on_intel do
      url "https://github.com/Uhudsavasindankacanokcu2/unhack/releases/download/v#{version}/unhack_#{version}_linux_amd64.tar.gz"
      sha256 "REPLACE_AFTER_RELEASE"
    end
  end

  def install
    bin.install "unhack"
  end

  test do
    assert_match "VERIFIED_FIXED", shell_output("#{bin}/unhack test")
  end
end
