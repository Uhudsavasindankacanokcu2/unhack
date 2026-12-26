class Unhack < Formula
  desc "Verify what you ship and prove every fix with receipt-hashed security evidence"
  homepage "https://github.com/Uhudsavasindankacanokcu2/unhack"
  version "1.0.0"
  license "MIT"

  on_macos do
    on_arm do
      url "https://github.com/Uhudsavasindankacanokcu2/unhack/releases/download/v#{version}/unhack_#{version}_darwin_arm64.tar.gz"
      sha256 "d4ec0353a49bbc50f08ade2bfea9d3c21f8234993a050c8e29190948535faa9d"
    end
    on_intel do
      url "https://github.com/Uhudsavasindankacanokcu2/unhack/releases/download/v#{version}/unhack_#{version}_darwin_amd64.tar.gz"
      sha256 "73d26fd445eb2f78a5c1b3bf679634a76ebb4ac37204cd99124f36f13a544801"
    end
  end

  on_linux do
    on_arm do
      url "https://github.com/Uhudsavasindankacanokcu2/unhack/releases/download/v#{version}/unhack_#{version}_linux_arm64.tar.gz"
      sha256 "404063b395d3b97885300e28608aba3592925f86086af3054df188d63e1567d4"
    end
    on_intel do
      url "https://github.com/Uhudsavasindankacanokcu2/unhack/releases/download/v#{version}/unhack_#{version}_linux_amd64.tar.gz"
      sha256 "d132d294a087bed3929f76bf82d009574c6f7003481772d2330c678e7464562f"
    end
  end

  def install
    bin.install "unhack"
  end

  test do
    assert_match "VERIFIED_FIXED", shell_output("#{bin}/unhack test")
  end
end
