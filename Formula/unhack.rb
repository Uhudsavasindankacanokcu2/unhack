class Unhack < Formula
  desc "Static, dependency, and local HTTP security verifier with signed proof-of-fix receipts"
  homepage "https://github.com/Uhudsavasindankacanokcu2/unhack"
  version "1.2.0"
  license "MIT"

  on_macos do
    on_arm do
      url "https://github.com/Uhudsavasindankacanokcu2/unhack/releases/download/v#{version}/unhack_#{version}_darwin_arm64.tar.gz"
      sha256 "1eb32b6035b3330b6bdfd6bd72b5b50fabd1524fb96246d1df4a3c6337140cdf"
    end
    on_intel do
      url "https://github.com/Uhudsavasindankacanokcu2/unhack/releases/download/v#{version}/unhack_#{version}_darwin_amd64.tar.gz"
      sha256 "4e00fe3c4ab6bf52d1bcdadd242c92368a09304dd9ab7086b0f08257aee806a6"
    end
  end

  on_linux do
    on_arm do
      url "https://github.com/Uhudsavasindankacanokcu2/unhack/releases/download/v#{version}/unhack_#{version}_linux_arm64.tar.gz"
      sha256 "223f8745994b8b653926db83574db726bb5d67b2632605316966321871a3026d"
    end
    on_intel do
      url "https://github.com/Uhudsavasindankacanokcu2/unhack/releases/download/v#{version}/unhack_#{version}_linux_amd64.tar.gz"
      sha256 "c1718070cbc834484037e9ca303e30a19abeac048fa7c349690b3d82f2e59726"
    end
  end

  def install
    bin.install "unhack"
  end

  test do
    assert_match "VERIFIED_FIXED", shell_output("#{bin}/unhack test")
  end
end
