class Unhack < Formula
  desc "Static, dependency, and local HTTP security verifier with signed proof-of-fix receipts"
  homepage "https://github.com/Uhudsavasindankacanokcu2/unhack"
  version "1.4.0"
  license "MIT"

  on_macos do
    on_arm do
      url "https://github.com/Uhudsavasindankacanokcu2/unhack/releases/download/v#{version}/unhack_#{version}_darwin_arm64.tar.gz"
      sha256 "cad35de2ab046b57393b063d4efb78c86003e80efd01c36ea2290f7e16deee6a"
    end
    on_intel do
      url "https://github.com/Uhudsavasindankacanokcu2/unhack/releases/download/v#{version}/unhack_#{version}_darwin_amd64.tar.gz"
      sha256 "7eb97ce8126e367199bd24b5ea93d6dafa983b01be2a3ffd4d0b2db194169824"
    end
  end

  on_linux do
    on_arm do
      url "https://github.com/Uhudsavasindankacanokcu2/unhack/releases/download/v#{version}/unhack_#{version}_linux_arm64.tar.gz"
      sha256 "44c9b25360e829ec8fdd0390c352daf571820aea2da853abeeeeda62c997f615"
    end
    on_intel do
      url "https://github.com/Uhudsavasindankacanokcu2/unhack/releases/download/v#{version}/unhack_#{version}_linux_amd64.tar.gz"
      sha256 "2b94399457bb4a3221a1a7dc114aaedb299ecafd66fa52e596f8df5c45d30732"
    end
  end

  def install
    bin.install "unhack"
  end

  test do
    assert_match "VERIFIED_FIXED", shell_output("#{bin}/unhack test")
  end
end
