Image Metadata Security Analyzer — macOS installation
=====================================================

This disk image contains a single command-line binary
(image_meta_analyzer) plus this file. It is not code-signed or
notarized, so macOS Gatekeeper will warn on first use (see below).

Install (recommended: user-local, no administrator password)
------------------------------------------------------------
1. Open Terminal.
2. Copy the binary into your user bin directory:

     mkdir -p ~/.local/bin
     cp image_meta_analyzer ~/.local/bin/
     chmod +x ~/.local/bin/image_meta_analyzer

3. Remove the quarantine flag that macOS attaches to downloads:

     xattr -dr com.apple.quarantine ~/.local/bin/image_meta_analyzer

4. Make sure ~/.local/bin is on your PATH (once):

     echo 'export PATH="$HOME/.local/bin:$PATH"' >> ~/.zshrc
     source ~/.zshrc

5. Verify:

     image_meta_analyzer --help

Alternative: skip all of the above with the install script from the
repository root:

     curl -fsSL https://raw.githubusercontent.com/faridhafizh/image-meta-analyzer/master/installer/install.sh | bash

Uninstall
---------
     rm ~/.local/bin/image_meta_analyzer
