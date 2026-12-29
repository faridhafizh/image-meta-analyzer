Madany — Image Metadata Security Analyzer — macOS installation
=====================================================

This disk image contains a single command-line binary
(madany) plus this file. It is not code-signed or
notarized, so macOS Gatekeeper will warn on first use (see below).

Install (recommended: user-local, no administrator password)
------------------------------------------------------------
1. Open Terminal.
2. Copy the binary into your user bin directory:

     mkdir -p ~/.local/bin
     cp madany ~/.local/bin/
     chmod +x ~/.local/bin/madany

3. Remove the quarantine flag that macOS attaches to downloads:

     xattr -dr com.apple.quarantine ~/.local/bin/madany

4. Make sure ~/.local/bin is on your PATH (once):

     echo 'export PATH="$HOME/.local/bin:$PATH"' >> ~/.zshrc
     source ~/.zshrc

5. Verify:

     madany --help

Alternative: skip all of the above with the install script from the
repository root:

     curl -fsSL https://raw.githubusercontent.com/faridhafizh/madany/master/installer/install.sh | bash

Uninstall
---------
     rm ~/.local/bin/madany
