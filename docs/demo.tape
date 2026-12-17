# Demo GIF for the README, recorded with Charm VHS (https://github.com/charmbracelet/vhs).
#
#   cargo build --release -p pwv-cli
#   vhs docs/demo.tape
#
# Run from the repository root. It uses a throwaway vault in /tmp/pwv-demo and a
# demo-only master password, typed at hidden prompts so it never shows on screen.
# `pwv get` really copies to the clipboard, then clears it after the 5 s countdown.

Output docs/demo.gif

Set Shell "bash"
Set FontSize 16
Set Width 1000
Set Height 560
Set Padding 20
Set Framerate 24
Set TypingSpeed 45ms

Hide
Type `export PATH="$PWD/target/release:$PATH" PWV_VAULT=/tmp/pwv-demo/vault.pwv PS1='$ '` Enter
Type "rm -rf /tmp/pwv-demo && mkdir -p /tmp/pwv-demo && clear" Enter
Sleep 500ms
Show

# Create a vault. The master password is asked for twice and never echoed.
Type "pwv init" Enter
Sleep 800ms
Type "demo only: amber-falcon-river-42" Enter
Sleep 400ms
Type "demo only: amber-falcon-river-42" Enter
Sleep 2s

# Add an entry with a generated password.
Type "pwv add github.com --generate" Enter
Sleep 800ms
Type "demo only: amber-falcon-river-42" Enter
Sleep 1.5s
Type "alice@example.com" Enter
Sleep 600ms
Enter
Sleep 2s

# List shows sites and usernames, never passwords.
Type "pwv list" Enter
Sleep 800ms
Type "demo only: amber-falcon-river-42" Enter
Sleep 2.5s

# Copy the password; the clipboard is cleared after the countdown.
Type "pwv get github.com --timeout 5" Enter
Sleep 800ms
Type "demo only: amber-falcon-river-42" Enter
Sleep 7.5s

# Corrupt one byte of the ciphertext, then try again.
Type `printf 'ff' | xxd -r -p | dd of="$PWV_VAULT" bs=1 seek=100 conv=notrunc 2>/dev/null` Enter
Sleep 1s
Type "pwv get github.com" Enter
Sleep 800ms
Type "demo only: amber-falcon-river-42" Enter
Sleep 2s
Type 'echo "exit code: $?"' Enter
Sleep 4s
