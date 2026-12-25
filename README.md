# Xfce Frostgate

**`xfce-frostgate`** a Windows 10/UAC-style *secure desktop* Polkit
authentication agent for Xfce 4.

When an application needs administrator rights, Frostgate replaces the
whole screen with a blurred, dimmed (frosted-glass) snapshot of your
desktop, grabs keyboard + pointer, and shows a single centred password
card — nothing else on screen can be clicked or typed into until you
authenticate or cancel. *Frost* for the frosted-glass backdrop, *gate*
for the authentication gate in front of it.

Built only on the stack Xfce itself uses C, GTK 3, libxfce4ui and
libpolkit-agent-1 (the same library xfce-polkit/mate-polkit use).
No Zenity, KDialog, Python, or other third-party prompt tools.

Features:

- Fullscreen blurred + dimmed desktop snapshot as the backdrop
- Keyboard/pointer grab while the prompt is up (released on exit)
- Xfce-themed card: Polkit message, username, password entry
- Inline error line for wrong passwords, info messages, Caps Lock warning
- Esc or Cancel aborts; Enter or Authenticate submits

## Requirements

- Xfce 4.20 (X11 session), GTK 3, libxfce4ui, Polkit 128
- `libpolkit-agent-1` development headers (`polkit` package on Arch)

## Build & test

```sh
make
./xfce-polkit-agent-secure --test   # standalone prompt; password "test"
                                    # (override: XFCE_SECURE_PROMPT_TEST_PASSWORD)
```

## Install (replaces polkit-gnome agent)

```sh
sudo make install
# stop GNOME's agent for good on this machine and start ours now:
mkdir -p ~/.config/autostart
printf '[Desktop Entry]\nHidden=true\n' > ~/.config/autostart/xfce-polkit-gnome-authentication-agent-1.desktop
pkill -f polkit-gnome-authentication-agent-1
xfce-polkit-agent-secure &          # or just log in again; autostart handles it
pkexec id                           # should prompt with the secure desktop, print uid=0
```

## Revert

```sh
pkill -f xfce-polkit-agent-secure
rm -f ~/.config/autostart/xfce-polkit-gnome-authentication-agent-1.desktop
sudo make uninstall
/usr/lib/polkit-gnome/polkit-gnome-authentication-agent-1 &
```

## License

GNU GPL v2.0 - see [LICENSE](LICENSE).
