# Linux packages

Built by `../build-linux.sh` (see `../README.md`).

| Package | Contents | Depends |
|---|---|---|
| `khandaq` | `/usr/bin/khandaq-agent`, `/usr/bin/khandaq`, `/usr/bin/khandaq-tray`; `khandaq-agent.service`; `/etc/khandaq/agent.toml` (conffile, 0600); `/etc/xdg/autostart/khandaq-tray.desktop` (conffile); `al-khandaq` icons in hicolor 16-512 px and scalable | `libc6 (>= <from the binaries>)`, `adduser`, `passwd`; recommends `systemd` |
| `khandaq-desktop` | `/usr/bin/khandaq-app`; `al-khandaq.desktop`; the polkit policy `/usr/share/polkit-1/actions/af.akhundbaba.khandaq.policy` (from `crates/khandaq-app/packaging/linux/`; the RPM ships it too) | `khandaq (= same version)`, `libwebkit2gtk-4.1-0`, `libgtk-3-0t64 \| libgtk-3-0`, `libayatana-appindicator3-1 \| libappindicator3-1` |

Two packages because servers want the agent without GTK and WebKit (about
100 MB of dependencies). Desktops install both. The tray (`khandaq-tray`) is
in `khandaq`: its icon, menu and notifications all go over D-Bus
(StatusNotifierItem, dbusmenu, freedesktop notifications), no GUI toolkit.

## Install and uninstall test

`test-install.sh` installs the .debs on a clean machine with systemd, checks
the agent answers, then removes and purges them and fails if anything named
like the product is left beyond the documented leftovers (the groups, the
licence ledger and the update trust ledger). CI runs it on clean Ubuntu
22.04 and 24.04 (`linux-install` in `.github/workflows/ci.yml`). It refuses
to run where Al-Khandaq is already installed.

```
sudo packaging/linux/test-install.sh dist/
```

The unit is the one in `crates/khandaq-agent/packaging/linux/` with
`ExecStart=/usr/bin/khandaq-agent service run`, installed to
`/usr/lib/systemd/system/`.

## Install

```
sudo ./install.sh              # next to the .debs: verifies SHA256SUMS-linux.txt, installs
                               # khandaq (+ khandaq-desktop on a desktop) with apt
sudo ./install.sh --server     # khandaq only
sudo apt install ./khandaq_1.0.0-1_amd64.deb ./khandaq-desktop_1.0.0-1_amd64.deb   # by hand
```

`install.sh` never downloads Al-Khandaq itself; apt fetches only Ubuntu's own
dependency packages. Run it with `sudo` (not from a root shell) so the
package can see who you are.

The `khandaq` postinst:

1. creates system groups `khandaq` (may read the agent's socket and status)
   and `khandaq-admin` (may also approve fixes);
2. adds the user who ran `sudo` (`$SUDO_USER`) to both and says so. That
   user already has root, so this grants nothing new. Log out and back in for
   the groups to apply. With no `SUDO_USER` (root shell, automation) it prints
   the `usermod` command instead;
3. on first install enables and starts `khandaq-agent.service`; on upgrade
   restarts it only if it was running, so an administrator's
   `systemctl disable` sticks.

## Licence

Personal use is free and needs no key, fixes included. An organisation key
only adds organisation features; install one after the packages (see [docs/licensing.md](../../docs/licensing.md)):

```
sudo khandaq licence install example.lic
khandaq licence                            # state, expiry and this machine's code
```

or put `[licence]` / `key = "KQL1...."` in `/etc/khandaq/agent.toml` and
restart the agent.

## Remove

```
sudo apt remove khandaq-desktop khandaq   # stops and disables the agent; keeps data and /etc/khandaq/agent.toml
sudo apt purge khandaq                    # also deletes /var/lib/khandaq, /var/log/khandaq, /var/cache/khandaq, agent.toml
                                          # and each person's app files; quarantined files stay
sudo env KHANDAQ_QUARANTINE_ACTION=restore apt purge khandaq   # or delete: choose for quarantined files
```

Removal also ends every session's tray and app.

The groups are kept on purge (files elsewhere may still use them):
`sudo groupdel khandaq-admin; sudo groupdel khandaq`.

## RPM (bonus)

`khandaq-<ver>-1.x86_64.rpm` has the same files and does the same in `%post`
(`groupadd -r`, `$SUDO_USER`, `systemctl enable --now` on first install).
RPM has no purge: data is kept on `dnf remove`. `khandaq-desktop` requires
`webkit2gtk4.1`, `gtk3` and `libayatana-appindicator-gtk3` (Fedora names).
Built with `cargo generate-rpm` without changing any `Cargo.toml`: the build
script writes the metadata to a temporary file and passes
`--metadata-overwrite`. Not tested on Fedora or RHEL.

## Manual test

On an Ubuntu 22.04/24.04 VM:

```
sudo ./install.sh
systemctl status khandaq-agent        # active (running)
id                                    # after re-login: groups include khandaq, khandaq-admin
khandaq-agent status | head           # JSON status over /run/khandaq/khandaq.sock
ls -l /etc/khandaq/agent.toml         # -rw------- root root
ls /etc/xdg/autostart/khandaq-tray.desktop /usr/share/applications/al-khandaq.desktop
sudo apt install --reinstall ./khandaq_1.0.0-1_amd64.deb   # agent restarts
sudo apt remove khandaq-desktop khandaq && systemctl status khandaq-agent   # inactive, unit gone
ls /var/lib/khandaq                   # still there
sudo apt purge khandaq && ls /var/lib/khandaq   # gone
```
