# ubuntu-endpoint-baseline

Scripts to bring an Ubuntu laptop up to a basic endpoint compliance standard:

- **Firewall:** UFW on, denying incoming and allowing outgoing traffic, enabled at boot.
- **Anti-malware:** ClamAV with automatic signature updates and **real-time (on-access) scanning** of `/home`.

These two items are what endpoint posture checkers (such as OPSWAT MetaDefender Endpoint) commonly flag on Linux. Installing ClamAV alone isn't enough: most checkers also require real-time protection, which ClamAV leaves off by default.

The scripts are idempotent, so they're safe to re-run.

## Quick start

```bash
git clone https://github.com/kasjens/ubuntu-endpoint-baseline.git
cd ubuntu-endpoint-baseline
sudo ./install.sh --dry-run   # see what would change
sudo ./install.sh
./check.sh                    # or: sudo ./check.sh for the full set of checks
```

Then re-scan in your compliance agent, or wait for its next check.

## What `install.sh` does

| Step | Details |
|---|---|
| UFW | Installs `ufw` if missing, sets `default deny incoming` / `default allow outgoing`, enables it at boot. If an SSH server listens on the network, port 22 is allowed first so you aren't locked out. Existing rules are kept. |
| ClamAV packages | Installs `clamav`, `clamav-daemon`, `clamav-freshclam`. Enables the signature updater and waits for the first download. |
| AppArmor | Adds `flags=(attach_disconnected)` to Ubuntu's clamd profile. Without it, AppArmor rejects the file handles that clamonacc passes to clamd ("disconnected path" in `journalctl -k`), so most real-time scans silently fail even though both services show as running. The original profile is backed up to `/var/backups/`. |
| On-access config | Writes a managed block (`# BEGIN/END ubuntu-endpoint-baseline`) to `/etc/clamav/clamd.conf` with `OnAccessIncludePath`, `OnAccessPrevention yes` (file access waits for the scan), `OnAccessExtraScanning yes`, `OnAccessExcludeUname clamav`, `OnAccessExcludeRootUID yes`, and `OnAccessExcludePath` for busy folders in each home (`.cache`, `.local/share/Trash`, `.mozilla`, `snap`, Chrome/Chromium/VS Code profiles). A timestamped backup is made first. |
| clamonacc service | Adds a systemd drop-in so `clamonacc` runs with `--fdpass`. Without it, clamd (user `clamav`) cannot read files in private home folders. Infected files are moved to `/root/quarantine`. |
| inotify limit | clamonacc puts one watch on every directory it scans. If the scanned paths contain more than half of `fs.inotify.max_user_watches`, the limit is raised in `/etc/sysctl.d/60-ubuntu-endpoint-baseline.conf`. |

### Options

```
--path DIR          Directory to scan on access (repeatable, default: /home)
--exclude DIR       Extra directory to skip on access (repeatable)
--notify-only       OnAccessPrevention no: scan and quarantine without holding
                    file access. Lighter, but compliance checkers may not
                    count it as real-time protection.
--quarantine DIR    Where infected files are moved (default: /root/quarantine)
--no-firewall       Skip the firewall step
--no-clamav         Skip the ClamAV step
--dry-run           Print what would be done, change nothing
```

## Checking status

`check.sh` prints PASS / WARN / FAIL for each item and exits with `1` if anything fails, so you can use it in scripts or a login hook. It works without root. With `sudo` it also checks the live UFW policy and the clamonacc log.

```
Firewall
  PASS  UFW enabled (/etc/ufw/ufw.conf)
  PASS  UFW active
  PASS  Default incoming policy: deny
Anti-malware (ClamAV)
  PASS  Signature updater (clamav-freshclam) running, starts at boot
  PASS  Signatures updated 0 day(s) ago
  PASS  Scanner (clamav-daemon) running, starts at boot
  PASS  Real-time scanner (clamav-clamonacc) running, starts at boot
  PASS  On-access paths: /home
  PASS  clamonacc passes file handles to clamd (--fdpass)
  PASS  clamonacc log: ClamInotif: watching '/home' (and all sub-directories)
  PASS  inotify watches: 20523 directories, limit 65536
```

## Undoing it

```bash
sudo ./uninstall.sh --onaccess       # turn off real-time scanning only
sudo ./uninstall.sh --firewall       # disable UFW (rules kept)
sudo ./uninstall.sh --purge-clamav   # remove ClamAV entirely
sudo ./uninstall.sh --all
```

## Good to know

- **New users or new heavy folders:** exclusions are written per existing home directory. Re-run `install.sh` after adding a user, or use `--exclude` for folders that make the desktop sluggish (for example big build output or `node_modules` trees).
- **Paths outside /home:** Ubuntu's clamd AppArmor profile only allows reading home directories, so adding `--path /opt` or similar also needs a rule in `/etc/apparmor.d/local/usr.sbin.clamd`.
- **Memory:** ClamAV loads its signatures into RAM: about 500 MB for `clamd` and about as much again for `clamonacc`.
- **Your compliance policy decides:** some organisations accept ClamAV, others require their own managed product (Microsoft Defender for Endpoint, CrowdStrike, ...). If your checker says the product is "not approved", ask your IT team for theirs.
- **Package upgrades:** a ClamAV upgrade or `dpkg-reconfigure clamav-daemon` can rewrite `clamd.conf`. If `check.sh` reports missing on-access paths afterwards, re-run `install.sh`.
- **Docker:** Docker publishes container ports through its own iptables rules, which bypass UFW. Bind containers to `127.0.0.1` if they shouldn't be reachable from the network.
- **Testing detection:** you can save the harmless [EICAR test file](https://www.eicar.org/download-anti-malware-testfile/) under `/home` and check that it is moved to the quarantine folder. Your organisation's security tooling may report the detection too.

Tested on Ubuntu 26.04 LTS. It should work on any recent Ubuntu release with systemd and a kernel with fanotify.

## License

[MIT](LICENSE)
