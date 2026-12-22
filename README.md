# nginx-install

[![License](https://img.shields.io/github/license/zadro/nginx-install?style=flat-square)](LICENSE)
[![Last commit](https://img.shields.io/github/last-commit/zadro/nginx-install?style=flat-square)](https://github.com/zadro/nginx-install/commits/main)
![Platform](https://img.shields.io/badge/platform-Debian%20%7C%20Ubuntu-blue?style=flat-square)
![Shell](https://img.shields.io/badge/shell-bash-4EAA25?style=flat-square&logo=gnubash&logoColor=white)

A bare-bones Bash script to install **Nginx from source** with optional modules and **automatic GeoIP database updates**.

## Requirements

- Debian or Ubuntu with systemd
- Root access
- For GeoIP database updates: a MaxMind account, and `contrib` (Debian) enabled in your apt sources

## Installation

Run this command to download and execute the script:

```bash
wget -O nginx-install.sh https://raw.githubusercontent.com/zadro/nginx-install/refs/heads/main/nginx-install.sh && chmod +x nginx-install.sh && sudo ./nginx-install.sh
```

## Features
- Installs **Nginx from source** with optional modules.
- Supports **Brotli, ModSecurity, GeoIP2, and other modules**.
- Configures **automatic GeoIP database updates** with the `geoipupdate` systemd timer.
- Verifies source downloads and restores the previous build if the new one fails to start.
- Ensures a **clean, optimized, and lightweight build**.
- Simple and uncomplicated nginx install script.
- Includes HTTP/3 module. 

## Versions

The script looks up the latest release of each component when it runs, shows it beside what is installed and asks before building. A new major release is flagged. To hold a version, set it when you run the script:

```bash
sudo CRS_VER=v4.32.0 MODSEC_VER=v3.0.19 ./nginx-install.sh
```

## Upgrading an existing server

Try an update on a test server first. ModSecurity 3.0.19, its nginx connector 1.0.6, Core Rule Set 4.32.0 and later are stricter than earlier releases and can block traffic that passed before.

- `modsecurity.conf` is rebuilt from the new recommended file with your settings kept. The previous file is saved as `modsecurity.conf.bak-<date>`. A file with rules of its own is left as found.
- `crs-setup.conf` is replaced by the new release's example and the old file is backed up. Keep local changes in `crs-overrides.conf`.
- Custom allowed methods or HTTP versions need the pipe format, such as `|GET| |POST|`.
- Servers built with an early 2025 version of this script: GeoIP databases now live in `/var/lib/GeoIP`, not `/opt/geoip`. Update any paths in your nginx config.

## Disclaimer
This script is provided **"as is"**, without any warranties or guarantees.  
Always review the script before running it on a production server.

## Credits
- Inspired by **[angristan/nginx-autoinstall](https://github.com/angristan/nginx-autoinstall)**.
- Developed by **Dario Zadro** - [www.zadrosolutions.com](https://www.zadrosolutions.com).

## License
Licensed under the **GNU General Public License v3.0**. See [LICENSE](LICENSE) for details.
