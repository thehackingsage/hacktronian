#!/bin/bash
#
#   _   _   ___  _____  _   _____________ _____ _   _ _____  ___   _   _ 
#  | | | | / _ \/  __ \| | / /_   _| ___ \  _  | \ | |_   _|/ _ \ | \ | |
#  | |_| |/ /_\ \ /  \/| |/ /  | | | |_/ / | | |  \| | | | / /_\ \|  \| |
#  |  _  ||  _  | |    |    \  | | |    /| | | | . ` | | | |  _  || . ` |
#  | | | || | | | \__/\| |\  \ | | | |\ \\ \_/ / |\  |_| |_| | | || |\  |
#  \_| |_/\_| |_/\____/\_| \_/ \_/ \_| \_|\___/\_| \_/\___/\_| |_/\_| \_/
#
#                   ~ Tools For Hacking by Mr. SAGE ~
#
#  Update / reinstall HACKTRONIAN: runs the installer that ships
#  in this same directory, so the installed files always match.

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"

if [ -f "$SCRIPT_DIR/install.sh" ]; then
    exec bash "$SCRIPT_DIR/install.sh"
else
    echo "[✘] install.sh not found next to update.sh" >&2
    exit 1
fi
