#!/bin/bash

BLACK='\e[30m'
RED='\e[31m'
GREEN='\e[32m'
YELLOW='\e[33m'
BLUE='\e[34m'
PURPLE='\e[35m'
CYAN='\e[36m'
WHITE='\e[37m'
NC='\e[0m'
echo ""
echo -e "${RED}  _     _         ______ _    _ _______ ______   _____  ______  _____        ______   "
echo " | |   | |  /\   / _____) |  / |_______|_____ \ / ___ \|  ___ \(_____)  /\  |  ___ \  "
echo " | |__ | | /  \ | /     | | / / _       _____) ) |   | | |   | |  _    /  \ | |   | | "
echo " |  __)| |/ /\ \| |     | |< < | |     (_____ (| |   | | |   | | | |  / /\ \| |   | | "
echo " | |   | | |__| | \_____| | \ \| |_____      | | |___| | |   | |_| |_| |__| | |   | | "
echo " |_|   |_|______|\______)_|  \_)\______)     |_|\_____/|_|   |_(_____)______|_|   |_| "
echo -e "${RED}                                                      ~ Tools for Hacking by Mr. SAGE ${NC}"
echo ""
echo -e "${YELLOW} Twitter.com/thehackingsage | Instagram.com/thehackingsage | Github.com/thehackingsage ${NC} "
echo ""
echo "---------------------------------------------------------------------------------------"
echo ""
echo -e "${RED}[!] This Tool Must Run As ROOT [!]${NC}"
echo ""
echo -e "${CYAN}[>] Press ENTER to Install Hacktronian, CTRL+C to Abort.${NC}"
read INPUT
echo ""

if [ "$PREFIX" = "/data/data/com.termux/files/usr" ]; then
    INSTALL_DIR="$PREFIX/usr/share/doc/hacktronian"
    BIN_DIR="$PREFIX/usr/bin"
    pkg install -y git python
else
    INSTALL_DIR="/usr/share/doc/hacktronian"
    BIN_DIR="/usr/bin"
    if [ "$(id -u)" -ne 0 ]; then
        echo -e "${RED}[✘] This installer must be run as ROOT (try: sudo ./install.sh)${NC}"
        exit 1
    fi
fi

# Find a working Python 3 interpreter
if command -v python3 >/dev/null 2>&1; then
    PYTHON=python3
elif command -v python >/dev/null 2>&1; then
    PYTHON=python
else
    echo -e "${RED}[✘] Python 3 is required but was not found on this system.${NC}"
    echo -e "${RED}    Debian/Ubuntu: sudo apt-get install -y python3${NC}"
    echo -e "${RED}    Fedora:        sudo dnf install -y python3${NC}"
    echo -e "${RED}    Arch:          sudo pacman -S python${NC}"
    exit 1
fi
echo "[✔] Using Python: $($PYTHON --version 2>&1)"

echo "[✔] Checking directories..."
if [ -d "$INSTALL_DIR" ]; then
    echo "[!] A Directory hacktronian Was Found.. Do You Want To Replace It ? [y/n]:"
    read mama
    if [ "$mama" = "y" ]; then
        rm -rf "$INSTALL_DIR"
    else
        exit
    fi
fi

echo "[✔] Installing ..."
echo ""

# Install from this repository checkout when available,
# otherwise clone it from GitHub.
SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
if [ -f "$SCRIPT_DIR/hacktronian.py" ]; then
    mkdir -p "$INSTALL_DIR"
    cp "$SCRIPT_DIR/hacktronian.py" "$INSTALL_DIR/"
    [ -f "$SCRIPT_DIR/update.sh" ] && cp "$SCRIPT_DIR/update.sh" "$INSTALL_DIR/"
else
    git clone https://github.com/cars4abv/hacktronian2.0.git "$INSTALL_DIR"
fi

# Create the launcher. It looks for python3 at runtime so the
# 'python: command not found' error can never happen silently again.
cat > hacktronian <<EOF
#!/bin/bash
if command -v python3 >/dev/null 2>&1; then
    exec python3 "$INSTALL_DIR/hacktronian.py" "\$@"
elif command -v python >/dev/null 2>&1; then
    exec python "$INSTALL_DIR/hacktronian.py" "\$@"
else
    echo "hacktronian: Python 3 is required (python3 not found)" >&2
    exit 1
fi
EOF
chmod +x hacktronian
cp hacktronian "$BIN_DIR/hacktronian"
rm hacktronian

if [ -f "$INSTALL_DIR/hacktronian.py" ] && [ -x "$BIN_DIR/hacktronian" ]; then
    echo ""
    echo "[✔] Successfuly Installed !!! [✔]"
    echo ""
    echo "[✔]========================================================================[✔]"
    echo "[✔] ✔✔✔ All Is Done!! you can execute tool by typing hacktronian !! ✔✔✔ [✔]"
    echo "[✔]========================================================================[✔]"
    echo ""
else
    echo "[✘] Installation Failed !!! [✘]"
    exit 1
fi
