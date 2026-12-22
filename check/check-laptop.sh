#!/bin/bash
# SODE lab: laptop check for macOS and Linux, v0.3
#
# Says whether this laptop can run the SODE lab, and what is still to do.
# It only reads facts about the laptop. It changes nothing, installs nothing
# and sends nothing anywhere. Read it before you run it: that is a good habit
# for any script you are asked to run.
#
# Run it in a terminal, from the sode-lab folder:
#     bash check/check-laptop.sh
#
# You can run it before anything is installed (it then lists what to install)
# and again afterwards, as often as you like.

OKS=0; WARNS=0; FAILS=0; TODOS=0

say() {   # say STATUS NAME TEXT [WHAT-TO-DO]
    case "$1" in
        OK)   OKS=$((OKS + 1)) ;;
        WARN) WARNS=$((WARNS + 1)) ;;
        FAIL) FAILS=$((FAILS + 1)) ;;
        TODO) TODOS=$((TODOS + 1)) ;;
    esac
    printf '  [%-4s]  %-16s%s\n' "$1" "$2" "$3"
    if [ -n "$4" ]; then
        printf '          %-16s-> %s\n' "" "$4"
    fi
}

have() { command -v "$1" >/dev/null 2>&1; }

port_in_use() {   # true if something on this laptop listens on 127.0.0.1:PORT
    if have nc; then
        nc -z -w 2 127.0.0.1 "$1" >/dev/null 2>&1
    else
        (exec 3<>"/dev/tcp/127.0.0.1/$1") >/dev/null 2>&1
    fi
}

reachable() {     # true if this laptop gets any answer from https://HOST
    curl -sS -o /dev/null -m 8 -I "https://$1/" >/dev/null 2>&1
}

KERNEL=$(uname -s 2>/dev/null)

echo ""
if [ "$KERNEL" = "Darwin" ]; then
    echo "SODE lab: laptop check for macOS, v0.3"
else
    echo "SODE lab: laptop check for Linux, v0.3"
fi
echo "(This check only reads. It changes nothing on your laptop.)"
echo ""

# --- 1. Operating system ---------------------------------------------------
if [ "$KERNEL" = "Darwin" ]; then
    VERSION=$(sw_vers -productVersion 2>/dev/null)
    MAJOR=${VERSION%%.*}
    case "$MAJOR" in
        ''|*[!0-9]*) say WARN "macOS" "the version could not be read" "" ;;
        *)
            if [ "$MAJOR" -lt 15 ]; then
                say WARN "macOS" "version $VERSION" "Docker Desktop supports the current macOS and the two before it. Yours may be too old: update macOS if you can."
            else
                say OK "macOS" "version $VERSION" ""
            fi ;;
    esac
elif [ "$KERNEL" = "Linux" ]; then
    NAME=$(. /etc/os-release 2>/dev/null; echo "$PRETTY_NAME")
    say OK "Linux" "${NAME:-version not read}" ""
else
    say WARN "System" "$KERNEL is not a system this check knows" "Tell your instructor."
fi

# --- 2. Processor ----------------------------------------------------------
CPUS=0
MACHINE=$(uname -m 2>/dev/null)
if [ "$KERNEL" = "Darwin" ]; then
    CPUS=$(sysctl -n hw.logicalcpu 2>/dev/null)
    if [ "$(sysctl -n hw.optional.arm64 2>/dev/null)" = "1" ]; then
        KIND="Apple silicon"
    else
        KIND="Intel"
    fi
else
    CPUS=$(nproc 2>/dev/null)
    KIND="$MACHINE"
fi
case "$CPUS" in ''|*[!0-9]*) CPUS=0 ;; esac
if [ "$CPUS" -eq 0 ]; then
    say WARN "Processor" "could not be read" ""
elif [ "$CPUS" -lt 2 ]; then
    say FAIL "Processor" "$CPUS logical processors ($KIND)" "The lab needs at least 2 processors, and 4 to work comfortably."
elif [ "$CPUS" -lt 4 ]; then
    say WARN "Processor" "$CPUS logical processors ($KIND)" "The lab runs, but slowly. 4 or more is comfortable."
else
    say OK "Processor" "$CPUS logical processors ($KIND)" ""
fi

# --- 3. Memory -------------------------------------------------------------
MEM_MB=0
if [ "$KERNEL" = "Darwin" ]; then
    BYTES=$(sysctl -n hw.memsize 2>/dev/null)
    case "$BYTES" in ''|*[!0-9]*) BYTES=0 ;; esac
    MEM_MB=$((BYTES / 1048576))
else
    KB=$(awk '/^MemTotal:/ {print $2}' /proc/meminfo 2>/dev/null)
    case "$KB" in ''|*[!0-9]*) KB=0 ;; esac
    MEM_MB=$((KB / 1024))
fi
MEM_GB=$(awk -v m="$MEM_MB" 'BEGIN { printf "%.1f", m / 1024 }')
if [ "$MEM_MB" -eq 0 ]; then
    say WARN "Memory" "could not be read" ""
elif [ "$MEM_MB" -lt 7168 ]; then
    say FAIL "Memory" "$MEM_GB GB" "The lab needs 8 GB. Ask your instructor about the hosted lab."
elif [ "$MEM_MB" -lt 15360 ]; then
    say WARN "Memory" "$MEM_GB GB" "Enough, but tight: close other programs (browser tabs, Teams) while you use the lab."
else
    say OK "Memory" "$MEM_GB GB" ""
fi

# --- 4. Disk ---------------------------------------------------------------
# Before the installation the disk must hold Docker and the lab (about 15 GB).
# Once the lab is installed, those programs are on the disk already, and only
# room for more data is needed.
LAB_INSTALLED=no
if have docker && docker ps -a --format '{{.Names}}' 2>/dev/null | grep -q 'sode-elasticsearch'; then
    LAB_INSTALLED=yes
fi
FREE_KB=$(df -k "$HOME" 2>/dev/null | awk 'NR==2 {print $4}')
case "$FREE_KB" in ''|*[!0-9]*) FREE_KB=0 ;; esac
FREE_GB=$((FREE_KB / 1048576))
if [ "$FREE_KB" -eq 0 ]; then
    say WARN "Disk space" "could not be read" ""
elif [ "$LAB_INSTALLED" = "yes" ] && [ "$FREE_GB" -lt 2 ]; then
    say FAIL "Disk space" "$FREE_GB GB free" "The lab is installed, but the disk is almost full. Free some space."
elif [ "$LAB_INSTALLED" = "yes" ] && [ "$FREE_GB" -lt 5 ]; then
    say WARN "Disk space" "$FREE_GB GB free" "The lab is installed. Keep about 5 GB free for the later datasets."
elif [ "$LAB_INSTALLED" = "yes" ]; then
    say OK "Disk space" "$FREE_GB GB free (the lab is installed already)" ""
elif [ "$FREE_GB" -lt 15 ]; then
    say FAIL "Disk space" "$FREE_GB GB free" "Docker Desktop and the lab need about 15 GB. Free some space first."
elif [ "$FREE_GB" -lt 20 ]; then
    say WARN "Disk space" "$FREE_GB GB free" "Enough to start. 20 GB free or more leaves room for the later datasets."
else
    say OK "Disk space" "$FREE_GB GB free" ""
fi

# --- 5. Git ----------------------------------------------------------------
# On a Mac, /usr/bin/git is only a placeholder until Apple's command line
# tools are installed, and running it opens an install window. So the check
# first asks whether those tools are there.
GIT_OK=no
if [ "$KERNEL" = "Darwin" ]; then
    GIT_PATH=$(command -v git 2>/dev/null)
    if xcode-select -p >/dev/null 2>&1; then
        GIT_OK=yes
    elif [ -n "$GIT_PATH" ] && [ "$GIT_PATH" != "/usr/bin/git" ]; then
        GIT_OK=yes
    fi
elif have git; then
    GIT_OK=yes
fi
if [ "$GIT_OK" = "yes" ]; then
    say OK "Git" "$(git --version 2>/dev/null)" ""
elif [ "$KERNEL" = "Darwin" ]; then
    say TODO "Git" "not installed" "Run:  xcode-select --install   (Apple's command line tools, which include Git). Then run this check again."
else
    say TODO "Git" "not installed" "Install Git with your package manager, then run this check again."
fi

# --- 6. Docker -------------------------------------------------------------
LAB_RUNNING=no
if ! have docker; then
    if [ "$KERNEL" = "Darwin" ]; then
        say TODO "Docker Desktop" "not installed" "Install Docker Desktop (see the setup guide), start it, run this check again."
    else
        say TODO "Docker" "not installed" "Install Docker Engine with the Compose plugin (see the setup guide), then run this check again."
    fi
else
    CLIENT=$(docker --version 2>/dev/null)
    # When the engine is not running, "docker info" still prints a line with
    # empty values, so the engine counts as running only if it names its version.
    ENGINE=$(docker info --format '{{.NCPU}}|{{.MemTotal}}|{{.ServerVersion}}' 2>/dev/null)
    D_VERSION=${ENGINE##*|}
    case "$ENGINE" in *"|"*"|"*) ;; *) D_VERSION="" ;; esac
    case "$D_VERSION" in
        ?*)
            D_CPUS=${ENGINE%%|*}
            REST=${ENGINE#*|}
            D_BYTES=${REST%%|*}
            case "$D_CPUS" in ''|*[!0-9]*) D_CPUS=0 ;; esac
            case "$D_BYTES" in ''|*[!0-9]*) D_BYTES=0 ;; esac
            say OK "Docker" "running, engine version $D_VERSION" ""

            if [ "$D_CPUS" -lt 2 ]; then
                say FAIL "Docker CPUs" "$D_CPUS processors" "The lab needs Docker to have at least 2. Raise it in Docker Desktop: Settings, Resources."
            else
                say OK "Docker CPUs" "$D_CPUS processors" ""
            fi

            D_MB=$((D_BYTES / 1048576))
            D_GB=$(awk -v m="$D_MB" 'BEGIN { printf "%.1f", m / 1024 }')
            if [ "$D_MB" -lt 3072 ]; then
                say FAIL "Docker memory" "$D_GB GB" "The lab needs Docker to have at least 3.5 GB. Raise it in Docker Desktop: Settings, Resources."
            elif [ "$D_MB" -lt 3584 ]; then
                say WARN "Docker memory" "$D_GB GB" "Tight. The lab uses about 2.5 GB. Close other programs while you use it."
            else
                say OK "Docker memory" "$D_GB GB" ""
            fi

            COMPOSE=$(docker compose version --short 2>/dev/null)
            if [ -n "$COMPOSE" ]; then
                say OK "Docker Compose" "version $COMPOSE" ""
            else
                say FAIL "Docker Compose" "the command \"docker compose\" does not work" "Update Docker to a current version (on Linux: install the Compose plugin)."
            fi

            if docker ps --format '{{.Names}}' 2>/dev/null | grep -q 'sode-elasticsearch'; then
                LAB_RUNNING=yes
            fi
            ;;
        *)
            say TODO "Docker" "installed (${CLIENT:-version not read}) but not running" "Start Docker Desktop, wait until it says \"Engine running\", run this check again."
            ;;
    esac
fi

# --- 7. The two ports the lab uses -----------------------------------------
for PORT in 9200 5601; do
    if ! port_in_use "$PORT"; then
        say OK "Port $PORT" "free" ""
    elif [ "$LAB_RUNNING" = "yes" ]; then
        say OK "Port $PORT" "in use by the lab itself (the lab is running)" ""
    else
        say FAIL "Port $PORT" "in use by another program" "The lab needs this port. Close the program that uses it, or tell your instructor."
    fi
done

# --- 8. The download sites -------------------------------------------------
if have curl; then
    BLOCKED=""
    TOTAL=0
    for PAIR in \
        "docker.elastic.co:Elasticsearch and Kibana" \
        "registry-1.docker.io:the base of the tools image" \
        "pypi.org:the Sigma tools" \
        "files.pythonhosted.org:the Sigma tools" \
        "github.com:the lab kit and the public rules" \
        "raw.githubusercontent.com:the datasets" \
        "release-assets.githubusercontent.com:the lab's own recording"
    do
        SITE=${PAIR%%:*}
        WHAT=${PAIR#*:}
        TOTAL=$((TOTAL + 1))
        if ! reachable "$SITE"; then
            BLOCKED="$BLOCKED${BLOCKED:+, }$SITE ($WHAT)"
        fi
    done
    if [ -z "$BLOCKED" ]; then
        say OK "Download sites" "all $TOTAL can be reached from this network" ""
    else
        say WARN "Download sites" "not reachable: $BLOCKED" "Try another network (for example home instead of campus, or without VPN) for the installation."
    fi
else
    say WARN "Download sites" "not checked (the program curl is missing)" ""
fi

# --- 9. The lab folder (only when the check is run from inside it) ---------
HERE=$(cd "$(dirname "$0")" 2>/dev/null && pwd)
LAB=$(dirname "$HERE")
if [ -n "$HERE" ] && [ -f "$LAB/docker-compose.yml" ]; then
    if [ -f "$LAB/.env" ]; then
        say OK "Lab settings" "the file .env exists" ""
    else
        say TODO "Lab settings" "the file .env does not exist yet" "In the sode-lab folder run:  cp .env.example .env"
    fi
fi

# --- Result ----------------------------------------------------------------
echo ""
if [ "$FAILS" -gt 0 ]; then
    echo "Result: NOT READY. $FAILS problem(s) marked FAIL must be solved first."
    CODE=2
elif [ "$TODOS" -gt 0 ]; then
    echo "Result: NOT YET. $TODOS step(s) marked TODO are still to do. Then run this check again."
    CODE=1
elif [ "$WARNS" -gt 0 ]; then
    echo "Result: READY, with $WARNS warning(s). Read the lines marked WARN."
    CODE=0
else
    echo "Result: READY."
    CODE=0
fi
echo "If a line is not clear, copy all of this output and send it to your instructor."
echo ""
exit $CODE
