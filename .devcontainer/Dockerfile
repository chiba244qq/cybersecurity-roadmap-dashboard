FROM ubuntu:24.04

ENV DEBIAN_FRONTEND=noninteractive

RUN apt-get update && apt-get install -y --no-install-recommends \
    ca-certificates \
    curl \
    wget \
    gnupg \
    iproute2 \
    dnsutils \
    tcpdump \
    jq \
    openssh-client \
    python3 \
    python3-pip \
    python3-venv \
    git \
    vim \
    nano \
    file \
    binutils \
    sudo \
    suricata \
    && rm -rf /var/lib/apt/lists/*

# Install sigma-cli in a dedicated venv or global pip with break-system-packages for lab convenience
RUN pip3 install --no-cache-dir --break-system-packages sigma-cli

# Install Aqua Trivy
RUN curl -sfL https://raw.githubusercontent.com/aquasecurity/trivy/main/contrib/install.sh | sh -s -- -b /usr/local/bin

# Install ttyd (Web Terminal for local Docker lab)
RUN ARCH=$(uname -m) && \
    if [ "$ARCH" = "aarch64" ]; then TTYD_ARCH="aarch64"; else TTYD_ARCH="x86_64"; fi && \
    curl -fsSL "https://github.com/tsl0922/ttyd/releases/download/1.7.7/ttyd.${TTYD_ARCH}" -o /usr/local/bin/ttyd && \
    chmod +x /usr/local/bin/ttyd

# Create non-root lab user with passwordless sudo for lab exercises
RUN useradd -m -s /bin/bash secuser && \
    echo "secuser ALL=(ALL) NOPASSWD:ALL" >> /etc/sudoers

COPY lab/cmd_watcher.py /usr/local/bin/cmd_watcher.py
COPY lab/entrypoint.sh /usr/local/bin/entrypoint.sh
RUN chmod +x /usr/local/bin/cmd_watcher.py /usr/local/bin/entrypoint.sh

USER secuser
WORKDIR /home/secuser

RUN cat <<'EOF' >> /home/secuser/.bashrc
__record_last_cmd() {
  local line
  line=$(HISTTIMEFORMAT= history 1)
  python3 -c 'import json,os,sys; s=sys.argv[1].strip().split(None,1); p="/tmp/last_cmd.json"; d={"seq":int(s[0]),"cmd":s[1]} if len(s)==2 else {"seq":0,"cmd":""}; open(p+".tmp","w").write(json.dumps(d)); os.replace(p+".tmp",p)' "$line" 2>/dev/null || true
}
PROMPT_COMMAND="__record_last_cmd${PROMPT_COMMAND:+;$PROMPT_COMMAND}"
EOF
