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

USER secuser
WORKDIR /home/secuser
