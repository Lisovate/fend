# The default root filesystem of VMs, for every target. scripts/oci-to-rootfs.sh
# turns it into a disk image.
#
# It is an ordinary image: fendd and the kernel modules come with the initrd.
FROM ubuntu:24.04
ENV DEBIAN_FRONTEND=noninteractive
RUN apt-get update && apt-get install -y --no-install-recommends \
    git curl ca-certificates openssh-client netbase \
    isc-dhcp-client iproute2 iputils-ping e2fsprogs \
    && rm -rf /var/lib/apt/lists/*
# Ubuntu's image may already have a user with this ID.
RUN if id -u 1000 >/dev/null 2>&1; then \
      existing=$(getent passwd 1000 | cut -d: -f1); \
      usermod -l user -d /home/user -m -s /bin/bash "$existing"; \
      groupmod -n user "$existing" 2>/dev/null || true; \
    else \
      useradd -m -u 1000 -s /bin/bash user; \
    fi
RUN mkdir -p /workspace /opt/tools /home/user/.npm /home/user/.cache /home/user/.local/bin \
    && chown -R 1000:1000 /home/user
