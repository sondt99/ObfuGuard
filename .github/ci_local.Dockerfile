# What ci.yml's Linux job finds on its runner before its first step. Everything else that job installs for itself.
FROM ubuntu:26.04
RUN apt-get update -qq && apt-get install -y -qq sudo git cmake make ninja-build g++ pkg-config curl zip unzip tar perl file ca-certificates python3 python3-venv \
 && useradd -m -s /bin/bash runner && echo 'runner ALL=(ALL) NOPASSWD: ALL' > /etc/sudoers.d/runner
# Not root: a read-only directory is no obstacle to root, and one of the steps asks what the tool does with one.
USER runner
WORKDIR /home/runner
RUN mkdir -p .cache/vcpkg/archives && python3 -m venv py
ENV PATH=/home/runner/py/bin:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
