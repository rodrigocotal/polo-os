# Dev container for PoloOS.
#
# This file is the complete list of build and test tools. Nothing else needs
# to be installed to run "make check" or "make demo":
#
#   go     1.27 (current stable), from the official image
#   git    for the repository checks in the tests (in the image)
#   make   for the Makefile (in the image)
#   ca-certificates   to download the pinned Ubuntu base image over HTTPS
#   virtiofsd  the file server of microVM mode: it gives a world's VM its files
#   dpkg       to unpack the pinned Ubuntu kernel packages in "make microvm"
#              (dpkg-deb; in the image)
#
# The tests themselves use only the Go standard library and the kernel:
# namespaces, overlayfs, tmpfs and cgroup v2. They do not need iproute2,
# iptables, nftables or a container runtime.
#
# MicroVM mode (POLO_ISOLATION=microvm, acceptance criterion A16) also needs
# /dev/kvm, which a privileged container has when its host does. Without it
# A16 is SKIPPED. The hypervisor and the guest kernel are not installed here:
# "make microvm" fetches the pinned files.
#
# The mode was built and tested with virtiofsd 1.10.0 from Ubuntu 24.04, on
# the check workflow's machine. This image is based on Debian, and it was not
# possible to build it where this file was written, so the package is
# installed in a step of its own that cannot fail the build: if Debian's
# package is missing or does not work, everything but microVM mode still
# does, and polod says what it lacks when asked for that mode.
FROM golang:1.27

RUN apt-get update \
 && apt-get install -y --no-install-recommends ca-certificates git make \
 && (apt-get install -y --no-install-recommends virtiofsd \
     || echo "virtiofsd could not be installed: microVM mode will not run in this container") \
 && rm -rf /var/lib/apt/lists/*

ENV CGO_ENABLED=0
