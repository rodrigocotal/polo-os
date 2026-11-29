# Dev container for PoloOS.
#
# This file is the complete list of build and test tools. Nothing else needs
# to be installed to run "make check" or "make demo":
#
#   go     1.27 (current stable), from the official image
#   git    for the repository checks in the tests (in the image)
#   make   for the Makefile (in the image)
#   ca-certificates   to download the pinned Ubuntu base image over HTTPS
#
# The tests themselves use only the Go standard library and the kernel:
# namespaces, overlayfs, tmpfs and cgroup v2. They do not need iproute2,
# iptables, nftables or a container runtime.
FROM golang:1.27

RUN apt-get update \
 && apt-get install -y --no-install-recommends ca-certificates git make \
 && rm -rf /var/lib/apt/lists/*

ENV CGO_ENABLED=0
