#########################################################################
# tool/cosmocc.mk - the pinned cosmocc toolchain
# SPDX-License-Identifier: GPL-3.0-or-later
#
# Single source of truth for the toolchain version used by the Makefiles
# and CI. The APE build needs cosmocc because one output file then runs on
# Linux, macOS, Windows and the BSDs (x86-64 and AArch64) without a
# per-OS build - that portability is the reason the project uses it.
#
# The sha256 below is of the release asset
#   https://github.com/jart/cosmopolitan/releases/download/5.0.0/cosmocc-5.0.0.zip
# (440852161 bytes), verified 2026-12-11.
#
#   make -f Makefile.e9studio toolchain          # fetch + verify + unpack
#   make -f Makefile.e9studio COSMOCC=/opt/cosmocc-5.0.0   # use a copy you have
#########################################################################

COSMOCC_VERSION := 5.0.0
COSMOCC_SHA256  := a452a98100902479a8f36eda9c2b5f99556784127799609b01bb4cffc345efe0
COSMOCC_URL     := https://github.com/jart/cosmopolitan/releases/download/$(COSMOCC_VERSION)/cosmocc-$(COSMOCC_VERSION).zip

# Install location; override to reuse an existing unpacked toolchain.
COSMOCC ?= $(CURDIR)/.cosmocc/$(COSMOCC_VERSION)

.PHONY: toolchain
toolchain:
	COSMOCC='$(COSMOCC)' COSMOCC_VERSION='$(COSMOCC_VERSION)' \
	COSMOCC_SHA256='$(COSMOCC_SHA256)' COSMOCC_URL='$(COSMOCC_URL)' \
	sh tool/fetch-cosmocc.sh
