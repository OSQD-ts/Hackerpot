# syntax=docker/dockerfile:1
#
# Node 22 with a FIPS 140-3 validated OpenSSL provider, for scripts/fips-it.sh: the environment
# FIPS mode is documented for (docs/operations/fips.md), built here so it can be tested without a
# vendor's FIPS distribution.
#
# Node's own OpenSSL (3.5 in Node 22) is the core; the FIPS provider is the separately built
# module from the OpenSSL 3.1.2 release, the version validated under CMVP certificate #4985.
# The OpenSSL 3 provider interface is stable across 3.x, and loading an older, validated FIPS
# provider into a newer core is how OpenSSL documents FIPS use (README-FIPS.md, "Using the FIPS
# module in applications"); Node's documentation describes the same build (crypto, "FIPS mode").
#
# This is a test fixture, not a validated deployment: validation covers the module as built from
# the certified source by the documented procedure, which is followed here, on an operational
# environment the certificate lists, which a CI runner is not.
ARG NODE_IMAGE=public.ecr.aws/docker/library/node:22-trixie-slim@sha256:8aab0e10f343ab58893adc2250a47ec2bd1d3bf0d255e2d971a3045abbaea4e1

FROM ${NODE_IMAGE} AS provider
ARG OPENSSL_VERSION=3.1.2
# From https://github.com/openssl/openssl/releases/download/openssl-3.1.2/openssl-3.1.2.tar.gz.sha256,
# the same value as https://www.openssl.org/source/openssl-3.1.2.tar.gz.sha256.
ARG OPENSSL_SHA256=a0ce69b8b97ea6a35b96875235aa453b966ba3cba8af2de23657d8b6767d6539
SHELL ["/bin/bash", "-o", "pipefail", "-c"]
# The compiler and perl come from the pinned base's Debian release; what is validated is the module
# source, which is pinned by checksum below, not the toolchain that compiles it.
# hadolint ignore=DL3008
RUN apt-get update \
  && apt-get install -y --no-install-recommends build-essential perl ca-certificates curl \
  && rm -rf /var/lib/apt/lists/*
WORKDIR /src
RUN curl -fsSL -o openssl.tar.gz "https://github.com/openssl/openssl/releases/download/openssl-${OPENSSL_VERSION}/openssl-${OPENSSL_VERSION}.tar.gz" \
  && echo "${OPENSSL_SHA256}  openssl.tar.gz" | sha256sum -c - \
  && tar -xzf openssl.tar.gz
WORKDIR /src/openssl-${OPENSSL_VERSION}
# The certified build: `./Configure enable-fips` and `make`, nothing else changed (the security
# policy forbids other configure options affecting the module). Only the provider and the
# openssl tool are installed; the tool is used once, for `fipsinstall`.
RUN ./Configure enable-fips --prefix=/opt/openssl-fips --libdir=lib \
  && make -j4 \
  && make install_fips \
  && install -m 0755 apps/openssl /opt/openssl-fips/bin-openssl \
  && cp -a libcrypto.so* libssl.so* /opt/openssl-fips/lib/

FROM ${NODE_IMAGE}
COPY --from=provider /opt/openssl-fips /opt/openssl-fips
# fipsinstall runs the module's self tests and writes the integrity MAC of fips.so into
# fipsmodule.cnf; the provider refuses to load without a matching one.
RUN LD_LIBRARY_PATH=/opt/openssl-fips/lib /opt/openssl-fips/bin-openssl fipsinstall \
      -module /opt/openssl-fips/lib/ossl-modules/fips.so \
      -out /opt/openssl-fips/ssl/fipsmodule.cnf \
  && printf '%s\n' \
    '# Node reads the nodejs_conf section (unless started with --openssl-shared-config).' \
    'nodejs_conf = nodejs_init' \
    '.include /opt/openssl-fips/ssl/fipsmodule.cnf' \
    '[nodejs_init]' \
    'providers = provider_sect' \
    'alg_section = algorithm_sect' \
    '[provider_sect]' \
    'fips = fips_sect' \
    'base = base_sect' \
    '[base_sect]' \
    'activate = 1' \
    '[algorithm_sect]' \
    'default_properties = fips=yes' \
    > /opt/openssl-fips/ssl/openssl-fips.cnf
ENV OPENSSL_CONF=/opt/openssl-fips/ssl/openssl-fips.cnf \
    OPENSSL_MODULES=/opt/openssl-fips/lib/ossl-modules
WORKDIR /work
