# Container image with the Linux-side packaging and signing tools used by
# scripts/build-release.sh, so nothing besides Docker needs to be installed on
# the build host.
#
# Base image is pinned by multi-arch index digest so builds stay reproducible
# across hosts.
FROM debian:trixie-slim@sha256:faa19aad47c2bab02ff384beff2e98af8a452d6a089015a639b502e123d48979

# Packages:
#   osslsigncode     Authenticode signing and verification (PE and MSI)
#   msitools, wixl   building, post-processing and inspecting .msi installers
#   zip              creating reproducible release .zip archives
#   faketime         freezing wall-clock timestamps inside wixl/msibuild output
#   ca-certificates  trust store for RFC 3161 TSA servers and signature checks
#   openssl          extracting public certs from a PFX for signature verification
RUN DEBIAN_FRONTEND=noninteractive apt-get update \
    && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
        ca-certificates \
        faketime \
        msitools \
        openssl \
        osslsigncode \
        wixl \
        zip \
    && rm -rf /var/lib/apt/lists/*
