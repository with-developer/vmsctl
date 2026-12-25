# The e2e "sshd" variant, a supported distribution with the packages of harden.sh and their own configuration,
# and the "hardened" one, the same after harden.sh.
ARG BASE=debian:12
FROM ${BASE} AS sshd
COPY harden.sh /tmp/harden.sh
RUN sh /tmp/harden.sh packages && rm /tmp/harden.sh

FROM sshd AS hardened
COPY harden.sh /tmp/harden.sh
RUN sh /tmp/harden.sh configure && rm /tmp/harden.sh
