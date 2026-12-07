ARG BUNKER=ghcr.io/tinfoilsh/confidential-agent-sandbox/bunker
FROM ${BUNKER} AS bunker

FROM docker.io/library/python:3.12-slim
COPY --from=bunker /tinfoil /tinfoil
ENTRYPOINT ["/tinfoil/tini", "--", "/tinfoil/bunker", "--"]
# The image's own command. This one only keeps the Bunker running for shells.
CMD ["sleep", "infinity"]
