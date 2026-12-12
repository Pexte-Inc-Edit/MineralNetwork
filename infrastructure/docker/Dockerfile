FROM node:24-bookworm-slim
WORKDIR /opt/mineralnetwork
COPY --chown=node:node apps/pexte-server/ apps/pexte-server/
COPY --chown=node:node packages/mineral-protocol/ packages/mineral-protocol/
COPY --chown=node:node packages/mineral-storage/ packages/mineral-storage/
USER node
ENTRYPOINT ["node", "apps/pexte-server/server.mjs"]
CMD ["/etc/mineral/pexte.json"]
