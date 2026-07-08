FROM node:22-alpine

WORKDIR /app

COPY package.json server.js admin.html ./

RUN mkdir -p /app/data/cache

ENV NODE_ENV=production
ENV PORT=3000
ENV HOST=0.0.0.0
ENV DATA_FILE=/app/data/servers.json
ENV CACHE_DIR=/app/data/cache

EXPOSE 3000

CMD ["node", "server.js"]