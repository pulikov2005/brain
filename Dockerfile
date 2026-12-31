FROM node:22-alpine

WORKDIR /build

COPY package.json ./

RUN npm install --omit=dev --prefix /opt/kit-deps

ENV NODE_ENV=production
ENV PORT=3000
ENV DATA_DIR=/app/data
ENV NODE_PATH=/opt/kit-deps/node_modules

COPY . /app

RUN mkdir -p /app/data

EXPOSE 3000

CMD ["node", "/app/server.js"]
