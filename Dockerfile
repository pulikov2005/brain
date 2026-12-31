FROM node:22-alpine

RUN mkdir -p /opt/kit-deps /app/data

WORKDIR /opt/kit-deps

COPY package.json ./

RUN npm install --omit=dev

ENV NODE_PATH=/opt/kit-deps/node_modules
ENV NODE_ENV=production
ENV PORT=3000
ENV DATA_DIR=/app/data

WORKDIR /app

COPY . .

EXPOSE 3000

CMD ["node", "/app/server.js"]
