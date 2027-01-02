FROM node:22-alpine

# better-sqlite3 compiles its small native binding on Alpine.
RUN apk add --no-cache python3 make g++ \
    && mkdir -p /opt/kit-deps /app/data

WORKDIR /opt/kit-deps
COPY package.json ./
RUN npm install --omit=dev \
    && apk del python3 make g++

ENV NODE_PATH=/opt/kit-deps/node_modules
ENV NODE_ENV=production
ENV PORT=3000
ENV DATA_DIR=/app/data

WORKDIR /app
COPY . .

EXPOSE 3000
CMD ["node", "/app/server.js"]
