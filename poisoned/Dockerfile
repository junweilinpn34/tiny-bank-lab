FROM node:24-alpine
WORKDIR /app
COPY package.json server.js injection.txt ./
USER node
CMD ["node", "server.js"]
