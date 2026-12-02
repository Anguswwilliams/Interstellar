FROM node:22-bookworm-slim
ENV NODE_ENV=production

WORKDIR /app

COPY ["package.json", "./"]

COPY ["vendor", "./vendor"]

RUN npm install

COPY . .

CMD [ "node", "src/server.js" ]