FROM oven/bun:1-alpine

WORKDIR /app

COPY package.json bun.lock ./
RUN bun install --frozen-lockfile --production

COPY src ./src
COPY config.json ./config.json

EXPOSE 53/udp
EXPOSE 53/tcp

CMD ["bun", "run", "src/cli.ts", "start"]
