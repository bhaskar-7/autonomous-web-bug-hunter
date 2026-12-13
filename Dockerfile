FROM mcr.microsoft.com/playwright:v1.58.2-noble

WORKDIR /app

COPY package.json package-lock.json ./
RUN PLAYWRIGHT_SKIP_BROWSER_DOWNLOAD=1 npm ci

COPY tsconfig.json ./
COPY src ./src
COPY suites ./suites
RUN npm run build

# Run worker unprivileged as built-in Playwright non-root user
USER pwuser
ENV NODE_ENV=production
ENV HEADLESS=true

ENTRYPOINT ["node", "dist/cli.js"]
