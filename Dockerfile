FROM node:20-bookworm-slim

# Set working directory
WORKDIR /app

# Copy package files and install dependencies
COPY package*.json ./
RUN npm ci --omit=dev

# Install Chromium and all required OS libraries for Playwright
RUN npx playwright install --with-deps chromium

# Copy your application scripts
COPY audit-and-report.mjs server.mjs ./

# Expose the Express API port
EXPOSE 3000

# Start the API + background audit worker
CMD ["node", "server.mjs"]

