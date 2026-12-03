# Small official Node image
FROM node:20-alpine

WORKDIR /app

# Copy only what the app needs (no npm install: the app has no dependencies)
COPY package.json server.js ./
COPY lib ./lib
COPY public ./public

# Do not run as root inside the container (security best practice)
USER node

EXPOSE 3000
CMD ["node", "server.js"]
