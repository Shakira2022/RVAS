FROM node:20-alpine
WORKDIR /app
COPY gateway/package.json ./package.json
RUN npm install
COPY gateway/tsconfig.json ./tsconfig.json
COPY gateway/src ./src
RUN npx tsc -p tsconfig.json
EXPOSE 8080
CMD ["node", "dist/server.js"]
